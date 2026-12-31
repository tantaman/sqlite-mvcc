//! Deterministic in-process interpreter for typed Core IR (`core_ir.rs`).
//!
//! Faithful Rust port of `bedrock/compiler/core-interp.rkt` for differential
//! testing (`bedrockc interp` / `bedrockc test --mode interp|both`).
//!
//! Features:
//! - Byte-addressed virtual memory with per-block bounds checking, alignment,
//!   read-only static storage enforcement, use-after-free & double-free detection,
//!   64-byte guard gaps between allocations, and automatic cleanup of `StackSlot`
//!   (on function exit) and `ScopedSlot` (on scope exit, including via `Break`,
//!   `Continue`, `Return`, or `Trap`).
//! - Exact bit-width wrapping/signed/unsigned integer arithmetic, IEEE-754 `f64`
//!   operations, IEEE 802.3 CRC32 (`crc32b/h/w/x`), carryless multiplication
//!   (`clmul32`/`clmul64`), 128-bit & 256-bit SIMD value/mask vectors, and
//!   single-threaded atomic memory operations.
//! - Structured control flow (`Let`, `LetValues`, `Begin`, `If`, `Switch`,
//!   unlabeled & labeled `Loop`/`Continue`/`Break`, multi-value `Return`, `Trap`,
//!   `Unreachable`, `Assume`) with deterministic step-limit accounting.
//! - Built-in Bedrock C runtime handlers (`bedrock_alloc*`, `bedrock_realloc`,
//!   `bedrock_free`, `bedrock_arena_*`, `bedrock_shared_*`, `bedrock_epoch_*`,
//!   `bedrock_actor_*`, `bedrock_cpu_features`, `bedrock_mutex_*`,
//!   `bedrock_cond_*`, `bedrock_mpsc_*`, `bedrock_trap`/`abort`, etc.) including
//!   indirect Core IR callback invocation via `FnPtr`.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};

use crate::kernel::core_ir::*;
use crate::kernel::llvm_emit::{cov_hash_id, should_instrument_core_fn};

// ============================================================================
// Public API Types
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub enum InterpVal {
    Int(i128, CoreType), // masked/canonicalized to ty bitwidth (unsigned 0..2^w-1)
    Float(f64),
    Ptr(u64), // 0 = null; flat virtual byte address
    Vec(Vec<InterpVal>, CoreType),
    Void,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InterpResult {
    Values(Vec<InterpVal>),
    Trap(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterpStats {
    pub heap_allocs: u64,
    pub heap_frees: u64,
    pub heap_bytes: u64,
    pub live_heap_allocs: u64,
}

#[derive(Clone, Debug)]
pub struct InterpOptions {
    pub step_limit: usize,
    pub ptr_size: usize,
    pub static_cpu_features: u64,
}

impl Default for InterpOptions {
    fn default() -> Self {
        Self {
            step_limit: 5_000_000,
            ptr_size: 8,
            static_cpu_features: 0,
        }
    }
}

/// Format an `InterpVal` cleanly for CLI (`bedrockc interp`) output.
pub fn format_interp_val(v: &InterpVal) -> String {
    match v {
        InterpVal::Int(n, CoreType::I1) => {
            if *n != 0 {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        InterpVal::Int(n, _) => format!("{}", n),
        InterpVal::Float(f) => format!("{}", f),
        InterpVal::Ptr(p) => {
            if *p == 0 {
                "null".to_string()
            } else {
                format!("0x{:x}", p)
            }
        }
        InterpVal::Vec(elems, _) => {
            let parts: Vec<String> = elems.iter().map(format_interp_val).collect();
            format!("[{}]", parts.join(", "))
        }
        InterpVal::Void => "void".to_string(),
    }
}

/// Host view of interpreter memory passed to custom `import-c` callbacks.
pub struct HostMem<'m> {
    mem: &'m mut InterpMem,
}

impl<'m> HostMem<'m> {
    pub fn alloc_bytes(&mut self, size: usize, align: usize, init: &[u8]) -> Result<u64, String> {
        let addr = self
            .mem
            .alloc_block(size.max(init.len()), align, true)
            .map_err(|f| format!("{:?}", f))?;
        if !init.is_empty() {
            self.write_bytes(addr, init)?;
        }
        Ok(addr)
    }

    pub fn free_bytes(&mut self, addr: u64) -> Result<(), String> {
        self.mem.free_block(addr).map_err(|f| format!("{:?}", f))
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let (idx, off) = self
            .mem
            .find_block(addr, data.len(), true, "host write")
            .map_err(|f| format!("{:?}", f))?;
        self.mem.blocks[idx].data[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (idx, off) = self
            .mem
            .find_block(addr, len, false, "host read")
            .map_err(|f| format!("{:?}", f))?;
        Ok(self.mem.blocks[idx].data[off..off + len].to_vec())
    }
}

pub type CImportHandler<'a> = Box<
    dyn FnMut(&mut HostMem<'_>, &str, &[InterpVal], CoreType) -> Result<InterpVal, String> + 'a,
>;

/// Stateful Core IR interpreter session supporting multiple calls and explicit
/// host-side memory allocations/reads/writes (used by `bedrockc interp --batch`).
pub struct InterpSession<'a> {
    interp: Interpreter<'a>,
}

impl<'a> InterpSession<'a> {
    pub fn new(prog: &'a CoreProg, opts: &'a InterpOptions) -> Result<Self, String> {
        if opts.ptr_size != 4 && opts.ptr_size != 8 {
            return Err(format!(
                "unsupported pointer size {} (expected 4 or 8)",
                opts.ptr_size
            ));
        }
        Ok(Self {
            interp: Interpreter::new(prog, opts),
        })
    }

    pub fn set_c_import_handler(&mut self, handler: CImportHandler<'a>) {
        self.interp.c_import_cb = Some(handler);
    }

    pub fn free_bytes(&mut self, addr: u64) -> Result<(), String> {
        self.interp
            .mem
            .free_block(addr)
            .map_err(|f| format!("{:?}", f))
    }

    pub fn reset(&mut self) {
        self.interp.mem = InterpMem::new(self.interp.opts.ptr_size);
        self.interp.steps_remaining = self.interp.opts.step_limit;
        self.interp.call_depth = 0;
        self.interp.epoch_depth = 0;
        self.interp.epoch_retired.clear();
        self.interp.epoch_retired_cnt = 0;
        self.interp.epoch_reclaimed_cnt = 0;
        self.interp.actors.clear();
        self.interp.actor_depth = 0;
        self.interp.actor_cur = None;
        self.interp.actor_ready.clear();
        self.interp.actor_sim_mode = false;
        self.interp.actor_sim_rng = 0x9e3779b97f4a7c15;
        // Reset per-trial coverage and DST signals (preserving campaign-wide `dst_seen_true`
        // and `dst_expected`, plus `cov_enabled` and `dst_trace`).
        if !self.interp.cov_map.is_empty() {
            self.interp.cov_map.fill(0);
        }
        self.interp.cov_prev = 0;
        if !self.interp.cmp_map.is_empty() {
            self.interp.cmp_map.fill(0);
        }
        self.interp.cmp_log.clear();
        if !self.interp.dst_state_map.is_empty() {
            self.interp.dst_state_map.fill(0);
        }
        self.interp.dst_max_map.clear();
        self.interp.dst_min_map.clear();
        self.interp.dst_assert_fail = None;
        self.interp.dst_new_hit_trial = false;
        self.interp.dst_events.clear();
    }

    pub fn set_cov_enabled(&mut self, enabled: bool) {
        self.interp.set_cov_enabled(enabled);
    }

    pub fn set_dst_trace(&mut self, enabled: bool) {
        self.interp.dst_trace = enabled;
    }

    pub fn set_dst_swarm_mask(&mut self, mask: u64) {
        self.interp.dst_swarm_mask = mask;
    }

    pub fn reset_dst_campaign(&mut self) {
        self.interp.dst_seen_true.clear();
        self.interp.dst_expected.clear();
        self.interp.dst_new_hit_trial = false;
    }

    pub fn cov_map(&self) -> &[u8] {
        &self.interp.cov_map
    }

    pub fn cmp_map(&self) -> &[u8] {
        &self.interp.cmp_map
    }

    pub fn cmp_log(&self) -> &[(u64, u64)] {
        &self.interp.cmp_log
    }

    pub fn dst_state_map(&self) -> &[u8] {
        &self.interp.dst_state_map
    }

    pub fn dst_max_map(&self) -> &HashMap<u64, u64> {
        &self.interp.dst_max_map
    }

    pub fn dst_min_map(&self) -> &HashMap<u64, u64> {
        &self.interp.dst_min_map
    }

    pub fn take_dst_assert_fail(&mut self) -> Option<String> {
        self.interp.dst_assert_fail.take()
    }

    #[allow(dead_code)]
    pub fn dst_assert_fail(&self) -> Option<&str> {
        self.interp.dst_assert_fail.as_deref()
    }

    pub fn dst_seen_true(&self) -> &HashSet<u64> {
        &self.interp.dst_seen_true
    }

    pub fn dst_expected(&self) -> &HashMap<u64, (i32, String)> {
        &self.interp.dst_expected
    }

    pub fn dst_new_hit_trial(&self) -> bool {
        self.interp.dst_new_hit_trial
    }

    pub fn dst_events(&self) -> &[(u64, u64, String, i64, i64)] {
        &self.interp.dst_events
    }

    pub fn alloc_bytes(&mut self, size: usize, align: usize, init: &[u8]) -> Result<u64, String> {
        let addr = self
            .interp
            .mem
            .alloc_block(size.max(init.len()), align, true)
            .map_err(|f| format!("{:?}", f))?;
        if !init.is_empty() {
            self.write_bytes(addr, init)?;
        }
        Ok(addr)
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let (idx, off) = self
            .interp
            .mem
            .find_block(addr, data.len(), true, "host write")
            .map_err(|f| format!("{:?}", f))?;
        self.interp.mem.blocks[idx].data[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let (idx, off) = self
            .interp
            .mem
            .find_block(addr, len, false, "host read")
            .map_err(|f| format!("{:?}", f))?;
        Ok(self.interp.mem.blocks[idx].data[off..off + len].to_vec())
    }

    pub fn stats(&self) -> InterpStats {
        InterpStats {
            heap_allocs: self.interp.mem.heap_allocs,
            heap_frees: self.interp.mem.heap_frees,
            heap_bytes: self.interp.mem.heap_bytes,
            live_heap_allocs: self.interp.mem.live_heap_allocs,
        }
    }

    pub fn call(&mut self, entry_fn: &str, args: &[InterpVal]) -> Result<InterpResult, String> {
        self.interp.steps_remaining = self.interp.opts.step_limit;
        self.interp.call_depth = 0;
        match self.interp.call_core_fn(entry_fn, args) {
            Ok(vals) => Ok(InterpResult::Values(vals)),
            Err(Flow::Trap(msg)) => Ok(InterpResult::Trap(msg)),
            Err(Flow::Error(msg)) => Err(msg),
            Err(Flow::Return(_)) => Err("internal interpreter error: uncaught return".to_string()),
            Err(Flow::TailCall(_, _)) => {
                Err("internal interpreter error: uncaught tail call".to_string())
            }
            Err(Flow::Break { .. }) => Err("break outside of loop".to_string()),
            Err(Flow::Continue { .. }) => Err("continue outside of loop".to_string()),
        }
    }
}

/// Execute `entry_fn` in `prog` with `args` under `opts`.
pub fn interp_core_prog(
    prog: &CoreProg,
    entry_fn: &str,
    args: &[InterpVal],
    opts: &InterpOptions,
) -> Result<InterpResult, String> {
    let mut sess = InterpSession::new(prog, opts)?;
    sess.call(entry_fn, args)
}

/// Execute `entry_fn` in `prog` with `args` under `opts`, returning both the
/// result and exact heap allocation statistics (excluding stack/scoped slots).
#[allow(dead_code)]
pub fn interp_core_prog_with_stats(
    prog: &CoreProg,
    entry_fn: &str,
    args: &[InterpVal],
    opts: &InterpOptions,
) -> Result<(InterpResult, InterpStats), String> {
    let mut sess = InterpSession::new(prog, opts)?;
    let res = sess.call(entry_fn, args)?;
    let stats = sess.stats();
    Ok((res, stats))
}

// ============================================================================
// Constants & Bit-Width / Polynomial Helpers
// ============================================================================

const MAX_CALL_DEPTH: usize = 4096;
const MAX_ALLOC_BYTES: usize = 256 * 1024 * 1024;
const HEAP_BASE_ADDR: u64 = 0x0010_0000;
const CALLBACK_BASE_ADDR_64: u64 = 0x6000_0000_0000_0000;
const CALLBACK_BASE_ADDR_32: u64 = 0x6000_0000;

#[inline]
fn mask_unsigned(w: u32, v: i128) -> i128 {
    debug_assert!((1..=64).contains(&w));
    let mask: i128 = (1i128 << w) - 1;
    v & mask
}

#[inline]
fn to_signed(w: u32, v: i128) -> i128 {
    debug_assert!((1..=64).contains(&w));
    let u = mask_unsigned(w, v);
    let sign_bit: i128 = 1i128 << (w - 1);
    if u >= sign_bit {
        u - (1i128 << w)
    } else {
        u
    }
}

#[inline]
fn align_up_u64(addr: u64, align: u64) -> u64 {
    let al = align.max(1);
    let rem = addr % al;
    if rem == 0 {
        addr
    } else {
        addr.saturating_add(al - rem)
    }
}

/// IEEE 802.3 CRC32 update (uncomplemented running register, LSB-first),
/// matching `bedrock/polynomial.rkt:ieee-crc-update`.
fn ieee_crc_update(state: u64, word: u64, width: u32) -> u64 {
    let mask: u64 = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let mut v: u64 = (state & 0xffff_ffff) ^ (word & mask);
    for _ in 0..width {
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xedb8_8320;
        }
    }
    v
}

/// 32x32 -> 64-bit carryless multiplication in GF(2)[x],
/// matching `bedrock/polynomial.rkt:carryless-mul32`.
fn carryless_mul32(a: u64, b: u64) -> u64 {
    let x = a & 0xffff_ffff;
    let mut p: u64 = 0;
    for k in 0..32u32 {
        if ((b >> k) & 1) != 0 {
            p ^= x << k;
        }
    }
    p
}

/// 64x64 -> 128-bit carryless multiplication in GF(2)[x], returning `(lo, hi)`,
/// matching `bedrock/polynomial.rkt:carryless-mul64`.
fn carryless_mul64(a: u64, b: u64) -> (u64, u64) {
    let x: u128 = a as u128;
    let mut p: u128 = 0;
    for k in 0..64u32 {
        if ((b >> k) & 1) != 0 {
            p ^= x << k;
        }
    }
    (p as u64, (p >> 64) as u64)
}

fn scope_tag(scope: &CoreStorageScope) -> u8 {
    match scope {
        CoreStorageScope::Static => 0,
        CoreStorageScope::ThreadLocal => 1,
        CoreStorageScope::Global => 2,
    }
}

fn zero_val(ty: CoreType) -> InterpVal {
    if let Some((elem, lanes)) = ty.vec_info() {
        return InterpVal::Vec(vec![zero_val(elem); lanes], ty);
    }
    match ty {
        CoreType::F64 => InterpVal::Float(0.0),
        CoreType::Ptr => InterpVal::Ptr(0),
        CoreType::Void => InterpVal::Void,
        CoreType::I1 | CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64 => {
            InterpVal::Int(0, ty)
        }
        _ => unreachable!(),
    }
}

fn is_cmp_binop(op: CoreBinOp) -> bool {
    matches!(
        op,
        CoreBinOp::Eq
            | CoreBinOp::Ne
            | CoreBinOp::ULt
            | CoreBinOp::ULe
            | CoreBinOp::UGt
            | CoreBinOp::UGe
            | CoreBinOp::SLt
            | CoreBinOp::SLe
            | CoreBinOp::SGt
            | CoreBinOp::SGe
            | CoreBinOp::FEq
            | CoreBinOp::FNe
            | CoreBinOp::FLt
            | CoreBinOp::FLe
            | CoreBinOp::FGt
            | CoreBinOp::FGe
    )
}

// ============================================================================
// Internal Control Flow & Multi-Value Representation
// ============================================================================

#[derive(Clone, Debug)]
enum EvalVal {
    Void,
    One(InterpVal),
    Many(Vec<InterpVal>),
}

impl EvalVal {
    fn into_single(self) -> Result<InterpVal, Flow> {
        match self {
            EvalVal::Void => Ok(InterpVal::Void),
            EvalVal::One(v) => Ok(v),
            EvalVal::Many(mut vs) => {
                if vs.len() == 1 {
                    Ok(vs.remove(0))
                } else if vs.is_empty() {
                    Ok(InterpVal::Void)
                } else {
                    Err(Flow::Error(format!(
                        "expected single value, got {} values",
                        vs.len()
                    )))
                }
            }
        }
    }

    fn into_vec(self, expected: usize) -> Result<Vec<InterpVal>, Flow> {
        match self {
            EvalVal::Void => {
                if expected == 0 {
                    Ok(Vec::new())
                } else {
                    Err(Flow::Error(format!(
                        "expected {} values, got void",
                        expected
                    )))
                }
            }
            EvalVal::One(InterpVal::Void) if expected == 0 => Ok(Vec::new()),
            EvalVal::One(v) => {
                if expected == 1 {
                    Ok(vec![v])
                } else {
                    Err(Flow::Error(format!(
                        "expected {} values, got 1 value",
                        expected
                    )))
                }
            }
            EvalVal::Many(vs) => {
                if vs.len() == expected {
                    Ok(vs)
                } else {
                    Err(Flow::Error(format!(
                        "arity mismatch: expected {} values, got {}",
                        expected,
                        vs.len()
                    )))
                }
            }
        }
    }
}

#[derive(Debug)]
enum Flow {
    Continue {
        label: Option<String>,
        args: Vec<InterpVal>,
    },
    Break {
        label: Option<String>,
        vals: Vec<InterpVal>,
    },
    Return(Vec<InterpVal>),
    TailCall(String, Vec<InterpVal>),
    Trap(String),
    Error(String),
}

// ============================================================================
// Byte-Addressed Virtual Memory
// ============================================================================

struct MemBlock {
    base: u64,
    size: usize,
    data: Vec<u8>,
    writable: bool,
    freed: bool,
}

type StorageKey = (u8, Option<String>, Vec<u8>, usize);

struct InterpMem {
    /// Blocks in strictly ascending order of `base`, separated by >= 64-byte guard gaps.
    blocks: Vec<MemBlock>,
    /// Fast base-address lookup (`base -> index in blocks`).
    base_index: HashMap<u64, usize>,
    next_addr: u64,
    ptr_size: usize,
    storage_cache: HashMap<StorageKey, u64>,
    arenas: HashMap<u64, Vec<u64>>,
    shared_rc: HashMap<u64, u64>,
    mutexes: HashMap<i64, bool>,
    rmutexes: HashMap<i64, usize>,
    rwlocks: HashMap<i64, i64>,
    fibers: HashMap<u64, (u64, u64, bool)>,
    in_fiber_depth: usize,
    next_sync_id: i64,
    mpsc_queues: HashMap<u64, VecDeque<u64>>,
    heap_allocs: u64,
    heap_frees: u64,
    heap_bytes: u64,
    live_heap_allocs: u64,
}

impl InterpMem {
    fn new(ptr_size: usize) -> Self {
        Self {
            blocks: Vec::new(),
            base_index: HashMap::new(),
            next_addr: HEAP_BASE_ADDR,
            ptr_size,
            storage_cache: HashMap::new(),
            arenas: HashMap::new(),
            shared_rc: HashMap::new(),
            mutexes: HashMap::new(),
            rmutexes: HashMap::new(),
            rwlocks: HashMap::new(),
            fibers: HashMap::new(),
            in_fiber_depth: 0,
            next_sync_id: 1,
            mpsc_queues: HashMap::new(),
            heap_allocs: 0,
            heap_frees: 0,
            heap_bytes: 0,
            live_heap_allocs: 0,
        }
    }

    #[inline]
    fn record_heap_alloc(&mut self, bytes: u64) {
        self.heap_allocs = self.heap_allocs.saturating_add(1);
        self.heap_bytes = self.heap_bytes.saturating_add(bytes);
        self.live_heap_allocs = self.live_heap_allocs.saturating_add(1);
    }

    #[inline]
    fn record_heap_free(&mut self) {
        self.heap_frees = self.heap_frees.saturating_add(1);
        self.live_heap_allocs = self.live_heap_allocs.saturating_sub(1);
    }

    #[inline]
    fn ptr_bits(&self) -> u32 {
        (self.ptr_size * 8) as u32
    }

    #[inline]
    fn mask_ptr(&self, addr: u64) -> u64 {
        if self.ptr_size == 4 {
            addr & 0xffff_ffff
        } else {
            addr
        }
    }

    #[inline]
    fn ptr_offset(&self, base: u64, delta_signed: i128) -> u64 {
        self.mask_ptr(base.wrapping_add(delta_signed as i64 as u64))
    }

    fn alloc_block_exact(
        &mut self,
        logical_size: usize,
        align: usize,
        writable: bool,
    ) -> Result<u64, Flow> {
        if logical_size > MAX_ALLOC_BYTES {
            return Err(Flow::Trap(format!(
                "allocation size {} exceeds interpreter limit ({})",
                logical_size, MAX_ALLOC_BYTES
            )));
        }
        let eff_align = (align.max(16)) as u64;
        let base = align_up_u64(self.next_addr, eff_align);
        let span = align_up_u64(logical_size.max(1) as u64, 16);
        let next = base
            .checked_add(span)
            .and_then(|x| x.checked_add(64))
            .ok_or_else(|| Flow::Trap("virtual address space exhausted".to_string()))?;
        if self.ptr_size == 4 && next >= CALLBACK_BASE_ADDR_32 {
            return Err(Flow::Trap(
                "32-bit virtual address space exhausted".to_string(),
            ));
        }
        let idx = self.blocks.len();
        self.blocks.push(MemBlock {
            base,
            size: logical_size,
            data: vec![0u8; logical_size],
            writable,
            freed: false,
        });
        self.base_index.insert(base, idx);
        self.next_addr = next;
        Ok(base)
    }

    fn alloc_block(&mut self, size: usize, align: usize, writable: bool) -> Result<u64, Flow> {
        self.alloc_block_exact(size.max(1), align, writable)
    }

    fn alloc_storage(
        &mut self,
        scope: &CoreStorageScope,
        name: &Option<String>,
        bytes: &[u8],
        align: usize,
    ) -> Result<u64, Flow> {
        let key: StorageKey = (scope_tag(scope), name.clone(), bytes.to_vec(), align);
        if let Some(&addr) = self.storage_cache.get(&key) {
            return Ok(addr);
        }
        let writable = !matches!(scope, CoreStorageScope::Static);
        let addr = self.alloc_block_exact(bytes.len(), align, writable)?;
        if !bytes.is_empty() {
            let idx = self.base_index[&addr];
            self.blocks[idx].data.copy_from_slice(bytes);
        }
        self.storage_cache.insert(key, addr);
        Ok(addr)
    }

    fn free_block(&mut self, addr: u64) -> Result<(), Flow> {
        if addr == 0 {
            return Ok(());
        }
        let Some(&idx) = self.base_index.get(&addr) else {
            return Err(Flow::Trap(format!(
                "invalid free of address 0x{:x} (not a block base)",
                addr
            )));
        };
        let blk = &mut self.blocks[idx];
        if !blk.writable {
            return Err(Flow::Trap(format!(
                "cannot free read-only static storage at 0x{:x}",
                addr
            )));
        }
        if blk.freed {
            return Err(Flow::Trap(format!(
                "double free of address 0x{:x}",
                addr
            )));
        }
        blk.freed = true;
        blk.data.clear();
        blk.data.shrink_to_fit();
        Ok(())
    }

    fn find_block(
        &self,
        addr: u64,
        nbytes: usize,
        write: bool,
        who: &str,
    ) -> Result<(usize, usize), Flow> {
        if addr == 0 {
            return Err(Flow::Trap(format!(
                "{}: null pointer dereference (size {})",
                who, nbytes
            )));
        }
        let idx = if let Some(&i) = self.base_index.get(&addr) {
            i
        } else {
            let pos = self.blocks.partition_point(|b| b.base <= addr);
            if pos == 0 {
                return Err(Flow::Trap(format!(
                    "{}: memory access out of bounds at 0x{:x} (size {})",
                    who, addr, nbytes
                )));
            }
            pos - 1
        };
        let blk = &self.blocks[idx];
        let off_u64 = addr - blk.base;
        if off_u64 >= blk.size as u64 {
            return Err(Flow::Trap(format!(
                "{}: memory access out of bounds at 0x{:x} (size {})",
                who, addr, nbytes
            )));
        }
        if blk.freed {
            return Err(Flow::Trap(format!(
                "{}: use-after-free at 0x{:x} (size {})",
                who, addr, nbytes
            )));
        }
        let off = off_u64 as usize;
        let end = off.checked_add(nbytes).ok_or_else(|| {
            Flow::Trap(format!(
                "{}: memory access size overflow at 0x{:x} (size {})",
                who, addr, nbytes
            ))
        })?;
        if end > blk.size {
            return Err(Flow::Trap(format!(
                "{}: memory access out of bounds: offset {} + {} > block size {} (base 0x{:x})",
                who, off, nbytes, blk.size, blk.base
            )));
        }
        if write && !blk.writable {
            return Err(Flow::Trap(format!(
                "{}: write to read-only storage at 0x{:x} (size {})",
                who, addr, nbytes
            )));
        }
        Ok((idx, off))
    }

    fn read_bytes(&self, addr: u64, n: usize) -> Result<Vec<u8>, Flow> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let (idx, off) = self.find_block(addr, n, false, "read")?;
        Ok(self.blocks[idx].data[off..off + n].to_vec())
    }

    fn write_bytes(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Flow> {
        let n = bytes.len();
        if n == 0 {
            return Ok(());
        }
        let (idx, off) = self.find_block(addr, n, true, "write")?;
        self.blocks[idx].data[off..off + n].copy_from_slice(bytes);
        Ok(())
    }

    fn fill_bytes(&mut self, addr: u64, byte: u8, n: usize) -> Result<(), Flow> {
        if n == 0 {
            return Ok(());
        }
        let (idx, off) = self.find_block(addr, n, true, "memset")?;
        self.blocks[idx].data[off..off + n].fill(byte);
        Ok(())
    }

    fn decode_scalar(&self, ty: CoreType, slice: &[u8]) -> Result<InterpVal, Flow> {
        match ty {
            CoreType::I1 => Ok(InterpVal::Int((slice[0] & 1) as i128, CoreType::I1)),
            CoreType::I8 => Ok(InterpVal::Int(slice[0] as i128, CoreType::I8)),
            CoreType::I16 => Ok(InterpVal::Int(
                u16::from_le_bytes([slice[0], slice[1]]) as i128,
                CoreType::I16,
            )),
            CoreType::I32 => Ok(InterpVal::Int(
                u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as i128,
                CoreType::I32,
            )),
            CoreType::I64 => Ok(InterpVal::Int(
                u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]) as i128,
                CoreType::I64,
            )),
            CoreType::F64 => Ok(InterpVal::Float(f64::from_le_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]))),
            CoreType::Ptr => {
                let p = if self.ptr_size == 4 {
                    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64
                } else {
                    u64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ])
                };
                Ok(InterpVal::Ptr(p))
            }
            _ => Err(Flow::Error(format!("unsupported load type: {:?}", ty))),
        }
    }

    fn encode_scalar(&self, ty: CoreType, val: &InterpVal, out: &mut [u8]) -> Result<(), Flow> {
        match ty {
            CoreType::I1 => {
                let v = extract_int(val)?;
                out[0] = (v & 1) as u8;
                Ok(())
            }
            CoreType::I8 => {
                let v = extract_int(val)?;
                out[0] = (v & 0xff) as u8;
                Ok(())
            }
            CoreType::I16 => {
                let v = extract_int(val)?;
                out[..2].copy_from_slice(&(v as u16).to_le_bytes());
                Ok(())
            }
            CoreType::I32 => {
                let v = extract_int(val)?;
                out[..4].copy_from_slice(&(v as u32).to_le_bytes());
                Ok(())
            }
            CoreType::I64 => {
                let v = extract_int(val)?;
                out[..8].copy_from_slice(&(v as u64).to_le_bytes());
                Ok(())
            }
            CoreType::F64 => {
                let f = extract_float(val)?;
                out[..8].copy_from_slice(&f.to_le_bytes());
                Ok(())
            }
            CoreType::Ptr => {
                let p = self.mask_ptr(extract_ptr(val)?);
                if self.ptr_size == 4 {
                    out[..4].copy_from_slice(&(p as u32).to_le_bytes());
                } else {
                    out[..8].copy_from_slice(&p.to_le_bytes());
                }
                Ok(())
            }
            _ => Err(Flow::Error(format!("unsupported store type: {:?}", ty))),
        }
    }

    fn load_val(&self, ty: CoreType, addr: u64) -> Result<InterpVal, Flow> {
        if ty.is_mask_vec() || ty == CoreType::Void {
            return Err(Flow::Error(format!("cannot load type {:?}", ty)));
        }
        let nbytes = ty.byte_size(self.ptr_size).map_err(Flow::Error)?;
        let (idx, off) = self.find_block(addr, nbytes, false, "load")?;
        let slice = &self.blocks[idx].data[off..off + nbytes];
        if let Some((elem, lanes)) = ty.vec_info() {
            let eb = elem.byte_size(self.ptr_size).map_err(Flow::Error)?;
            let mut elems = Vec::with_capacity(lanes);
            for i in 0..lanes {
                elems.push(self.decode_scalar(elem, &slice[i * eb..(i + 1) * eb])?);
            }
            Ok(InterpVal::Vec(elems, ty))
        } else {
            self.decode_scalar(ty, slice)
        }
    }

    fn store_val(&mut self, ty: CoreType, addr: u64, val: &InterpVal) -> Result<(), Flow> {
        if ty.is_mask_vec() || ty == CoreType::Void {
            return Err(Flow::Error(format!("cannot store type {:?}", ty)));
        }
        let nbytes = ty.byte_size(self.ptr_size).map_err(Flow::Error)?;
        let mut buf = vec![0u8; nbytes];
        if let Some((elem, lanes)) = ty.vec_info() {
            let elems = extract_vec(val, lanes)?;
            let eb = elem.byte_size(self.ptr_size).map_err(Flow::Error)?;
            for (i, ev) in elems.iter().enumerate() {
                self.encode_scalar(elem, ev, &mut buf[i * eb..(i + 1) * eb])?;
            }
        } else {
            self.encode_scalar(ty, val, &mut buf)?;
        }
        let (idx, off) = self.find_block(addr, nbytes, true, "store")?;
        self.blocks[idx].data[off..off + nbytes].copy_from_slice(&buf);
        Ok(())
    }

    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), Flow> {
        self.write_bytes(addr, &v.to_le_bytes())
    }
}

// ============================================================================
// Value Extraction & Normalization Helpers
// ============================================================================

fn extract_int(val: &InterpVal) -> Result<i128, Flow> {
    match val {
        InterpVal::Int(n, _) => Ok(*n),
        other => Err(Flow::Error(format!("expected integer value, got {:?}", other))),
    }
}

fn extract_int_with_bits(val: &InterpVal) -> Result<(i128, u32), Flow> {
    match val {
        InterpVal::Int(n, ty) => {
            let w = ty
                .int_bits()
                .ok_or_else(|| Flow::Error(format!("non-integer Int tag {:?}", ty)))?;
            Ok((mask_unsigned(w, *n), w))
        }
        other => Err(Flow::Error(format!("expected integer value, got {:?}", other))),
    }
}

fn extract_int_or_ptr(val: &InterpVal) -> Result<i128, Flow> {
    match val {
        InterpVal::Int(n, _) => Ok(*n),
        InterpVal::Ptr(p) => Ok(*p as i128),
        other => Err(Flow::Error(format!(
            "expected integer or pointer value, got {:?}",
            other
        ))),
    }
}

fn extract_ptr(val: &InterpVal) -> Result<u64, Flow> {
    match val {
        InterpVal::Ptr(p) => Ok(*p),
        other => Err(Flow::Error(format!("expected pointer value, got {:?}", other))),
    }
}

fn extract_float(val: &InterpVal) -> Result<f64, Flow> {
    match val {
        InterpVal::Float(f) => Ok(*f),
        other => Err(Flow::Error(format!("expected float value, got {:?}", other))),
    }
}

fn extract_vec(val: &InterpVal, expected_lanes: usize) -> Result<&[InterpVal], Flow> {
    match val {
        InterpVal::Vec(elems, _) => {
            if elems.len() == expected_lanes {
                Ok(elems.as_slice())
            } else {
                Err(Flow::Error(format!(
                    "expected vector of length {}, got {}",
                    expected_lanes,
                    elems.len()
                )))
            }
        }
        other => Err(Flow::Error(format!(
            "expected vector of length {}, got {:?}",
            expected_lanes, other
        ))),
    }
}

fn int_to_usize_checked(v: i128, who: &str) -> Result<usize, Flow> {
    if v < 0 {
        return Err(Flow::Trap(format!("{}: negative size {}", who, v)));
    }
    usize::try_from(v).map_err(|_| Flow::Trap(format!("{}: size {} out of range", who, v)))
}

// ============================================================================
// Native Single-Threaded Actor State
// ============================================================================

struct ActorMsg {
    deliver: u64,
    env_ptr: u64,
    reply_buf: u64,
}

struct ActorState {
    self_ptr: u64,
    drop_fn: u64,
    refcount: u64,
    stopped: bool,
    busy: bool,
    queue: VecDeque<ActorMsg>,
    ready: bool,
}

fn actor_splitmix64(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

// ============================================================================
// Core IR Interpreter Engine
// ============================================================================

struct Interpreter<'a> {
    prog: &'a CoreProg,
    fn_map: HashMap<&'a str, &'a CoreFn>,
    dt_map: HashMap<&'a str, &'a CoreDispatchTable>,
    opts: &'a InterpOptions,
    mem: InterpMem,
    steps_remaining: usize,
    call_depth: usize,
    fn_addresses: HashMap<String, u64>,
    callbacks: HashMap<u64, String>,
    epoch_depth: usize,
    epoch_retired: Vec<(u64, u64)>,
    epoch_retired_cnt: u64,
    epoch_reclaimed_cnt: u64,
    actors: HashMap<u64, ActorState>,
    actor_depth: usize,
    actor_cur: Option<u64>,
    actor_ready: Vec<u64>,
    actor_sim_mode: bool,
    actor_sim_rng: u64,
    c_import_cb: Option<CImportHandler<'a>>,
    // Coverage-guided & DST state
    cov_enabled: bool,
    cov_map: Vec<u8>,
    cov_prev: u32,
    cmp_map: Vec<u8>,
    cmp_log: Vec<(u64, u64)>,
    cov_edge_ids: HashMap<usize, u32>,
    cov_cmp_ids: HashMap<usize, u32>,
    cur_fn_instrumented: bool,
    dst_state_map: Vec<u8>,
    dst_max_map: HashMap<u64, u64>,
    dst_min_map: HashMap<u64, u64>,
    dst_assert_fail: Option<String>,
    dst_seen_true: HashSet<u64>,
    dst_expected: HashMap<u64, (i32, String)>,
    dst_new_hit_trial: bool,
    dst_events: Vec<(u64, u64, String, i64, i64)>,
    dst_trace: bool,
    dst_swarm_mask: u64,
}

/// Comparison-distance proximity score in `1..=128` (`128` for exact match `a == b`),
/// combining matching bits (`64 - popcount(a ^ b)`), common leading bits (`clz(a ^ b)`),
/// and arithmetic closeness (`clz(|a - b|)`).
#[inline]
pub fn cov_cmp_proximity(a: u64, b: u64) -> u8 {
    let x = a ^ b;
    if x == 0 {
        return 128;
    }
    let matching = 64 - x.count_ones();
    let prefix = x.leading_zeros();
    let diff = a.abs_diff(b);
    let close = diff.leading_zeros();
    let score = matching + prefix.max(close);
    (score.min(126) + 1) as u8
}

impl<'a> Interpreter<'a> {
    fn new(prog: &'a CoreProg, opts: &'a InterpOptions) -> Self {
        let mut fn_map = HashMap::with_capacity(prog.fns.len());
        for f in &prog.fns {
            fn_map.insert(f.name.as_str(), f);
        }
        let mut dt_map = HashMap::with_capacity(prog.dispatch_tables.len());
        for dt in &prog.dispatch_tables {
            dt_map.insert(dt.name.as_str(), dt);
        }
        Self {
            prog,
            fn_map,
            dt_map,
            opts,
            mem: InterpMem::new(opts.ptr_size),
            steps_remaining: opts.step_limit,
            call_depth: 0,
            fn_addresses: HashMap::new(),
            callbacks: HashMap::new(),
            epoch_depth: 0,
            epoch_retired: Vec::new(),
            epoch_retired_cnt: 0,
            epoch_reclaimed_cnt: 0,
            actors: HashMap::new(),
            actor_depth: 0,
            actor_cur: None,
            actor_ready: Vec::new(),
            actor_sim_mode: false,
            actor_sim_rng: 0x9e3779b97f4a7c15,
            c_import_cb: None,
            cov_enabled: false,
            cov_map: Vec::new(),
            cov_prev: 0,
            cmp_map: Vec::new(),
            cmp_log: Vec::new(),
            cov_edge_ids: HashMap::new(),
            cov_cmp_ids: HashMap::new(),
            cur_fn_instrumented: false,
            dst_state_map: Vec::new(),
            dst_max_map: HashMap::new(),
            dst_min_map: HashMap::new(),
            dst_assert_fail: None,
            dst_seen_true: HashSet::new(),
            dst_expected: HashMap::new(),
            dst_new_hit_trial: false,
            dst_events: Vec::new(),
            dst_trace: false,
            dst_swarm_mask: u64::MAX,
        }
    }

    fn set_cov_enabled(&mut self, enabled: bool) {
        self.cov_enabled = enabled;
        if enabled {
            if self.cov_map.is_empty() {
                self.cov_map = vec![0u8; 65536];
            }
            if self.cmp_map.is_empty() {
                self.cmp_map = vec![0u8; 4096];
            }
            if self.cov_edge_ids.is_empty() && self.cov_cmp_ids.is_empty() {
                for f in &self.prog.fns {
                    if !should_instrument_core_fn(f) {
                        continue;
                    }
                    let mut bb_counter: u32 = 1; // 0 reserved for fn entry
                    let mut cmp_counter: u32 = 0;
                    let fn_name = f.name.as_str();
                    walk_core_expr(&f.body, &mut |e| match e {
                        CoreExpr::If {
                            then_br, else_br, ..
                        } => {
                            let tid = cov_hash_id(fn_name, bb_counter);
                            bb_counter = bb_counter.wrapping_add(1);
                            let eid = cov_hash_id(fn_name, bb_counter);
                            bb_counter = bb_counter.wrapping_add(1);
                            self.cov_edge_ids
                                .insert(then_br.as_ref() as *const CoreExpr as usize, tid);
                            self.cov_edge_ids
                                .insert(else_br.as_ref() as *const CoreExpr as usize, eid);
                        }
                        CoreExpr::Switch { cases, default, .. } => {
                            for (_, arm) in cases {
                                let aid = cov_hash_id(fn_name, bb_counter);
                                bb_counter = bb_counter.wrapping_add(1);
                                self.cov_edge_ids
                                    .insert(arm as *const CoreExpr as usize, aid);
                            }
                            let did = cov_hash_id(fn_name, bb_counter);
                            bb_counter = bb_counter.wrapping_add(1);
                            self.cov_edge_ids
                                .insert(default.as_ref() as *const CoreExpr as usize, did);
                        }
                        CoreExpr::Loop { body, .. } => {
                            let lid = cov_hash_id(fn_name, bb_counter);
                            bb_counter = bb_counter.wrapping_add(1);
                            self.cov_edge_ids
                                .insert(body.as_ref() as *const CoreExpr as usize, lid);
                        }
                        CoreExpr::BinOp { op, ty, .. } => {
                            if matches!(
                                op,
                                CoreBinOp::Eq
                                    | CoreBinOp::Ne
                                    | CoreBinOp::ULt
                                    | CoreBinOp::ULe
                                    | CoreBinOp::UGt
                                    | CoreBinOp::UGe
                                    | CoreBinOp::SLt
                                    | CoreBinOp::SLe
                                    | CoreBinOp::SGt
                                    | CoreBinOp::SGe
                            ) && matches!(
                                ty,
                                CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64
                            ) {
                                let cid = cov_hash_id(fn_name, cmp_counter ^ 0x5A5A_0000);
                                cmp_counter = cmp_counter.wrapping_add(1);
                                self.cov_cmp_ids
                                    .insert(e as *const CoreExpr as usize, cid);
                            }
                        }
                        _ => {}
                    });
                }
            }
        }
    }

    #[inline]
    fn record_cov_edge_id(&mut self, bb_id: u32) {
        let idx = ((self.cov_prev ^ bb_id) & 0xFFFF) as usize;
        if let Some(slot) = self.cov_map.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }
        self.cov_prev = bb_id >> 1;
    }

    #[inline]
    fn record_cov_expr_edge(&mut self, e: &CoreExpr) {
        if self.cov_enabled && self.cur_fn_instrumented {
            let key = e as *const CoreExpr as usize;
            if let Some(&bb_id) = self.cov_edge_ids.get(&key) {
                self.record_cov_edge_id(bb_id);
            }
        }
    }

    #[inline]
    fn record_cov_cmp_site(&mut self, e: &CoreExpr, a: u64, b: u64) {
        if self.cov_enabled && self.cur_fn_instrumented {
            let key = e as *const CoreExpr as usize;
            if let Some(&site_id) = self.cov_cmp_ids.get(&key) {
                let idx = (site_id as usize) & 4095;
                let score = cov_cmp_proximity(a, b);
                if let Some(slot) = self.cmp_map.get_mut(idx) {
                    if score > *slot {
                        *slot = score;
                        if a != b && self.cmp_log.len() < 64 {
                            self.cmp_log.push((a, b));
                        }
                    }
                }
            }
        }
    }

    fn read_dst_utf8(&self, ptr: u64, len: u64, max_len: usize, fallback: String) -> String {
        if ptr == 0 || len == 0 {
            return fallback;
        }
        let n = (len as usize).min(max_len);
        match self.mem.find_block(ptr, n, false, "bedrock_dst string") {
            Ok((idx, off)) => {
                let slice = &self.mem.blocks[idx].data[off..off + n];
                String::from_utf8_lossy(slice).into_owned()
            }
            Err(_) => fallback,
        }
    }

    #[inline]
    fn tick(&mut self) -> Result<(), Flow> {
        if self.steps_remaining == 0 {
            return Err(Flow::Error("interpreter step limit exceeded".to_string()));
        }
        self.steps_remaining -= 1;
        Ok(())
    }

    #[inline]
    fn type_width(&self, ty: CoreType) -> Result<u32, Flow> {
        if let Some(w) = ty.int_bits() {
            Ok(w)
        } else if ty == CoreType::Ptr {
            Ok(self.mem.ptr_bits())
        } else {
            Err(Flow::Error(format!(
                "not an integer or pointer type: {:?}",
                ty
            )))
        }
    }

    fn normalize_val(&self, ty: CoreType, val: InterpVal) -> Result<InterpVal, Flow> {
        if let Some((elem, lanes)) = ty.vec_info() {
            match val {
                InterpVal::Vec(elems, _) => {
                    if elems.len() != lanes {
                        return Err(Flow::Error(format!(
                            "expected vector of length {} for {:?}, got {}",
                            lanes,
                            ty,
                            elems.len()
                        )));
                    }
                    let mut out = Vec::with_capacity(lanes);
                    for ev in elems {
                        out.push(self.normalize_val(elem, ev)?);
                    }
                    return Ok(InterpVal::Vec(out, ty));
                }
                other => {
                    return Err(Flow::Error(format!(
                        "expected vector for {:?}, got {:?}",
                        ty, other
                    )));
                }
            }
        }
        match ty {
            CoreType::I1 | CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64 => {
                let w = ty.int_bits().unwrap();
                match val {
                    InterpVal::Int(n, _) => Ok(InterpVal::Int(mask_unsigned(w, n), ty)),
                    other => Err(Flow::Error(format!(
                        "expected integer for {:?}, got {:?}",
                        ty, other
                    ))),
                }
            }
            CoreType::Ptr => match val {
                InterpVal::Ptr(p) => Ok(InterpVal::Ptr(self.mem.mask_ptr(p))),
                other => Err(Flow::Error(format!(
                    "expected pointer for Ptr, got {:?}",
                    other
                ))),
            },
            CoreType::F64 => match val {
                InterpVal::Float(f) => Ok(InterpVal::Float(f)),
                other => Err(Flow::Error(format!(
                    "expected float for F64, got {:?}",
                    other
                ))),
            },
            CoreType::Void => Ok(InterpVal::Void),
            _ => unreachable!(),
        }
    }

    fn normalize_multi_result(
        &self,
        res_tys: &[CoreType],
        vals: Vec<InterpVal>,
    ) -> Result<EvalVal, Flow> {
        if res_tys.is_empty() {
            if vals.is_empty() || (vals.len() == 1 && vals[0] == InterpVal::Void) {
                Ok(EvalVal::Void)
            } else if vals.len() == 1 {
                Ok(EvalVal::One(vals.into_iter().next().unwrap()))
            } else {
                Ok(EvalVal::Many(vals))
            }
        } else if res_tys.len() == 1 {
            if vals.len() != 1 {
                return Err(Flow::Error(format!(
                    "break arity mismatch: got {}, expected 1",
                    vals.len()
                )));
            }
            Ok(EvalVal::One(
                self.normalize_val(res_tys[0], vals.into_iter().next().unwrap())?,
            ))
        } else {
            if vals.len() != res_tys.len() {
                return Err(Flow::Error(format!(
                    "break arity mismatch: got {}, expected {}",
                    vals.len(),
                    res_tys.len()
                )));
            }
            let mut out = Vec::with_capacity(vals.len());
            for (&t, v) in res_tys.iter().zip(vals.into_iter()) {
                out.push(self.normalize_val(t, v)?);
            }
            Ok(EvalVal::Many(out))
        }
    }

    fn callback_address(&mut self, name: &str) -> u64 {
        if let Some(&addr) = self.fn_addresses.get(name) {
            return addr;
        }
        let base = if self.opts.ptr_size == 4 {
            CALLBACK_BASE_ADDR_32
        } else {
            CALLBACK_BASE_ADDR_64
        };
        let addr = base + self.fn_addresses.len() as u64;
        self.fn_addresses.insert(name.to_string(), addr);
        self.callbacks.insert(addr, name.to_string());
        addr
    }

    fn invoke_callback(
        &mut self,
        fn_addr: u64,
        args: &[InterpVal],
        who: &str,
    ) -> Result<Vec<InterpVal>, Flow> {
        self.invoke_callback_typed(fn_addr, args, CoreType::Void, who)
    }

    fn invoke_callback_typed(
        &mut self,
        fn_addr: u64,
        args: &[InterpVal],
        ret_type: CoreType,
        who: &str,
    ) -> Result<Vec<InterpVal>, Flow> {
        if fn_addr == 0 {
            return Err(Flow::Trap(format!("{}: null function pointer call", who)));
        }
        let Some(fn_name) = self.callbacks.get(&fn_addr).cloned() else {
            return Err(Flow::Trap(format!(
                "{}: invalid callback function pointer 0x{:x}",
                who, fn_addr
            )));
        };
        if self.fn_map.contains_key(fn_name.as_str()) {
            self.call_core_fn(&fn_name, args)
        } else {
            let v = self.call_c_builtin(&fn_name, args, ret_type)?;
            if v == InterpVal::Void {
                Ok(Vec::new())
            } else {
                Ok(vec![v])
            }
        }
    }

    fn call_core_fn(
        &mut self,
        fn_name: &str,
        arg_vals: &[InterpVal],
    ) -> Result<Vec<InterpVal>, Flow> {
        if self.call_depth >= MAX_CALL_DEPTH {
            return Err(Flow::Error(format!(
                "interpreter call stack limit exceeded ({}) calling `{}`",
                MAX_CALL_DEPTH, fn_name
            )));
        }
        self.call_depth += 1;
        let saved_cov_inst = self.cur_fn_instrumented;
        let mut cur_name: String = fn_name.to_string();
        let mut cur_args: Vec<InterpVal> = arg_vals.to_vec();
        let res = loop {
            if let Err(e) = self.tick() {
                break Err(e);
            }
            let Some(&func) = self.fn_map.get(cur_name.as_str()) else {
                break Err(Flow::Error(format!(
                    "unknown Core IR function `{}`",
                    cur_name
                )));
            };
            self.cur_fn_instrumented = self.cov_enabled && should_instrument_core_fn(func);
            if self.cur_fn_instrumented {
                let entry_id = cov_hash_id(&func.name, 0);
                self.record_cov_edge_id(entry_id);
            }
            if cur_args.len() != func.params.len() {
                break Err(Flow::Error(format!(
                    "arity mismatch calling `{}`: got {}, expected {}",
                    cur_name,
                    cur_args.len(),
                    func.params.len()
                )));
            }
            let mut env: HashMap<String, InterpVal> =
                HashMap::with_capacity(func.params.len() + 8);
            let mut norm_err: Option<Flow> = None;
            for ((pname, pty), val) in func.params.iter().zip(cur_args.into_iter()) {
                match self.normalize_val(*pty, val) {
                    Ok(nv) => {
                        env.insert(pname.clone(), nv);
                    }
                    Err(e) => {
                        norm_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = norm_err {
                break Err(e);
            }

            let mut frame_slots: Vec<u64> = Vec::new();
            let eval_res = self.eval_expr(&func.body, &mut env, &mut frame_slots);

            // Free all stack slots belonging to this frame on every exit path (including TailCall!).
            let mut free_err: Option<Flow> = None;
            for ptr in frame_slots.into_iter().rev() {
                if let Err(e) = self.mem.free_block(ptr) {
                    if free_err.is_none() {
                        free_err = Some(e);
                    }
                }
            }
            if let Some(e) = free_err {
                break Err(e);
            }

            let raw_ret: Vec<InterpVal> = match eval_res {
                Ok(ev) => {
                    if func.ret_types.is_empty() {
                        Vec::new()
                    } else {
                        match ev.into_vec(func.ret_types.len()) {
                            Ok(v) => v,
                            Err(e) => break Err(e),
                        }
                    }
                }
                Err(Flow::TailCall(next_fn, next_args)) => {
                    cur_name = next_fn;
                    cur_args = next_args;
                    continue;
                }
                Err(Flow::Return(vs)) => {
                    if func.ret_types.is_empty() {
                        if vs.is_empty() || (vs.len() == 1 && vs[0] == InterpVal::Void) {
                            Vec::new()
                        } else {
                            break Err(Flow::Error(format!(
                                "void function `{}` returned {} value(s)",
                                cur_name,
                                vs.len()
                            )));
                        }
                    } else {
                        vs
                    }
                }
                Err(Flow::Trap(msg)) => break Err(Flow::Trap(msg)),
                Err(Flow::Error(msg)) => break Err(Flow::Error(msg)),
                Err(Flow::Continue { .. }) => {
                    break Err(Flow::Error(format!(
                        "continue outside of loop in `{}`",
                        cur_name
                    )));
                }
                Err(Flow::Break { .. }) => {
                    break Err(Flow::Error(format!(
                        "break outside of loop in `{}`",
                        cur_name
                    )));
                }
            };

            if raw_ret.len() != func.ret_types.len() {
                break Err(Flow::Error(format!(
                    "return arity mismatch in `{}`: got {}, expected {}",
                    cur_name,
                    raw_ret.len(),
                    func.ret_types.len()
                )));
            }

            let mut out = Vec::with_capacity(raw_ret.len());
            let mut ret_err: Option<Flow> = None;
            for (&rty, v) in func.ret_types.iter().zip(raw_ret.into_iter()) {
                match self.normalize_val(rty, v) {
                    Ok(nv) => out.push(nv),
                    Err(e) => {
                        ret_err = Some(e);
                        break;
                    }
                }
            }
            break match ret_err {
                Some(e) => Err(e),
                None => Ok(out),
            };
        };
        self.cur_fn_instrumented = saved_cov_inst;
        self.call_depth -= 1;
        res
    }

    fn eval_single(
        &mut self,
        e: &CoreExpr,
        env: &mut HashMap<String, InterpVal>,
        frame_slots: &mut Vec<u64>,
    ) -> Result<InterpVal, Flow> {
        self.eval_expr(e, env, frame_slots)?.into_single()
    }

    fn eval_atom(
        &mut self,
        atom: &CoreAtom,
        env: &HashMap<String, InterpVal>,
    ) -> Result<InterpVal, Flow> {
        match atom {
            CoreAtom::Var(name, _) => env
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| Flow::Error(format!("unbound variable `{}`", name))),
            CoreAtom::Int(val, ty) => {
                if let Some(w) = ty.int_bits() {
                    Ok(InterpVal::Int(mask_unsigned(w, *val), *ty))
                } else if *ty == CoreType::Ptr {
                    Ok(InterpVal::Ptr(
                        mask_unsigned(self.mem.ptr_bits(), *val) as u64,
                    ))
                } else {
                    Err(Flow::Error(format!(
                        "invalid integer atom type: {:?}",
                        ty
                    )))
                }
            }
            CoreAtom::Float(f) => Ok(InterpVal::Float(*f)),
            CoreAtom::Null => Ok(InterpVal::Ptr(0)),
            CoreAtom::Undef(ty) | CoreAtom::Poison(ty) => Ok(zero_val(*ty)),
            CoreAtom::FnPtr(name) => Ok(InterpVal::Ptr(self.callback_address(name))),
        }
    }

    fn eval_expr(
        &mut self,
        e: &CoreExpr,
        env: &mut HashMap<String, InterpVal>,
        frame_slots: &mut Vec<u64>,
    ) -> Result<EvalVal, Flow> {
        self.tick()?;
        match e {
            CoreExpr::Atom(atom) => Ok(EvalVal::One(self.eval_atom(atom, env)?)),

            CoreExpr::Let {
                name,
                ty,
                rhs,
                body,
                ..
            } => {
                let v = self.eval_single(rhs, env, frame_slots)?;
                let nv = if *ty == CoreType::Void {
                    InterpVal::Void
                } else {
                    self.normalize_val(*ty, v)?
                };
                let prev = env.insert(name.clone(), nv);
                let res = self.eval_expr(body, env, frame_slots);
                match prev {
                    Some(old) => {
                        env.insert(name.clone(), old);
                    }
                    None => {
                        env.remove(name.as_str());
                    }
                }
                res
            }

            CoreExpr::LetValues {
                names,
                tys,
                rhs,
                body,
                ..
            } => {
                if names.len() != tys.len() {
                    return Err(Flow::Error(
                        "let-values names/tys length mismatch".to_string(),
                    ));
                }
                let raw = self.eval_expr(rhs, env, frame_slots)?;
                let vals = raw.into_vec(names.len())?;
                let mut norm_vals = Vec::with_capacity(vals.len());
                for (&t, v) in tys.iter().zip(vals.into_iter()) {
                    let nv = if t == CoreType::Void {
                        InterpVal::Void
                    } else {
                        self.normalize_val(t, v)?
                    };
                    norm_vals.push(nv);
                }
                let mut saved: Vec<(&str, Option<InterpVal>)> = Vec::with_capacity(names.len());
                for (n, nv) in names.iter().zip(norm_vals.into_iter()) {
                    let prev = env.insert(n.clone(), nv);
                    saved.push((n.as_str(), prev));
                }
                let res = self.eval_expr(body, env, frame_slots);
                for (n, prev) in saved.into_iter().rev() {
                    match prev {
                        Some(old) => {
                            env.insert(n.to_string(), old);
                        }
                        None => {
                            env.remove(n);
                        }
                    }
                }
                res
            }

            CoreExpr::Begin { exprs, .. } => {
                let Some((last, init)) = exprs.split_last() else {
                    return Ok(EvalVal::Void);
                };
                for x in init {
                    self.eval_expr(x, env, frame_slots)?;
                }
                self.eval_expr(last, env, frame_slots)
            }

            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => {
                let c = self.eval_single(cond, env, frame_slots)?;
                if extract_int(&c)? != 0 {
                    self.record_cov_expr_edge(then_br);
                    self.eval_expr(then_br, env, frame_slots)
                } else {
                    self.record_cov_expr_edge(else_br);
                    self.eval_expr(else_br, env, frame_slots)
                }
            }

            CoreExpr::Switch {
                ty,
                val,
                cases,
                default,
                ..
            } => {
                let w = ty
                    .int_bits()
                    .ok_or_else(|| Flow::Error(format!("non-integer switch type {:?}", ty)))?;
                let raw = self.eval_single(val, env, frame_slots)?;
                let v = extract_int(&self.normalize_val(*ty, raw)?)?;
                for (ks, arm) in cases {
                    if ks.iter().any(|k| mask_unsigned(w, *k) == v) {
                        self.record_cov_expr_edge(arm);
                        return self.eval_expr(arm, env, frame_slots);
                    }
                }
                self.record_cov_expr_edge(default);
                self.eval_expr(default, env, frame_slots)
            }

            CoreExpr::Loop {
                label,
                bindings,
                body,
                res_tys,
                ..
            } => {
                let mut init_vals = Vec::with_capacity(bindings.len());
                for (_, ty, init_e) in bindings {
                    let v = self.eval_single(init_e, env, frame_slots)?;
                    init_vals.push(self.normalize_val(*ty, v)?);
                }
                let mut saved: Vec<(&str, Option<InterpVal>)> = Vec::with_capacity(bindings.len());
                for ((name, _, _), val) in bindings.iter().zip(init_vals.into_iter()) {
                    let prev = env.insert(name.clone(), val);
                    saved.push((name.as_str(), prev));
                }

                let loop_res = loop {
                    self.record_cov_expr_edge(body);
                    match self.eval_expr(body, env, frame_slots) {
                        Ok(res) => break Ok(res),
                        Err(Flow::Continue {
                            label: cont_lbl,
                            args,
                        }) => {
                            let matches_here = match (&cont_lbl, label) {
                                (None, _) => true,
                                (Some(cl), Some(ll)) => cl == ll,
                                (Some(_), None) => false,
                            };
                            if !matches_here {
                                break Err(Flow::Continue {
                                    label: cont_lbl,
                                    args,
                                });
                            }
                            if args.len() != bindings.len() {
                                break Err(Flow::Error(format!(
                                    "continue arity mismatch: got {}, expected {}",
                                    args.len(),
                                    bindings.len()
                                )));
                            }
                            let mut next_vals = Vec::with_capacity(bindings.len());
                            let mut err = None;
                            for ((_, ty, _), a) in bindings.iter().zip(args.into_iter()) {
                                match self.normalize_val(*ty, a) {
                                    Ok(nv) => next_vals.push(nv),
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = err {
                                break Err(e);
                            }
                            if let Err(e) = self.tick() {
                                break Err(e);
                            }
                            for ((name, _, _), nv) in bindings.iter().zip(next_vals.into_iter()) {
                                env.insert(name.clone(), nv);
                            }
                        }
                        Err(Flow::Break {
                            label: brk_lbl,
                            vals,
                        }) => {
                            let matches_here = match (&brk_lbl, label) {
                                (None, _) => true,
                                (Some(bl), Some(ll)) => bl == ll,
                                (Some(_), None) => false,
                            };
                            if matches_here {
                                break self.normalize_multi_result(res_tys, vals);
                            } else {
                                break Err(Flow::Break {
                                    label: brk_lbl,
                                    vals,
                                });
                            }
                        }
                        Err(other) => break Err(other),
                    }
                };

                for (name, prev) in saved.into_iter().rev() {
                    match prev {
                        Some(old) => {
                            env.insert(name.to_string(), old);
                        }
                        None => {
                            env.remove(name);
                        }
                    }
                }
                loop_res
            }

            CoreExpr::Continue { label, args, .. } => {
                let mut evs = Vec::with_capacity(args.len());
                for a in args {
                    evs.push(self.eval_single(a, env, frame_slots)?);
                }
                Err(Flow::Continue {
                    label: label.clone(),
                    args: evs,
                })
            }

            CoreExpr::Break { label, vals, .. } => {
                let mut evs = Vec::with_capacity(vals.len());
                for v in vals {
                    evs.push(self.eval_single(v, env, frame_slots)?);
                }
                Err(Flow::Break {
                    label: label.clone(),
                    vals: evs,
                })
            }

            CoreExpr::Return { vals, .. } => {
                let mut evs = Vec::with_capacity(vals.len());
                for v in vals {
                    evs.push(self.eval_single(v, env, frame_slots)?);
                }
                Err(Flow::Return(evs))
            }

            CoreExpr::Trap { msg, .. } => Err(Flow::Trap(msg.clone())),

            CoreExpr::Unreachable { .. } => Err(Flow::Trap("unreachable".to_string())),

            CoreExpr::Assume { cond, loc } => {
                let c = self.eval_single(cond, env, frame_slots)?;
                if extract_int(&c)? == 0 {
                    return Err(Flow::Trap(format!("assumption failed at {}", loc)));
                }
                Ok(EvalVal::Void)
            }

            CoreExpr::BinOp {
                op, ty, lhs, rhs, ..
            } => {
                let lv = self.eval_single(lhs, env, frame_slots)?;
                let rv = self.eval_single(rhs, env, frame_slots)?;
                if self.cov_enabled
                    && self.cur_fn_instrumented
                    && matches!(
                        op,
                        CoreBinOp::Eq
                            | CoreBinOp::Ne
                            | CoreBinOp::ULt
                            | CoreBinOp::ULe
                            | CoreBinOp::UGt
                            | CoreBinOp::UGe
                            | CoreBinOp::SLt
                            | CoreBinOp::SLe
                            | CoreBinOp::SGt
                            | CoreBinOp::SGe
                    )
                    && matches!(
                        ty,
                        CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64
                    )
                {
                    if let (Ok(li), Ok(ri)) = (extract_int(&lv), extract_int(&rv)) {
                        let w = ty.int_bits().unwrap_or(64);
                        let lu = mask_unsigned(w, li) as u64;
                        let ru = mask_unsigned(w, ri) as u64;
                        self.record_cov_cmp_site(e, lu, ru);
                    }
                }
                Ok(EvalVal::One(self.eval_binop(*op, *ty, &lv, &rv)?))
            }

            CoreExpr::UnOp {
                op,
                from_ty,
                to_ty,
                arg,
                ..
            } => {
                let av = self.eval_single(arg, env, frame_slots)?;
                Ok(EvalVal::One(self.eval_unop(*op, *from_ty, *to_ty, av)?))
            }

            CoreExpr::VSelect {
                val_ty,
                mask,
                a,
                b,
                ..
            } => {
                let mv = self.eval_single(mask, env, frame_slots)?;
                let av = self.eval_single(a, env, frame_slots)?;
                let bv = self.eval_single(b, env, frame_slots)?;
                let (_, lanes) = val_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vselect requires vector type, got {:?}", val_ty))
                })?;
                let ms = extract_vec(&mv, lanes)?;
                let as_ = extract_vec(&av, lanes)?;
                let bs = extract_vec(&bv, lanes)?;
                let mut out = Vec::with_capacity(lanes);
                for i in 0..lanes {
                    if extract_int(&ms[i])? != 0 {
                        out.push(as_[i].clone());
                    } else {
                        out.push(bs[i].clone());
                    }
                }
                Ok(EvalVal::One(InterpVal::Vec(out, *val_ty)))
            }

            CoreExpr::VExtract {
                vec_ty, vec, idx, ..
            } => {
                let vv = self.eval_single(vec, env, frame_slots)?;
                let iv = self.eval_single(idx, env, frame_slots)?;
                let (_, lanes) = vec_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vextract requires vector type, got {:?}", vec_ty))
                })?;
                let elems = extract_vec(&vv, lanes)?;
                let i = extract_int(&iv)?;
                if i < 0 || i >= lanes as i128 {
                    return Err(Flow::Trap("SIMD lane index out of bounds".to_string()));
                }
                Ok(EvalVal::One(elems[i as usize].clone()))
            }

            CoreExpr::VInsert {
                vec_ty,
                vec,
                idx,
                val,
                ..
            } => {
                let vv = self.eval_single(vec, env, frame_slots)?;
                let iv = self.eval_single(idx, env, frame_slots)?;
                let xv = self.eval_single(val, env, frame_slots)?;
                let (elem_ty, lanes) = vec_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vinsert requires vector type, got {:?}", vec_ty))
                })?;
                let mut elems = extract_vec(&vv, lanes)?.to_vec();
                let i = extract_int(&iv)?;
                if i < 0 || i >= lanes as i128 {
                    return Err(Flow::Trap("SIMD lane index out of bounds".to_string()));
                }
                elems[i as usize] = self.normalize_val(elem_ty, xv)?;
                Ok(EvalVal::One(InterpVal::Vec(elems, *vec_ty)))
            }

            CoreExpr::VShuffle {
                in_ty,
                out_ty,
                v1,
                v2,
                indices,
                ..
            } => {
                let av = self.eval_single(v1, env, frame_slots)?;
                let bv = self.eval_single(v2, env, frame_slots)?;
                let (_, in_lanes) = in_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vshuffle requires vector input, got {:?}", in_ty))
                })?;
                let (_, out_lanes) = out_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vshuffle requires vector output, got {:?}", out_ty))
                })?;
                if indices.len() != out_lanes {
                    return Err(Flow::Error(format!(
                        "vshuffle indices length {} does not match {:?} ({} lanes)",
                        indices.len(),
                        out_ty,
                        out_lanes
                    )));
                }
                let a = extract_vec(&av, in_lanes)?;
                let b = extract_vec(&bv, in_lanes)?;
                let mut out = Vec::with_capacity(indices.len());
                for &ix in indices {
                    let ixu = ix as usize;
                    if ixu < in_lanes {
                        out.push(a[ixu].clone());
                    } else if ixu < 2 * in_lanes {
                        out.push(b[ixu - in_lanes].clone());
                    } else {
                        return Err(Flow::Trap(format!(
                            "SIMD shuffle index {} out of bounds (2 * {})",
                            ixu, in_lanes
                        )));
                    }
                }
                Ok(EvalVal::One(InterpVal::Vec(out, *out_ty)))
            }

            CoreExpr::StackSlot { size, align, .. } => {
                let ptr = self.mem.alloc_block(*size, *align, true)?;
                frame_slots.push(ptr);
                Ok(EvalVal::One(InterpVal::Ptr(ptr)))
            }

            CoreExpr::ScopedSlot {
                name,
                size,
                align,
                body,
                ..
            } => {
                let ptr = self.mem.alloc_block(*size, *align, true)?;
                let prev = env.insert(name.clone(), InterpVal::Ptr(ptr));
                let res = self.eval_expr(body, env, frame_slots);
                match prev {
                    Some(old) => {
                        env.insert(name.clone(), old);
                    }
                    None => {
                        env.remove(name.as_str());
                    }
                }
                let free_res = self.mem.free_block(ptr);
                match res {
                    Ok(v) => {
                        free_res?;
                        Ok(v)
                    }
                    Err(flow) => {
                        if let Err(free_flow) = free_res {
                            if !matches!(flow, Flow::Trap(_) | Flow::Error(_)) {
                                return Err(free_flow);
                            }
                        }
                        Err(flow)
                    }
                }
            }

            CoreExpr::Storage {
                scope,
                name,
                bytes,
                align,
                ..
            } => {
                let ptr = self.mem.alloc_storage(scope, name, bytes, *align)?;
                Ok(EvalVal::One(InterpVal::Ptr(ptr)))
            }

            CoreExpr::PtrAdd { base, offset, .. } => {
                let bv = self.eval_single(base, env, frame_slots)?;
                let ov = self.eval_single(offset, env, frame_slots)?;
                let b = extract_ptr(&bv)?;
                let (ou, ow) = extract_int_with_bits(&ov)?;
                let delta = to_signed(ow, ou);
                Ok(EvalVal::One(InterpVal::Ptr(self.mem.ptr_offset(b, delta))))
            }

            CoreExpr::ElemAddr {
                base, idx, stride, ..
            } => {
                let bv = self.eval_single(base, env, frame_slots)?;
                let iv = self.eval_single(idx, env, frame_slots)?;
                let b = extract_ptr(&bv)?;
                let (iu, iw) = extract_int_with_bits(&iv)?;
                let idx_s = to_signed(iw, iu);
                let byte_off: i128 = if *stride == 0 {
                    0
                } else if *stride == 1 {
                    idx_s
                } else {
                    if idx_s < 0 {
                        return Err(Flow::Trap(format!(
                            "elemaddr negative index {} with stride {}",
                            idx_s, stride
                        )));
                    }
                    let prod = (idx_s as u128).checked_mul(*stride as u128).ok_or_else(|| {
                        Flow::Trap("elemaddr index * stride overflow".to_string())
                    })?;
                    if prod > i64::MAX as u128 {
                        return Err(Flow::Trap("elemaddr index * stride overflow".to_string()));
                    }
                    prod as i128
                };
                let ptr_limit = 1i128 << self.mem.ptr_bits();
                let new_addr = (b as i128) + byte_off;
                if new_addr < 0 || new_addr >= ptr_limit {
                    return Err(Flow::Trap("elemaddr address overflow".to_string()));
                }
                Ok(EvalVal::One(InterpVal::Ptr(new_addr as u64)))
            }

            CoreExpr::Load { ty, addr, .. } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                Ok(EvalVal::One(self.mem.load_val(*ty, a)?))
            }

            CoreExpr::LoadRange {
                ty,
                addr,
                lo,
                hi,
                loc,
                ..
            } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let val = self.mem.load_val(*ty, a)?;
                if let Some(w) = ty.int_bits() {
                    let limit = 1i128 << w;
                    if *lo >= 0 && *hi > *lo && *hi <= limit {
                        if let InterpVal::Int(v, _) = val {
                            if v < *lo || v >= *hi {
                                return Err(Flow::Trap(format!(
                                    "load-range out of bounds: {} not in [{}, {}) at {}",
                                    v, lo, hi, loc
                                )));
                            }
                        }
                    }
                }
                Ok(EvalVal::One(val))
            }

            CoreExpr::Store { ty, addr, val, .. } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let vv = self.eval_single(val, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let nv = self.normalize_val(*ty, vv)?;
                self.mem.store_val(*ty, a, &nv)?;
                Ok(EvalVal::Void)
            }

            CoreExpr::Memcpy {
                dst, src, nbytes, ..
            }
            | CoreExpr::Memmove {
                dst, src, nbytes, ..
            } => {
                let dv = self.eval_single(dst, env, frame_slots)?;
                let sv = self.eval_single(src, env, frame_slots)?;
                let nv = self.eval_single(nbytes, env, frame_slots)?;
                let d = extract_ptr(&dv)?;
                let s = extract_ptr(&sv)?;
                let n = int_to_usize_checked(extract_int(&nv)?, "memcpy")?;
                if n > 0 {
                    let bs = self.mem.read_bytes(s, n)?;
                    self.mem.write_bytes(d, &bs)?;
                }
                Ok(EvalVal::Void)
            }

            CoreExpr::Memset {
                dst, val, nbytes, ..
            } => {
                let dv = self.eval_single(dst, env, frame_slots)?;
                let vv = self.eval_single(val, env, frame_slots)?;
                let nv = self.eval_single(nbytes, env, frame_slots)?;
                let d = extract_ptr(&dv)?;
                let byte = (extract_int(&vv)? & 0xff) as u8;
                let n = int_to_usize_checked(extract_int(&nv)?, "memset")?;
                if n > 0 {
                    self.mem.fill_bytes(d, byte, n)?;
                }
                Ok(EvalVal::Void)
            }

            CoreExpr::Memcmp { a, b, nbytes, .. } => {
                let av = self.eval_single(a, env, frame_slots)?;
                let bv = self.eval_single(b, env, frame_slots)?;
                let nv = self.eval_single(nbytes, env, frame_slots)?;
                let x = extract_ptr(&av)?;
                let y = extract_ptr(&bv)?;
                let n = int_to_usize_checked(extract_int(&nv)?, "memcmp")?;
                let res = if n == 0 {
                    0i128
                } else {
                    let bx = self.mem.read_bytes(x, n)?;
                    let by = self.mem.read_bytes(y, n)?;
                    match bx.cmp(&by) {
                        Ordering::Less => mask_unsigned(32, -1),
                        Ordering::Greater => 1,
                        Ordering::Equal => 0,
                    }
                };
                Ok(EvalVal::One(InterpVal::Int(res, CoreType::I32)))
            }

            CoreExpr::TableRef { ty, data, idx, .. } => {
                let iv = self.eval_single(idx, env, frame_slots)?;
                let i = extract_int(&iv)?;
                match data {
                    CoreTableData::Ints(vs) => {
                        if i < 0 || i >= vs.len() as i128 {
                            return Err(Flow::Trap(format!(
                                "table-ref index {} out of bounds (len {})",
                                i,
                                vs.len()
                            )));
                        }
                        let w = ty.int_bits().ok_or_else(|| {
                            Flow::Error(format!("invalid int table-ref type {:?}", ty))
                        })?;
                        Ok(EvalVal::One(InterpVal::Int(
                            mask_unsigned(w, vs[i as usize]),
                            *ty,
                        )))
                    }
                    CoreTableData::Floats(vs) => {
                        if i < 0 || i >= vs.len() as i128 {
                            return Err(Flow::Trap(format!(
                                "table-ref index {} out of bounds (len {})",
                                i,
                                vs.len()
                            )));
                        }
                        Ok(EvalVal::One(InterpVal::Float(vs[i as usize])))
                    }
                }
            }

            CoreExpr::Prefetch { addr, .. } => {
                let _ = self.eval_single(addr, env, frame_slots)?;
                Ok(EvalVal::Void)
            }

            CoreExpr::AtomicLoad { ty, addr, .. } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                Ok(EvalVal::One(self.mem.load_val(*ty, a)?))
            }

            CoreExpr::AtomicStore { ty, addr, val, .. } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let vv = self.eval_single(val, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let nv = self.normalize_val(*ty, vv)?;
                self.mem.store_val(*ty, a, &nv)?;
                Ok(EvalVal::Void)
            }

            CoreExpr::AtomicRmw {
                op,
                ty,
                addr,
                delta,
                ..
            } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let dv = self.eval_single(delta, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let w = ty
                    .int_bits()
                    .ok_or_else(|| Flow::Error(format!("unsupported atomic-rmw type {:?}", ty)))?;
                let old = self.mem.load_val(*ty, a)?;
                let old_u = extract_int(&old)?;
                let d_u = extract_int(&dv)?;
                let new_u = match op {
                    CoreAtomicRmwOp::Add => mask_unsigned(w, old_u.wrapping_add(d_u)),
                    CoreAtomicRmwOp::Sub => mask_unsigned(w, old_u.wrapping_sub(d_u)),
                    CoreAtomicRmwOp::Or => mask_unsigned(w, old_u | d_u),
                    CoreAtomicRmwOp::And => mask_unsigned(w, old_u & d_u),
                    CoreAtomicRmwOp::Xor => mask_unsigned(w, old_u ^ d_u),
                };
                self.mem.store_val(*ty, a, &InterpVal::Int(new_u, *ty))?;
                Ok(EvalVal::One(old))
            }

            CoreExpr::AtomicXchg { ty, addr, val, .. } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let vv = self.eval_single(val, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let nv = self.normalize_val(*ty, vv)?;
                let old = self.mem.load_val(*ty, a)?;
                self.mem.store_val(*ty, a, &nv)?;
                Ok(EvalVal::One(old))
            }

            CoreExpr::AtomicCas {
                ty,
                addr,
                expected,
                desired,
                ..
            } => {
                let av = self.eval_single(addr, env, frame_slots)?;
                let ev = self.eval_single(expected, env, frame_slots)?;
                let dv = self.eval_single(desired, env, frame_slots)?;
                let a = extract_ptr(&av)?;
                let exp_v = self.normalize_val(*ty, ev)?;
                let des_v = self.normalize_val(*ty, dv)?;
                let cur = self.mem.load_val(*ty, a)?;
                if cur == exp_v {
                    self.mem.store_val(*ty, a, &des_v)?;
                    Ok(EvalVal::One(InterpVal::Int(1, CoreType::I1)))
                } else {
                    Ok(EvalVal::One(InterpVal::Int(0, CoreType::I1)))
                }
            }

            CoreExpr::Call {
                fn_name,
                args,
                ret_types,
                musttail,
                ..
            } => {
                let mut ev_args = Vec::with_capacity(args.len());
                for a in args {
                    ev_args.push(self.eval_single(a, env, frame_slots)?);
                }
                if *musttail {
                    return Err(Flow::TailCall(fn_name.clone(), ev_args));
                }
                let rvals = self.call_core_fn(fn_name, &ev_args)?;
                if ret_types.is_empty()
                    || (ret_types.len() == 1 && ret_types[0] == CoreType::Void)
                {
                    Ok(EvalVal::Void)
                } else if ret_types.len() == 1 {
                    if rvals.len() != 1 {
                        return Err(Flow::Error(format!(
                            "call to `{}` returned {} values, expected 1",
                            fn_name,
                            rvals.len()
                        )));
                    }
                    Ok(EvalVal::One(rvals.into_iter().next().unwrap()))
                } else {
                    if rvals.len() != ret_types.len() {
                        return Err(Flow::Error(format!(
                            "call to `{}` returned {} values, expected {}",
                            fn_name,
                            rvals.len(),
                            ret_types.len()
                        )));
                    }
                    Ok(EvalVal::Many(rvals))
                }
            }

            CoreExpr::Dispatch {
                table,
                idx,
                args,
                ret_types,
                musttail,
                ..
            } => {
                let idx_v = match self.eval_single(idx, env, frame_slots)? {
                    InterpVal::Int(n, _) => n as u64 as usize,
                    other => {
                        return Err(Flow::Error(format!(
                            "dispatch index must be an integer, got {:?}",
                            other
                        )));
                    }
                };
                let dt = *self.dt_map.get(table.as_str()).ok_or_else(|| {
                    Flow::Error(format!("unknown dispatch table `{}`", table))
                })?;
                if idx_v >= dt.entries.len() {
                    return Err(Flow::Trap(format!(
                        "dispatch index {} out of bounds for `{}` (len={})",
                        idx_v,
                        table,
                        dt.entries.len()
                    )));
                }
                let target_fn = dt.entries[idx_v].clone();
                let mut ev_args = Vec::with_capacity(args.len());
                for a in args {
                    ev_args.push(self.eval_single(a, env, frame_slots)?);
                }
                if *musttail {
                    return Err(Flow::TailCall(target_fn, ev_args));
                }
                let rvals = self.call_core_fn(&target_fn, &ev_args)?;
                if ret_types.is_empty()
                    || (ret_types.len() == 1 && ret_types[0] == CoreType::Void)
                {
                    Ok(EvalVal::Void)
                } else if ret_types.len() == 1 {
                    if rvals.len() != 1 {
                        return Err(Flow::Error(format!(
                            "dispatch to `{}` returned {} values, expected 1",
                            target_fn,
                            rvals.len()
                        )));
                    }
                    Ok(EvalVal::One(rvals.into_iter().next().unwrap()))
                } else {
                    if rvals.len() != ret_types.len() {
                        return Err(Flow::Error(format!(
                            "dispatch to `{}` returned {} values, expected {}",
                            target_fn,
                            rvals.len(),
                            ret_types.len()
                        )));
                    }
                    Ok(EvalVal::Many(rvals))
                }
            }

            CoreExpr::CallIndirect {
                callee,
                args,
                ret_type,
                ..
            } => {
                let fp_addr = match self.eval_single(callee, env, frame_slots)? {
                    InterpVal::Ptr(a) => a,
                    other => {
                        return Err(Flow::Error(format!(
                            "cfn-call callee must be a function pointer, got {:?}",
                            other
                        )));
                    }
                };
                if fp_addr == 0 {
                    return Err(Flow::Trap("cfn-call: null function pointer call".into()));
                }
                let mut ev_args = Vec::with_capacity(args.len());
                for a in args {
                    ev_args.push(self.eval_single(a, env, frame_slots)?);
                }
                let rvals = self.invoke_callback_typed(fp_addr, &ev_args, *ret_type, "cfn-call")?;
                if *ret_type == CoreType::Void {
                    Ok(EvalVal::Void)
                } else if rvals.len() == 1 {
                    Ok(EvalVal::One(rvals.into_iter().next().unwrap()))
                } else {
                    Err(Flow::Error(format!(
                        "cfn-call returned {} values, expected 1",
                        rvals.len()
                    )))
                }
            }

            CoreExpr::CallC {
                fn_name,
                args,
                ret_type,
                ..
            } => {
                let mut ev_args = Vec::with_capacity(args.len());
                for a in args {
                    ev_args.push(self.eval_single(a, env, frame_slots)?);
                }
                let res = self.call_c_builtin(fn_name, &ev_args, *ret_type)?;
                if *ret_type == CoreType::Void {
                    Ok(EvalVal::Void)
                } else {
                    Ok(EvalVal::One(self.normalize_val(*ret_type, res)?))
                }
            }
        }
    }

    // ========================================================================
    // Binary & Unary Operations
    // ========================================================================

    fn eval_binop(
        &self,
        op: CoreBinOp,
        ty: CoreType,
        lhs: &InterpVal,
        rhs: &InterpVal,
    ) -> Result<InterpVal, Flow> {
        if let Some((elem, lanes)) = ty.vec_info() {
            let ls = extract_vec(lhs, lanes)?;
            let rs = extract_vec(rhs, lanes)?;
            let mut out = Vec::with_capacity(lanes);
            for i in 0..lanes {
                out.push(self.eval_scalar_binop(op, elem, &ls[i], &rs[i])?);
            }
            let out_ty = if is_cmp_binop(op) {
                CoreType::make_vec(CoreType::I1, lanes).map_err(Flow::Error)?
            } else {
                ty
            };
            Ok(InterpVal::Vec(out, out_ty))
        } else {
            self.eval_scalar_binop(op, ty, lhs, rhs)
        }
    }

    fn eval_scalar_binop(
        &self,
        op: CoreBinOp,
        ty: CoreType,
        lhs: &InterpVal,
        rhs: &InterpVal,
    ) -> Result<InterpVal, Flow> {
        match op {
            // Floating-point arithmetic (f64)
            CoreBinOp::FAdd => Ok(InterpVal::Float(extract_float(lhs)? + extract_float(rhs)?)),
            CoreBinOp::FSub => Ok(InterpVal::Float(extract_float(lhs)? - extract_float(rhs)?)),
            CoreBinOp::FMul => Ok(InterpVal::Float(extract_float(lhs)? * extract_float(rhs)?)),
            CoreBinOp::FDiv => Ok(InterpVal::Float(extract_float(lhs)? / extract_float(rhs)?)),

            // Floating-point comparisons (oeq, une, olt, ole, ogt, oge) -> i1
            CoreBinOp::FEq => Ok(InterpVal::Int(
                if extract_float(lhs)? == extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),
            CoreBinOp::FNe => Ok(InterpVal::Int(
                if extract_float(lhs)? != extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),
            CoreBinOp::FLt => Ok(InterpVal::Int(
                if extract_float(lhs)? < extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),
            CoreBinOp::FLe => Ok(InterpVal::Int(
                if extract_float(lhs)? <= extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),
            CoreBinOp::FGt => Ok(InterpVal::Int(
                if extract_float(lhs)? > extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),
            CoreBinOp::FGe => Ok(InterpVal::Int(
                if extract_float(lhs)? >= extract_float(rhs)? {
                    1
                } else {
                    0
                },
                CoreType::I1,
            )),

            // CRC32 & carryless multiply
            CoreBinOp::Crc32B | CoreBinOp::Crc32H | CoreBinOp::Crc32W | CoreBinOp::Crc32X => {
                let width = match op {
                    CoreBinOp::Crc32B => 8,
                    CoreBinOp::Crc32H => 16,
                    CoreBinOp::Crc32W => 32,
                    CoreBinOp::Crc32X => 64,
                    _ => unreachable!(),
                };
                let a = mask_unsigned(64, extract_int(lhs)?) as u64;
                let b = mask_unsigned(64, extract_int(rhs)?) as u64;
                let res = ieee_crc_update(a, b, width);
                let w = self.type_width(ty)?;
                Ok(InterpVal::Int(mask_unsigned(w, res as i128), ty))
            }
            CoreBinOp::Clmul32 => {
                let a = mask_unsigned(64, extract_int(lhs)?) as u64;
                let b = mask_unsigned(64, extract_int(rhs)?) as u64;
                let res = carryless_mul32(a, b);
                Ok(InterpVal::Int(res as i128, CoreType::I64))
            }
            CoreBinOp::Clmul64 => {
                let a = mask_unsigned(64, extract_int(lhs)?) as u64;
                let b = mask_unsigned(64, extract_int(rhs)?) as u64;
                let (lo, hi) = carryless_mul64(a, b);
                Ok(InterpVal::Vec(
                    vec![
                        InterpVal::Int(lo as i128, CoreType::I64),
                        InterpVal::Int(hi as i128, CoreType::I64),
                    ],
                    CoreType::V2I64,
                ))
            }

            // Integer / Pointer comparisons -> i1
            CoreBinOp::Eq
            | CoreBinOp::Ne
            | CoreBinOp::ULt
            | CoreBinOp::ULe
            | CoreBinOp::UGt
            | CoreBinOp::UGe
            | CoreBinOp::SLt
            | CoreBinOp::SLe
            | CoreBinOp::SGt
            | CoreBinOp::SGe => {
                let w = self.type_width(ty)?;
                let lu = mask_unsigned(w, extract_int_or_ptr(lhs)?);
                let ru = mask_unsigned(w, extract_int_or_ptr(rhs)?);
                let b = match op {
                    CoreBinOp::Eq => lu == ru,
                    CoreBinOp::Ne => lu != ru,
                    CoreBinOp::ULt => lu < ru,
                    CoreBinOp::ULe => lu <= ru,
                    CoreBinOp::UGt => lu > ru,
                    CoreBinOp::UGe => lu >= ru,
                    CoreBinOp::SLt => to_signed(w, lu) < to_signed(w, ru),
                    CoreBinOp::SLe => to_signed(w, lu) <= to_signed(w, ru),
                    CoreBinOp::SGt => to_signed(w, lu) > to_signed(w, ru),
                    CoreBinOp::SGe => to_signed(w, lu) >= to_signed(w, ru),
                    _ => unreachable!(),
                };
                Ok(InterpVal::Int(if b { 1 } else { 0 }, CoreType::I1))
            }

            // Integer arithmetic & bitwise
            _ => {
                let w = self.type_width(ty)?;
                let lu = mask_unsigned(w, extract_int(lhs)?);
                let ru = mask_unsigned(w, extract_int(rhs)?);
                let res: i128 = match op {
                    // Wrapping arithmetic (matching core-interp.rkt lines 471-473)
                    CoreBinOp::Add | CoreBinOp::AddNuw | CoreBinOp::AddNsw => {
                        mask_unsigned(w, lu.wrapping_add(ru))
                    }
                    CoreBinOp::Sub | CoreBinOp::SubNuw | CoreBinOp::SubNsw => {
                        mask_unsigned(w, lu.wrapping_sub(ru))
                    }
                    CoreBinOp::Mul | CoreBinOp::MulNuw | CoreBinOp::MulNsw => {
                        mask_unsigned(w, ((lu as u128).wrapping_mul(ru as u128)) as i128)
                    }
                    CoreBinOp::Rotl | CoreBinOp::Rotr => {
                        let k0 = (ru as u64 % w as u64) as u32;
                        let k = if op == CoreBinOp::Rotl {
                            k0
                        } else {
                            (w - k0) % w
                        };
                        if k == 0 {
                            lu
                        } else {
                            let u128v = lu as u128;
                            mask_unsigned(w, ((u128v << k) | (u128v >> (w - k))) as i128)
                        }
                    }
                    CoreBinOp::UMulHi => {
                        let prod = (lu as u128) * (ru as u128);
                        mask_unsigned(w, (prod >> w) as i128)
                    }
                    CoreBinOp::SMulHi => {
                        let sa = to_signed(w, lu);
                        let sb = to_signed(w, ru);
                        mask_unsigned(w, (sa * sb) >> w)
                    }
                    CoreBinOp::UAddSat => {
                        let max_u: i128 = (1i128 << w) - 1;
                        (lu + ru).min(max_u)
                    }
                    CoreBinOp::USubSat => (lu - ru).max(0),
                    CoreBinOp::SAddSat => {
                        let lo = -(1i128 << (w - 1));
                        let hi = (1i128 << (w - 1)) - 1;
                        let s = to_signed(w, lu) + to_signed(w, ru);
                        mask_unsigned(w, s.clamp(lo, hi))
                    }
                    CoreBinOp::SSubSat => {
                        let lo = -(1i128 << (w - 1));
                        let hi = (1i128 << (w - 1)) - 1;
                        let s = to_signed(w, lu) - to_signed(w, ru);
                        mask_unsigned(w, s.clamp(lo, hi))
                    }
                    CoreBinOp::UMin => lu.min(ru),
                    CoreBinOp::UMax => lu.max(ru),
                    CoreBinOp::SMin => {
                        if to_signed(w, lu) < to_signed(w, ru) {
                            lu
                        } else {
                            ru
                        }
                    }
                    CoreBinOp::SMax => {
                        if to_signed(w, lu) > to_signed(w, ru) {
                            lu
                        } else {
                            ru
                        }
                    }
                    CoreBinOp::UDiv => {
                        if ru == 0 {
                            return Err(Flow::Trap("division by zero (udiv)".to_string()));
                        }
                        mask_unsigned(w, lu / ru)
                    }
                    CoreBinOp::SDiv => {
                        let sa = to_signed(w, lu);
                        let sb = to_signed(w, ru);
                        let min_int = -(1i128 << (w - 1));
                        if sb == 0 || (sa == min_int && sb == -1) {
                            return Err(Flow::Trap("signed division fault (sdiv)".to_string()));
                        }
                        mask_unsigned(w, sa / sb)
                    }
                    CoreBinOp::URem => {
                        if ru == 0 {
                            return Err(Flow::Trap("remainder by zero (urem)".to_string()));
                        }
                        mask_unsigned(w, lu % ru)
                    }
                    CoreBinOp::SRem => {
                        let sa = to_signed(w, lu);
                        let sb = to_signed(w, ru);
                        let min_int = -(1i128 << (w - 1));
                        if sb == 0 || (sa == min_int && sb == -1) {
                            return Err(Flow::Trap("signed remainder fault (srem)".to_string()));
                        }
                        mask_unsigned(w, sa % sb)
                    }
                    CoreBinOp::And => mask_unsigned(w, lu & ru),
                    CoreBinOp::Or => mask_unsigned(w, lu | ru),
                    CoreBinOp::Xor => mask_unsigned(w, lu ^ ru),
                    CoreBinOp::Shl => {
                        if ru >= w as i128 {
                            return Err(Flow::Trap("shift amount >= width (shl)".to_string()));
                        }
                        mask_unsigned(w, ((lu as u128) << (ru as u32)) as i128)
                    }
                    CoreBinOp::LShr => {
                        if ru >= w as i128 {
                            return Err(Flow::Trap("shift amount >= width (lshr)".to_string()));
                        }
                        mask_unsigned(w, ((lu as u128) >> (ru as u32)) as i128)
                    }
                    CoreBinOp::AShr => {
                        if ru >= w as i128 {
                            return Err(Flow::Trap("shift amount >= width (ashr)".to_string()));
                        }
                        mask_unsigned(w, to_signed(w, lu) >> (ru as u32))
                    }
                    _ => unreachable!(),
                };
                Ok(InterpVal::Int(res, ty))
            }
        }
    }

    fn eval_unop(
        &self,
        op: CoreUnOp,
        from_ty: CoreType,
        to_ty: CoreType,
        val: InterpVal,
    ) -> Result<InterpVal, Flow> {
        match op {
            CoreUnOp::Zext => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector zext lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::Zext, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let fw = self.type_width(from_ty)?;
                let tw = self.type_width(to_ty)?;
                let u = mask_unsigned(fw, extract_int(&val)?);
                Ok(InterpVal::Int(mask_unsigned(tw, u), to_ty))
            }

            CoreUnOp::Sext => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector sext lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::Sext, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let fw = self.type_width(from_ty)?;
                let tw = self.type_width(to_ty)?;
                let sv = to_signed(fw, extract_int(&val)?);
                Ok(InterpVal::Int(mask_unsigned(tw, sv), to_ty))
            }

            CoreUnOp::Trunc => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector trunc lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::Trunc, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let tw = self.type_width(to_ty)?;
                let u = extract_int(&val)?;
                Ok(InterpVal::Int(mask_unsigned(tw, u), to_ty))
            }

            CoreUnOp::FNeg => {
                if let Some((_, lanes)) = from_ty.vec_info() {
                    let elems = extract_vec(&val, lanes)?;
                    let mut out = Vec::with_capacity(lanes);
                    for ev in elems {
                        out.push(InterpVal::Float(-extract_float(ev)?));
                    }
                    Ok(InterpVal::Vec(out, to_ty))
                } else {
                    Ok(InterpVal::Float(-extract_float(&val)?))
                }
            }

            CoreUnOp::SiToFp => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector sitofp lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::SiToFp, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let fw = self.type_width(from_ty)?;
                let sv = to_signed(fw, extract_int(&val)?);
                Ok(InterpVal::Float(sv as f64))
            }

            CoreUnOp::UiToFp => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector uitofp lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::UiToFp, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let fw = self.type_width(from_ty)?;
                let u = mask_unsigned(fw, extract_int(&val)?) as u64;
                Ok(InterpVal::Float(u as f64))
            }

            CoreUnOp::FpToSi => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector fptosi lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::FpToSi, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let w = self.type_width(to_ty)?;
                let v = extract_float(&val)?;
                if !v.is_finite() {
                    return Err(Flow::Trap(
                        "f64->i64 non-finite float (fptosi)".to_string(),
                    ));
                }
                let t_f = v.trunc();
                let lo_f = (-(1i128 << (w - 1))) as f64;
                let hi_excl_f = (1i128 << (w - 1)) as f64;
                if t_f < lo_f || t_f >= hi_excl_f {
                    return Err(Flow::Trap("f64->i64 out of range (fptosi)".to_string()));
                }
                let t = t_f as i128;
                Ok(InterpVal::Int(mask_unsigned(w, t), to_ty))
            }

            CoreUnOp::FpToUi => {
                if let (Some((fe, fl)), Some((te, tl))) = (from_ty.vec_info(), to_ty.vec_info()) {
                    if fl != tl {
                        return Err(Flow::Error("vector fptoui lane count mismatch".to_string()));
                    }
                    let elems = extract_vec(&val, fl)?;
                    let mut out = Vec::with_capacity(fl);
                    for ev in elems {
                        out.push(self.eval_unop(CoreUnOp::FpToUi, fe, te, ev.clone())?);
                    }
                    return Ok(InterpVal::Vec(out, to_ty));
                }
                let w = self.type_width(to_ty)?;
                let v = extract_float(&val)?;
                if !v.is_finite() {
                    return Err(Flow::Trap(
                        "f64->u64 non-finite float (fptoui)".to_string(),
                    ));
                }
                let t_f = v.trunc();
                let hi_excl_f = (1u128 << w) as f64;
                if t_f < 0.0 || t_f >= hi_excl_f {
                    return Err(Flow::Trap("f64->u64 out of range (fptoui)".to_string()));
                }
                let t = t_f as i128;
                Ok(InterpVal::Int(mask_unsigned(w, t), to_ty))
            }

            CoreUnOp::BitcastF64I64 => {
                let bits = extract_float(&val)?.to_bits();
                Ok(InterpVal::Int(bits as i128, CoreType::I64))
            }

            CoreUnOp::BitcastI64F64 => {
                let u = mask_unsigned(64, extract_int(&val)?) as u64;
                Ok(InterpVal::Float(f64::from_bits(u)))
            }

            CoreUnOp::PtrToInt => {
                let tw = self.type_width(to_ty)?;
                let p = extract_int_or_ptr(&val)?;
                Ok(InterpVal::Int(mask_unsigned(tw, p), to_ty))
            }

            CoreUnOp::IntToPtr => {
                let u = extract_int_or_ptr(&val)?;
                Ok(InterpVal::Ptr(mask_unsigned(self.mem.ptr_bits(), u) as u64))
            }

            CoreUnOp::Ctz | CoreUnOp::CtzNz => {
                let w = self.type_width(from_ty)?;
                let u = mask_unsigned(w, extract_int(&val)?) as u64;
                let res = if u == 0 {
                    w as i128
                } else {
                    u.trailing_zeros() as i128
                };
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(mask_unsigned(tw, res), to_ty))
            }

            CoreUnOp::Clz | CoreUnOp::ClzNz => {
                let w = self.type_width(from_ty)?;
                let u = mask_unsigned(w, extract_int(&val)?) as u64;
                let res = if u == 0 {
                    w as i128
                } else {
                    (u.leading_zeros() - (64 - w)) as i128
                };
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(mask_unsigned(tw, res), to_ty))
            }

            CoreUnOp::Popcnt => {
                let w = self.type_width(from_ty)?;
                let u = mask_unsigned(w, extract_int(&val)?) as u64;
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(
                    mask_unsigned(tw, u.count_ones() as i128),
                    to_ty,
                ))
            }

            CoreUnOp::Bswap => {
                let w = self.type_width(from_ty)?;
                let u = mask_unsigned(w, extract_int(&val)?) as u64;
                let nbytes = w / 8;
                let mut acc: u64 = 0;
                for i in 0..nbytes {
                    acc = (acc << 8) | ((u >> (8 * i)) & 0xff);
                }
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(mask_unsigned(tw, acc as i128), to_ty))
            }

            CoreUnOp::ExpectTrue | CoreUnOp::ExpectFalse => self.normalize_val(to_ty, val),

            CoreUnOp::Bitcast => self.eval_bitcast(from_ty, to_ty, val),

            CoreUnOp::VSplat => {
                let (elem, lanes) = to_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vsplat requires vector target, got {:?}", to_ty))
                })?;
                let nv = self.normalize_val(elem, val)?;
                Ok(InterpVal::Vec(vec![nv; lanes], to_ty))
            }

            CoreUnOp::VMovemask => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!(
                        "vmovemask requires vector input, got {:?}",
                        from_ty
                    ))
                })?;
                let elems = extract_vec(&val, lanes)?;
                let mut acc: i128 = 0;
                for (i, ev) in elems.iter().enumerate() {
                    if extract_int(ev)? != 0 {
                        acc |= 1i128 << i;
                    }
                }
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(mask_unsigned(tw, acc), to_ty))
            }

            CoreUnOp::VAny => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vany requires vector input, got {:?}", from_ty))
                })?;
                let elems = extract_vec(&val, lanes)?;
                let mut any = false;
                for ev in elems {
                    if extract_int(ev)? != 0 {
                        any = true;
                        break;
                    }
                }
                Ok(InterpVal::Int(if any { 1 } else { 0 }, CoreType::I1))
            }

            CoreUnOp::VAll => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!("vall requires vector input, got {:?}", from_ty))
                })?;
                let elems = extract_vec(&val, lanes)?;
                let mut all = true;
                for ev in elems {
                    if extract_int(ev)? == 0 {
                        all = false;
                        break;
                    }
                }
                Ok(InterpVal::Int(if all { 1 } else { 0 }, CoreType::I1))
            }

            CoreUnOp::VMaskCount => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!(
                        "vmask-count requires vector input, got {:?}",
                        from_ty
                    ))
                })?;
                let elems = extract_vec(&val, lanes)?;
                let mut cnt: i128 = 0;
                for ev in elems {
                    if extract_int(ev)? != 0 {
                        cnt += 1;
                    }
                }
                let tw = self.type_width(to_ty)?;
                Ok(InterpVal::Int(mask_unsigned(tw, cnt), to_ty))
            }

            CoreUnOp::VReduceAdd => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    Flow::Error(format!(
                        "vreduce-add requires vector input, got {:?}",
                        from_ty
                    ))
                })?;
                let elems = extract_vec(&val, lanes)?;
                if to_ty == CoreType::F64 {
                    let mut sum = 0.0f64;
                    for ev in elems {
                        sum += extract_float(ev)?;
                    }
                    Ok(InterpVal::Float(sum))
                } else {
                    let tw = self.type_width(to_ty)?;
                    let mut sum: i128 = 0;
                    for ev in elems {
                        sum = sum.wrapping_add(extract_int(ev)?);
                    }
                    Ok(InterpVal::Int(mask_unsigned(tw, sum), to_ty))
                }
            }
        }
    }

    fn eval_bitcast(
        &self,
        from_ty: CoreType,
        to_ty: CoreType,
        val: InterpVal,
    ) -> Result<InterpVal, Flow> {
        if from_ty == to_ty {
            return self.normalize_val(to_ty, val);
        }
        // Value vector <-> Value vector via little-endian bytes
        if let (Some((felem, flanes)), Some((telem, tlanes))) =
            (from_ty.vec_info(), to_ty.vec_info())
        {
            if felem != CoreType::I1 && telem != CoreType::I1 {
                let feb = felem.byte_size(self.opts.ptr_size).map_err(Flow::Error)?;
                let teb = telem.byte_size(self.opts.ptr_size).map_err(Flow::Error)?;
                let total = flanes * feb;
                if total != tlanes * teb {
                    return Err(Flow::Error(format!(
                        "vector bitcast size mismatch: {:?} ({}B) -> {:?} ({}B)",
                        from_ty,
                        total,
                        to_ty,
                        tlanes * teb
                    )));
                }
                let elems = extract_vec(&val, flanes)?;
                let mut buf = vec![0u8; total];
                for (i, ev) in elems.iter().enumerate() {
                    self.mem
                        .encode_scalar(felem, ev, &mut buf[i * feb..(i + 1) * feb])?;
                }
                let mut out = Vec::with_capacity(tlanes);
                for i in 0..tlanes {
                    out.push(self.mem.decode_scalar(telem, &buf[i * teb..(i + 1) * teb])?);
                }
                return Ok(InterpVal::Vec(out, to_ty));
            }
        }
        // Mask vector -> integer of same bitwidth
        if let (Some((CoreType::I1, lanes)), Some(tw)) = (from_ty.vec_info(), to_ty.int_bits()) {
            if lanes as u32 == tw {
                let elems = extract_vec(&val, lanes)?;
                let mut acc: i128 = 0;
                for (i, ev) in elems.iter().enumerate() {
                    if extract_int(ev)? != 0 {
                        acc |= 1i128 << i;
                    }
                }
                return Ok(InterpVal::Int(mask_unsigned(tw, acc), to_ty));
            }
        }
        // Integer -> mask vector of same bitwidth
        if let (Some(fw), Some((CoreType::I1, lanes))) = (from_ty.int_bits(), to_ty.vec_info()) {
            if lanes as u32 == fw {
                let u = mask_unsigned(fw, extract_int(&val)?);
                let mut out = Vec::with_capacity(lanes);
                for i in 0..lanes {
                    out.push(InterpVal::Int((u >> i) & 1, CoreType::I1));
                }
                return Ok(InterpVal::Vec(out, to_ty));
            }
        }
        // Scalar bitcasts
        match (from_ty, to_ty) {
            (CoreType::F64, CoreType::I64) => {
                let bits = extract_float(&val)?.to_bits();
                Ok(InterpVal::Int(bits as i128, CoreType::I64))
            }
            (CoreType::I64, CoreType::F64) => {
                let u = mask_unsigned(64, extract_int(&val)?) as u64;
                Ok(InterpVal::Float(f64::from_bits(u)))
            }
            (CoreType::Ptr, t) if t.int_bits() == Some(self.mem.ptr_bits()) => {
                let p = extract_ptr(&val)?;
                Ok(InterpVal::Int(
                    mask_unsigned(self.mem.ptr_bits(), p as i128),
                    t,
                ))
            }
            (f, CoreType::Ptr) if f.int_bits() == Some(self.mem.ptr_bits()) => {
                let u = extract_int(&val)?;
                Ok(InterpVal::Ptr(mask_unsigned(self.mem.ptr_bits(), u) as u64))
            }
            _ => Err(Flow::Error(format!(
                "unsupported bitcast from {:?} to {:?}",
                from_ty, to_ty
            ))),
        }
    }

    // ========================================================================
    // Epoch Reclamation & Native Single-Threaded Actors
    // ========================================================================

    fn run_epoch_drop(&mut self, ptr: u64, drop_fn: u64) -> Result<(), Flow> {
        if drop_fn == 0 {
            self.mem.free_block(ptr)?;
        } else {
            let _ = self.invoke_callback(drop_fn, &[InterpVal::Ptr(ptr)], "bedrock_epoch_retire")?;
        }
        self.epoch_reclaimed_cnt += 1;
        Ok(())
    }

    fn drain_retired(&mut self) -> Result<(), Flow> {
        while !self.epoch_retired.is_empty() {
            let retired = std::mem::take(&mut self.epoch_retired);
            for (ptr, drop_fn) in retired {
                self.run_epoch_drop(ptr, drop_fn)?;
            }
        }
        Ok(())
    }

    fn actor_mark_ready(&mut self, hdr: u64) {
        if let Some(a) = self.actors.get_mut(&hdr) {
            if !a.ready {
                a.ready = true;
                a.refcount += 1;
                self.actor_ready.push(hdr);
            }
        }
    }

    fn actor_release(&mut self, hdr: u64) -> Result<(), Flow> {
        if hdr == 0 {
            return Ok(());
        }
        let destroy = match self.actors.get_mut(&hdr) {
            Some(a) => {
                if a.refcount == 0 {
                    return Err(Flow::Trap(format!(
                        "bedrock_actor_release: refcount underflow for 0x{:x}",
                        hdr
                    )));
                }
                a.refcount -= 1;
                a.refcount == 0
            }
            None => {
                return Err(Flow::Trap(format!(
                    "bedrock_actor_release: unknown actor header 0x{:x}",
                    hdr
                )));
            }
        };
        if destroy {
            let mut st = self.actors.remove(&hdr).unwrap();
            while let Some(msg) = st.queue.pop_front() {
                let res = self.invoke_callback(
                    msg.deliver,
                    &[
                        InterpVal::Ptr(st.self_ptr),
                        InterpVal::Ptr(msg.env_ptr),
                        InterpVal::Ptr(0),
                        InterpVal::Int(0, CoreType::I32),
                    ],
                    "bedrock_actor_drop_msg",
                );
                let _ = self.mem.free_block(msg.env_ptr);
                self.mem.record_heap_free();
                res?;
            }
            if st.drop_fn != 0 {
                self.invoke_callback(
                    st.drop_fn,
                    &[InterpVal::Ptr(st.self_ptr)],
                    "bedrock_actor_drop",
                )?;
            } else {
                let _ = self.mem.free_block(st.self_ptr);
                self.mem.record_heap_free();
            }
        }
        Ok(())
    }

    fn actor_run_one(&mut self, hdr: u64) -> Result<(), Flow> {
        let (self_ptr, msg, is_stopped) = {
            let a = self.actors.get_mut(&hdr).ok_or_else(|| {
                Flow::Trap(format!("bedrock_actor: unknown actor header 0x{:x}", hdr))
            })?;
            let Some(msg) = a.queue.pop_front() else {
                return Ok(());
            };
            a.busy = true;
            (a.self_ptr, msg, a.stopped)
        };
        let prev_cur = self.actor_cur.replace(hdr);
        self.actor_depth += 1;
        let run_flag = if is_stopped { 0 } else { 1 };
        let reply_out = if is_stopped { 0 } else { msg.reply_buf };
        let call_res = self.invoke_callback(
            msg.deliver,
            &[
                InterpVal::Ptr(self_ptr),
                InterpVal::Ptr(msg.env_ptr),
                InterpVal::Ptr(reply_out),
                InterpVal::Int(run_flag, CoreType::I32),
            ],
            "bedrock_actor",
        );
        self.actor_depth -= 1;
        self.actor_cur = prev_cur;
        if let Some(a) = self.actors.get_mut(&hdr) {
            a.busy = false;
        }
        self.mem.free_block(msg.env_ptr)?;
        self.mem.record_heap_free();
        call_res?;
        Ok(())
    }

    fn actor_run_ready(&mut self) -> Result<(), Flow> {
        while self.actor_depth == 0 && !self.actor_ready.is_empty() {
            let hdr = if self.actor_sim_mode {
                let idx = (actor_splitmix64(&mut self.actor_sim_rng) as usize)
                    % self.actor_ready.len();
                self.actor_ready.swap_remove(idx)
            } else {
                self.actor_ready.remove(0)
            };
            let has_msg = {
                let Some(a) = self.actors.get_mut(&hdr) else {
                    continue;
                };
                a.ready = false;
                !a.queue.is_empty()
            };
            if has_msg {
                self.actor_run_one(hdr)?;
                let more = self
                    .actors
                    .get(&hdr)
                    .map(|a| !a.queue.is_empty())
                    .unwrap_or(false);
                if more {
                    self.actor_mark_ready(hdr);
                }
            }
            self.actor_release(hdr)?;
        }
        Ok(())
    }

    // ========================================================================
    // Built-in Bedrock C Runtime Handlers (`CallC`)
    // ========================================================================

    fn call_c_builtin(
        &mut self,
        fn_name: &str,
        args: &[InterpVal],
        ret_type: CoreType,
    ) -> Result<InterpVal, Flow> {
        let check_arity = |expected: usize| -> Result<(), Flow> {
            if args.len() != expected {
                Err(Flow::Error(format!(
                    "arity mismatch calling C runtime `{}`: got {}, expected {}",
                    fn_name,
                    args.len(),
                    expected
                )))
            } else {
                Ok(())
            }
        };

        match fn_name {
            // -- Allocation stats hooks (for test/property runner) --
            "bedrock_alloc_stats_reset" => {
                check_arity(0)?;
                self.mem.heap_allocs = 0;
                self.mem.heap_frees = 0;
                self.mem.heap_bytes = 0;
                self.mem.live_heap_allocs = 0;
                Ok(InterpVal::Void)
            }
            "bedrock_alloc_stats_count" => {
                check_arity(0)?;
                Ok(InterpVal::Int(self.mem.heap_allocs as i128, CoreType::I64))
            }
            "bedrock_alloc_stats_bytes" => {
                check_arity(0)?;
                Ok(InterpVal::Int(self.mem.heap_bytes as i128, CoreType::I64))
            }
            "bedrock_alloc_stats_live" => {
                check_arity(0)?;
                Ok(InterpVal::Int(
                    self.mem.live_heap_allocs as i128,
                    CoreType::I64,
                ))
            }

            // -- Deterministic Simulation Testing (DST) coverage, assertion & trace hooks --
            "bedrock_dst_state" => {
                check_arity(2)?;
                let tag = extract_int(&args[0])? as u64;
                let state_hash = extract_int(&args[1])? as u64;
                let h = crate::prop_runner::prop_splitmix64(tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ state_hash);
                if self.dst_state_map.is_empty() {
                    self.dst_state_map = vec![0u8; 16384];
                }
                self.dst_state_map[(h as usize) & 16383] = 1;
                Ok(InterpVal::Void)
            }
            "bedrock_dst_maximize" => {
                check_arity(2)?;
                let site_id = extract_int(&args[0])? as u64;
                let val = extract_int(&args[1])? as u64;
                let entry = self.dst_max_map.entry(site_id).or_insert(val);
                if val > *entry {
                    *entry = val;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_dst_minimize" => {
                check_arity(2)?;
                let site_id = extract_int(&args[0])? as u64;
                let val = extract_int(&args[1])? as u64;
                let entry = self.dst_min_map.entry(site_id).or_insert(val);
                if val < *entry {
                    *entry = val;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_dst_assert" => {
                check_arity(5)?;
                let site_id = extract_int(&args[0])? as u64;
                let kind = to_signed(32, extract_int(&args[1])?) as i32;
                let cond = to_signed(32, extract_int(&args[2])?) as i32;
                let name_ptr = extract_ptr(&args[3])?;
                let name_len = extract_int(&args[4])? as u64;
                let name = self.read_dst_utf8(name_ptr, name_len, 256, format!("site#{}", site_id));
                match kind {
                    0 => {
                        // ALWAYS
                        if cond == 0 && self.dst_assert_fail.is_none() {
                            self.dst_assert_fail = Some(format!("dst-always failed: {}", name));
                        }
                    }
                    1 => {
                        // SOMETIMES
                        self.dst_expected
                            .entry(site_id)
                            .or_insert_with(|| (1, name));
                        if cond != 0 && self.dst_seen_true.insert(site_id) {
                            self.dst_new_hit_trial = true;
                        }
                    }
                    2 => {
                        // REACHABLE
                        self.dst_expected
                            .entry(site_id)
                            .or_insert_with(|| (2, name));
                        if self.dst_seen_true.insert(site_id) {
                            self.dst_new_hit_trial = true;
                        }
                    }
                    3 => {
                        // UNREACHABLE
                        if self.dst_assert_fail.is_none() {
                            self.dst_assert_fail =
                                Some(format!("dst-unreachable reached: {}", name));
                        }
                    }
                    _ => {}
                }
                Ok(InterpVal::Void)
            }
            "bedrock_dst_expect" => {
                check_arity(4)?;
                let site_id = extract_int(&args[0])? as u64;
                let kind = to_signed(32, extract_int(&args[1])?) as i32;
                let name_ptr = extract_ptr(&args[2])?;
                let name_len = extract_int(&args[3])? as u64;
                if kind == 1 || kind == 2 {
                    let name =
                        self.read_dst_utf8(name_ptr, name_len, 256, format!("site#{}", site_id));
                    self.dst_expected
                        .entry(site_id)
                        .or_insert_with(|| (kind, name));
                }
                Ok(InterpVal::Void)
            }
            "bedrock_dst_event" => {
                check_arity(6)?;
                if self.dst_trace && self.dst_events.len() < 4096 {
                    let ts_ns = extract_int(&args[0])? as u64;
                    let node = extract_int(&args[1])? as u64;
                    let kind_ptr = extract_ptr(&args[2])?;
                    let kind_len = extract_int(&args[3])? as u64;
                    let detail_a = to_signed(64, extract_int(&args[4])?) as i64;
                    let detail_b = to_signed(64, extract_int(&args[5])?) as i64;
                    let kind = self.read_dst_utf8(kind_ptr, kind_len, 64, "EVENT".to_string());
                    self.dst_events
                        .push((ts_ns, node, kind, detail_a, detail_b));
                }
                Ok(InterpVal::Void)
            }
            "bedrock_dst_swarm_mask" => {
                check_arity(0)?;
                Ok(InterpVal::Int(self.dst_swarm_mask as i128, CoreType::I64))
            }

            // -- Heap allocation --
            "bedrock_alloc" | "bedrock_alloc_uninit" | "bedrock_alloc_zeroed" => {
                check_arity(2)?;
                let sz = int_to_usize_checked(extract_int(&args[0])?, fn_name)?;
                let al = int_to_usize_checked(extract_int(&args[1])?, fn_name)?;
                let p = self.mem.alloc_block(sz, al, true)?;
                self.mem.record_heap_alloc(sz.max(1) as u64);
                Ok(InterpVal::Ptr(p))
            }
            "bedrock_try_alloc" => {
                check_arity(3)?;
                let count = extract_int(&args[0])? as u64;
                let stride = extract_int(&args[1])? as u64;
                let al = extract_int(&args[2])? as u64;
                let ptr_bits = (self.opts.ptr_size * 8) as u32;
                let ptrdiff_max: u64 = (1u64 << (ptr_bits - 1)) - 1;
                if stride == 0 || count > ptrdiff_max / stride || al > (usize::MAX as u64) {
                    return Ok(InterpVal::Ptr(0));
                }
                let sz = if count == 0 {
                    1usize
                } else {
                    match (count as usize).checked_mul(stride as usize) {
                        Some(n) => n,
                        None => return Ok(InterpVal::Ptr(0)),
                    }
                };
                match self.mem.alloc_block(sz, al as usize, true) {
                    Ok(p) => {
                        self.mem.record_heap_alloc(sz.max(1) as u64);
                        Ok(InterpVal::Ptr(p))
                    }
                    Err(_) => Ok(InterpVal::Ptr(0)),
                }
            }
            "bedrock_realloc" => {
                check_arity(4)?;
                let ptr = extract_ptr(&args[0])?;
                let old_sz = int_to_usize_checked(extract_int(&args[1])?, fn_name)?;
                let new_sz = int_to_usize_checked(extract_int(&args[2])?, fn_name)?;
                let al = int_to_usize_checked(extract_int(&args[3])?, fn_name)?;
                if ptr == 0 {
                    let p = self.mem.alloc_block(new_sz, al, true)?;
                    self.mem.record_heap_alloc(new_sz.max(1) as u64);
                    return Ok(InterpVal::Ptr(p));
                }
                let Some(&idx) = self.mem.base_index.get(&ptr) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_realloc: invalid realloc of address 0x{:x} (not a block base)",
                        ptr
                    )));
                };
                if !self.mem.blocks[idx].writable {
                    return Err(Flow::Trap(format!(
                        "bedrock_realloc: cannot realloc read-only storage at 0x{:x}",
                        ptr
                    )));
                }
                if self.mem.blocks[idx].freed {
                    return Err(Flow::Trap(format!(
                        "bedrock_realloc: use-after-free in realloc of address 0x{:x}",
                        ptr
                    )));
                }
                let new_ptr = self.mem.alloc_block(new_sz, al, true)?;
                let copy_n = old_sz.min(new_sz);
                if copy_n > 0 {
                    let bs = self.mem.read_bytes(ptr, copy_n)?;
                    self.mem.write_bytes(new_ptr, &bs)?;
                }
                self.mem.free_block(ptr)?;
                self.mem.record_heap_alloc(new_sz.max(1) as u64);
                self.mem.record_heap_free();
                Ok(InterpVal::Ptr(new_ptr))
            }
            "bedrock_free" => {
                check_arity(1)?;
                let ptr = extract_ptr(&args[0])?;
                self.mem.free_block(ptr)?;
                if ptr != 0 {
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }

            // -- Arena allocator --
            "bedrock_arena_create" => {
                check_arity(0)?;
                let handle = self.mem.alloc_block(8, 8, true)?;
                self.mem.arenas.insert(handle, Vec::new());
                self.mem.record_heap_alloc(4096);
                Ok(InterpVal::Ptr(handle))
            }
            "bedrock_arena_alloc" | "bedrock_arena_alloc_uninit" => {
                check_arity(3)?;
                let arena = extract_ptr(&args[0])?;
                let sz = int_to_usize_checked(extract_int(&args[1])?, fn_name)?;
                let al = int_to_usize_checked(extract_int(&args[2])?, fn_name)?;
                if !self.mem.arenas.contains_key(&arena) {
                    return Err(Flow::Trap(format!(
                        "{}: invalid arena handle 0x{:x}",
                        fn_name, arena
                    )));
                }
                let ptr = self.mem.alloc_block(sz, al, true)?;
                self.mem.arenas.get_mut(&arena).unwrap().push(ptr);
                Ok(InterpVal::Ptr(ptr))
            }
            "bedrock_arena_reset" => {
                check_arity(1)?;
                let arena = extract_ptr(&args[0])?;
                let Some(ptrs) = self.mem.arenas.get_mut(&arena).map(std::mem::take) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_arena_reset: invalid or destroyed arena 0x{:x}",
                        arena
                    )));
                };
                for p in ptrs {
                    self.mem.free_block(p)?;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_arena_destroy" => {
                check_arity(1)?;
                let arena = extract_ptr(&args[0])?;
                let Some(ptrs) = self.mem.arenas.remove(&arena) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_arena_destroy: invalid or already destroyed arena 0x{:x}",
                        arena
                    )));
                };
                for p in ptrs {
                    self.mem.free_block(p)?;
                }
                self.mem.free_block(arena)?;
                self.mem.record_heap_free();
                Ok(InterpVal::Void)
            }

            // -- Shared / reference-counted helpers --
            "bedrock_shared_alloc" => {
                let (sz, al) = match args.len() {
                    1 => (
                        int_to_usize_checked(extract_int(&args[0])?, fn_name)?,
                        8usize,
                    ),
                    2 => (
                        int_to_usize_checked(extract_int(&args[0])?, fn_name)?,
                        int_to_usize_checked(extract_int(&args[1])?, fn_name)?,
                    ),
                    n => {
                        return Err(Flow::Error(format!(
                            "arity mismatch calling `bedrock_shared_alloc`: got {}, expected 1 or 2",
                            n
                        )))
                    }
                };
                let p = self.mem.alloc_block(sz, al, true)?;
                self.mem.shared_rc.insert(p, 1);
                self.mem.record_heap_alloc(sz.max(1) as u64);
                Ok(InterpVal::Ptr(p))
            }
            "bedrock_shared_inc" => {
                check_arity(1)?;
                let p = extract_ptr(&args[0])?;
                let Some(rc) = self.mem.shared_rc.get_mut(&p) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_shared_inc: invalid or freed shared pointer 0x{:x}",
                        p
                    )));
                };
                *rc += 1;
                if ret_type == CoreType::Ptr {
                    Ok(InterpVal::Ptr(p))
                } else {
                    Ok(InterpVal::Void)
                }
            }
            "bedrock_shared_dec" => {
                if args.is_empty() || args.len() > 2 {
                    return Err(Flow::Error(format!(
                        "arity mismatch calling `bedrock_shared_dec`: got {}, expected 1 or 2",
                        args.len()
                    )));
                }
                let p = extract_ptr(&args[0])?;
                let drop_fn = if args.len() == 2 {
                    extract_ptr(&args[1])?
                } else {
                    0
                };
                let reached_zero = {
                    let Some(rc) = self.mem.shared_rc.get_mut(&p) else {
                        return Err(Flow::Trap(format!(
                            "bedrock_shared_dec: invalid or freed shared pointer 0x{:x}",
                            p
                        )));
                    };
                    *rc -= 1;
                    *rc == 0
                };
                if reached_zero {
                    self.mem.shared_rc.remove(&p);
                    if drop_fn != 0 {
                        let _ = self.invoke_callback(
                            drop_fn,
                            &[InterpVal::Ptr(p)],
                            "bedrock_shared_dec",
                        )?;
                    } else {
                        self.mem.free_block(p)?;
                        self.mem.record_heap_free();
                    }
                }
                if ret_type == CoreType::Void {
                    Ok(InterpVal::Void)
                } else {
                    Ok(InterpVal::Int(if reached_zero { 1 } else { 0 }, ret_type))
                }
            }
            "bedrock_shared_ptr" => {
                check_arity(1)?;
                let p = extract_ptr(&args[0])?;
                if !self.mem.shared_rc.contains_key(&p) {
                    return Err(Flow::Trap(format!(
                        "bedrock_shared_ptr: invalid or freed shared pointer 0x{:x}",
                        p
                    )));
                }
                Ok(InterpVal::Ptr(p))
            }
            "bedrock_shared_free" => {
                check_arity(1)?;
                let p = extract_ptr(&args[0])?;
                self.mem.shared_rc.remove(&p);
                self.mem.free_block(p)?;
                if p != 0 {
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }

            // -- Epoch-based reclamation --
            "bedrock_epoch_enter" => {
                check_arity(0)?;
                self.epoch_depth += 1;
                Ok(InterpVal::Void)
            }
            "bedrock_epoch_exit" => {
                check_arity(0)?;
                if self.epoch_depth == 0 {
                    return Err(Flow::Trap(
                        "bedrock_epoch_exit: epoch depth underflow".to_string(),
                    ));
                }
                self.epoch_depth -= 1;
                if self.epoch_depth == 0 {
                    self.drain_retired()?;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_epoch_retire" => {
                if args.is_empty() || args.len() > 2 {
                    return Err(Flow::Error(format!(
                        "arity mismatch calling `bedrock_epoch_retire`: got {}, expected 1 or 2",
                        args.len()
                    )));
                }
                let ptr = extract_ptr(&args[0])?;
                let drop_fn = if args.len() == 2 {
                    extract_ptr(&args[1])?
                } else {
                    0
                };
                if ptr != 0 {
                    self.epoch_retired_cnt += 1;
                    if self.epoch_depth == 0 {
                        self.run_epoch_drop(ptr, drop_fn)?;
                    } else {
                        self.epoch_retired.push((ptr, drop_fn));
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_epoch_reclaim" | "bedrock_epoch_collect" => {
                check_arity(0)?;
                if self.epoch_depth == 0 {
                    self.drain_retired()?;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_epoch_stats" => {
                check_arity(2)?;
                let out_retired = extract_ptr(&args[0])?;
                let out_reclaimed = extract_ptr(&args[1])?;
                if out_retired != 0 {
                    self.mem.write_u64(out_retired, self.epoch_retired_cnt)?;
                }
                if out_reclaimed != 0 {
                    self.mem
                        .write_u64(out_reclaimed, self.epoch_reclaimed_cnt)?;
                }
                Ok(InterpVal::Void)
            }

            // -- Native actors (refcounted + deterministic DST scheduling) --
            "bedrock_actor_init" => {
                check_arity(3)?;
                let hdr = extract_ptr(&args[0])?;
                let self_ptr = extract_ptr(&args[1])?;
                let drop_fn = extract_ptr(&args[2])?;
                self.actors.insert(
                    hdr,
                    ActorState {
                        self_ptr,
                        drop_fn,
                        refcount: 1,
                        stopped: false,
                        busy: false,
                        queue: VecDeque::new(),
                        ready: false,
                    },
                );
                Ok(InterpVal::Void)
            }
            "bedrock_actor_retain" => {
                check_arity(1)?;
                let hdr = extract_ptr(&args[0])?;
                if hdr != 0 {
                    let a = self.actors.get_mut(&hdr).ok_or_else(|| {
                        Flow::Trap(format!(
                            "bedrock_actor_retain: unknown actor header 0x{:x}",
                            hdr
                        ))
                    })?;
                    a.refcount += 1;
                }
                Ok(InterpVal::Void)
            }
            "bedrock_actor_release" => {
                check_arity(1)?;
                let hdr = extract_ptr(&args[0])?;
                self.actor_release(hdr)?;
                Ok(InterpVal::Void)
            }
            "bedrock_actor_stop" => {
                check_arity(1)?;
                let hdr = extract_ptr(&args[0])?;
                if hdr != 0 {
                    let a = self.actors.get_mut(&hdr).ok_or_else(|| {
                        Flow::Trap(format!(
                            "bedrock_actor_stop: unknown actor header 0x{:x}",
                            hdr
                        ))
                    })?;
                    a.stopped = true;
                    if !a.queue.is_empty() {
                        self.actor_mark_ready(hdr);
                        self.actor_run_ready()?;
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_actor_is_stopped" => {
                check_arity(1)?;
                let hdr = extract_ptr(&args[0])?;
                let st = if hdr == 0 {
                    1
                } else {
                    self.actors.get(&hdr).map_or(1, |a| if a.stopped { 1 } else { 0 })
                };
                Ok(InterpVal::Int(st, CoreType::I32))
            }
            "bedrock_actor_msg_new" => {
                check_arity(2)?;
                let sz = int_to_usize_checked(extract_int(&args[0])?, fn_name)?;
                let al = int_to_usize_checked(extract_int(&args[1])?, fn_name)?;
                let p = self.mem.alloc_block(sz.max(1), al.max(16), true)?;
                self.mem.record_heap_alloc(sz.max(1) as u64);
                Ok(InterpVal::Ptr(p))
            }
            "bedrock_actor_post" => {
                check_arity(3)?;
                let hdr = extract_ptr(&args[0])?;
                let deliver = extract_ptr(&args[1])?;
                let env_ptr = extract_ptr(&args[2])?;
                let (self_ptr, stopped) = {
                    let a = self.actors.get_mut(&hdr).ok_or_else(|| {
                        Flow::Trap(format!(
                            "bedrock_actor_post: unknown actor header 0x{:x}",
                            hdr
                        ))
                    })?;
                    if !a.stopped {
                        a.queue.push_back(ActorMsg {
                            deliver,
                            env_ptr,
                            reply_buf: 0,
                        });
                    }
                    (a.self_ptr, a.stopped)
                };
                if stopped {
                    let res = self.invoke_callback(
                        deliver,
                        &[
                            InterpVal::Ptr(self_ptr),
                            InterpVal::Ptr(env_ptr),
                            InterpVal::Ptr(0),
                            InterpVal::Int(0, CoreType::I32),
                        ],
                        "bedrock_actor_post_stopped",
                    );
                    self.mem.free_block(env_ptr)?;
                    self.mem.record_heap_free();
                    res?;
                    return Ok(InterpVal::Void);
                }
                self.actor_mark_ready(hdr);
                self.actor_run_ready()?;
                Ok(InterpVal::Void)
            }
            "bedrock_actor_ask" => {
                check_arity(9)?;
                let hdr = extract_ptr(&args[0])?;
                let deliver = extract_ptr(&args[1])?;
                let env_ptr = extract_ptr(&args[2])?;
                let reply_buf = extract_ptr(&args[3])?;
                let _reply_sz = extract_int(&args[4])?;
                let _reply_al = extract_int(&args[5])?;
                let _reply_drop = extract_ptr(&args[6])?;
                let _timeout_ns = extract_int(&args[7])?;
                let raw_flags = extract_int(&args[8])?;
                let allow_fail = (raw_flags & 1) != 0;
                let env_on_stack = (raw_flags & 2) != 0;

                let (self_ptr, stopped, busy) = {
                    let a = self.actors.get(&hdr).ok_or_else(|| {
                        Flow::Trap(format!(
                            "bedrock_actor_ask: unknown actor header 0x{:x}",
                            hdr
                        ))
                    })?;
                    (a.self_ptr, a.stopped, a.busy)
                };
                if stopped {
                    let res = self.invoke_callback(
                        deliver,
                        &[
                            InterpVal::Ptr(self_ptr),
                            InterpVal::Ptr(env_ptr),
                            InterpVal::Ptr(0),
                            InterpVal::Int(0, CoreType::I32),
                        ],
                        "bedrock_actor_ask_stopped",
                    );
                    if !env_on_stack {
                        self.mem.free_block(env_ptr)?;
                        self.mem.record_heap_free();
                    }
                    res?;
                    if allow_fail {
                        return Ok(InterpVal::Int(1, CoreType::I32));
                    }
                    return Err(Flow::Trap(
                        "actor stopped: ask! to a stopped actor".to_string(),
                    ));
                }
                if busy || self.actor_cur == Some(hdr) {
                    let _ = self.invoke_callback(
                        deliver,
                        &[
                            InterpVal::Ptr(self_ptr),
                            InterpVal::Ptr(env_ptr),
                            InterpVal::Ptr(0),
                            InterpVal::Int(0, CoreType::I32),
                        ],
                        "bedrock_actor_ask_deadlock",
                    );
                    if !env_on_stack {
                        let _ = self.mem.free_block(env_ptr);
                        self.mem.record_heap_free();
                    }
                    return Err(Flow::Trap(
                        "actor deadlock: ask! to an actor whose handler is still running"
                            .to_string(),
                    ));
                }
                if let Some(a) = self.actors.get_mut(&hdr) {
                    a.refcount += 1;
                }
                // Drain earlier queued messages on `hdr` first (FIFO order).
                while self
                    .actors
                    .get(&hdr)
                    .map(|a| !a.queue.is_empty())
                    .unwrap_or(false)
                {
                    self.actor_run_one(hdr)?;
                }
                let stopped_now = self.actors.get(&hdr).map_or(true, |a| a.stopped);
                if stopped_now {
                    let res = self.invoke_callback(
                        deliver,
                        &[
                            InterpVal::Ptr(self_ptr),
                            InterpVal::Ptr(env_ptr),
                            InterpVal::Ptr(0),
                            InterpVal::Int(0, CoreType::I32),
                        ],
                        "bedrock_actor_ask_stopped",
                    );
                    if !env_on_stack {
                        self.mem.free_block(env_ptr)?;
                        self.mem.record_heap_free();
                    }
                    self.actor_release(hdr)?;
                    self.actor_run_ready()?;
                    res?;
                    if allow_fail {
                        return Ok(InterpVal::Int(1, CoreType::I32));
                    }
                    return Err(Flow::Trap(
                        "actor stopped: ask! to a stopped actor".to_string(),
                    ));
                }
                if let Some(a) = self.actors.get_mut(&hdr) {
                    a.busy = true;
                }
                let prev_cur = self.actor_cur.replace(hdr);
                self.actor_depth += 1;
                let call_res = self.invoke_callback(
                    deliver,
                    &[
                        InterpVal::Ptr(self_ptr),
                        InterpVal::Ptr(env_ptr),
                        InterpVal::Ptr(reply_buf),
                        InterpVal::Int(1, CoreType::I32),
                    ],
                    "bedrock_actor_ask",
                );
                self.actor_depth -= 1;
                self.actor_cur = prev_cur;
                if let Some(a) = self.actors.get_mut(&hdr) {
                    a.busy = false;
                }
                if !env_on_stack {
                    self.mem.free_block(env_ptr)?;
                    self.mem.record_heap_free();
                }
                let more = self
                    .actors
                    .get(&hdr)
                    .map(|a| !a.queue.is_empty())
                    .unwrap_or(false);
                if more {
                    self.actor_mark_ready(hdr);
                }
                self.actor_release(hdr)?;
                call_res?;
                self.actor_run_ready()?;
                Ok(InterpVal::Int(0, CoreType::I32))
            }
            "bedrock_actor_drain" => {
                check_arity(0)?;
                self.actor_run_ready()?;
                Ok(InterpVal::Void)
            }
            "bedrock_actor_set_workers" => {
                check_arity(1)?;
                let _ = extract_int(&args[0])?;
                Ok(InterpVal::Void)
            }
            "bedrock_actor_sim_begin" => {
                check_arity(1)?;
                let seed = extract_int(&args[0])? as u64;
                self.actor_sim_mode = true;
                self.actor_sim_rng = if seed != 0 {
                    seed
                } else {
                    0x9e3779b97f4a7c15
                };
                self.actor_depth = 0;
                self.actor_ready.clear();
                Ok(InterpVal::Void)
            }
            "bedrock_actor_sim_end" => {
                check_arity(0)?;
                self.actor_run_ready()?;
                self.actor_sim_mode = false;
                Ok(InterpVal::Void)
            }

            // -- CPU features, traps, suspend / fiber / sync / mpsc --
            "bedrock_cpu_features" => {
                check_arity(0)?;
                Ok(InterpVal::Int(
                    self.opts.static_cpu_features as i128,
                    CoreType::I64,
                ))
            }
            "bedrock_trap" => Err(Flow::Trap("bedrock_trap".to_string())),
            "abort" => Err(Flow::Trap("abort".to_string())),
            "bedrock_suspend_yield" => {
                check_arity(0)?;
                Ok(InterpVal::Void)
            }
            "bedrock_fiber_create" => {
                check_arity(3)?;
                let fn_addr = extract_ptr(&args[0])?;
                let arg_addr = extract_ptr(&args[1])?;
                let h = self.mem.alloc_block(8, 8, true)?;
                self.mem.fibers.insert(h, (fn_addr, arg_addr, false));
                self.mem.record_heap_alloc(8);
                Ok(InterpVal::Ptr(h))
            }
            "bedrock_fiber_reset" => {
                check_arity(3)?;
                let h = extract_ptr(&args[0])?;
                let fn_addr = extract_ptr(&args[1])?;
                let arg_addr = extract_ptr(&args[2])?;
                if h != 0 {
                    self.mem.fibers.insert(h, (fn_addr, arg_addr, false));
                }
                Ok(InterpVal::Void)
            }
            "bedrock_fiber_destroy" => {
                check_arity(1)?;
                let h = extract_ptr(&args[0])?;
                if h != 0 {
                    self.mem.fibers.remove(&h);
                    let _ = self.mem.free_block(h);
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }
            "bedrock_fiber_resume" => {
                check_arity(3)?;
                let h = extract_ptr(&args[0])?;
                let out_tok_ptr = extract_ptr(&args[2])?;
                if out_tok_ptr != 0 {
                    self.mem
                        .store_val(CoreType::I64, out_tok_ptr, &InterpVal::Int(0, CoreType::I64))?;
                }
                if h != 0 {
                    if let Some((fn_addr, arg_addr, done)) = self.mem.fibers.get(&h).copied() {
                        if !done && fn_addr != 0 {
                            if let Some(entry) = self.mem.fibers.get_mut(&h) {
                                entry.2 = true;
                            }
                            self.mem.in_fiber_depth += 1;
                            let res = self.invoke_callback_typed(
                                fn_addr,
                                &[InterpVal::Ptr(arg_addr)],
                                CoreType::Void,
                                "bedrock_fiber_resume",
                            );
                            self.mem.in_fiber_depth -= 1;
                            res?;
                        }
                    }
                }
                Ok(InterpVal::Int(0, CoreType::I32))
            }
            "bedrock_fiber_park" => {
                check_arity(1)?;
                Ok(InterpVal::Int(0, CoreType::I64))
            }
            "bedrock_fiber_in_fiber" => {
                check_arity(0)?;
                Ok(InterpVal::Int(
                    if self.mem.in_fiber_depth > 0 { 1 } else { 0 },
                    CoreType::I32,
                ))
            }
            "bedrock_set_yield_hook"
            | "bedrock_set_wait_hook"
            | "bedrock_fiber_set_tls_hooks" => Ok(InterpVal::Void),

            // -- Single-threaded mutex & condvar (for bedrock/std/sync) --
            "bedrock_mutex_new" => {
                check_arity(0)?;
                let id = self.mem.next_sync_id;
                self.mem.next_sync_id += 1;
                self.mem.mutexes.insert(id, false);
                self.mem.record_heap_alloc(64);
                Ok(InterpVal::Int(id as i128, CoreType::I64))
            }
            "bedrock_mutex_free" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    self.mem.mutexes.remove(&h);
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }
            "bedrock_mutex_lock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(locked) = self.mem.mutexes.get_mut(&h) {
                        *locked = true;
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_mutex_trylock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                let ok = if h != 0 {
                    if let Some(locked) = self.mem.mutexes.get_mut(&h) {
                        if !*locked {
                            *locked = true;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok(InterpVal::Int(if ok { 1 } else { 0 }, CoreType::I32))
            }
            "bedrock_mutex_unlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(locked) = self.mem.mutexes.get_mut(&h) {
                        *locked = false;
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_cond_new" => {
                check_arity(0)?;
                let id = self.mem.next_sync_id;
                self.mem.next_sync_id += 1;
                self.mem.record_heap_alloc(64);
                Ok(InterpVal::Int(id as i128, CoreType::I64))
            }
            "bedrock_cond_free" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }
            "bedrock_cond_wait"
            | "bedrock_cond_signal"
            | "bedrock_cond_broadcast" => Ok(InterpVal::Void),
            "bedrock_cond_timedwait_ns" => Ok(InterpVal::Int(0, CoreType::I32)),
            "bedrock_rmutex_new" => {
                check_arity(0)?;
                let id = self.mem.next_sync_id;
                self.mem.next_sync_id += 1;
                self.mem.rmutexes.insert(id, 0);
                self.mem.record_heap_alloc(64);
                Ok(InterpVal::Int(id as i128, CoreType::I64))
            }
            "bedrock_rmutex_free" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    self.mem.rmutexes.remove(&h);
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rmutex_lock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(depth) = self.mem.rmutexes.get_mut(&h) {
                        *depth += 1;
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rmutex_trylock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                let ok = if h != 0 {
                    if let Some(depth) = self.mem.rmutexes.get_mut(&h) {
                        *depth += 1;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok(InterpVal::Int(if ok { 1 } else { 0 }, CoreType::I32))
            }
            "bedrock_rmutex_unlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(depth) = self.mem.rmutexes.get_mut(&h) {
                        *depth = depth.saturating_sub(1);
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rwlock_new" => {
                check_arity(0)?;
                let id = self.mem.next_sync_id;
                self.mem.next_sync_id += 1;
                self.mem.rwlocks.insert(id, 0);
                self.mem.record_heap_alloc(64);
                Ok(InterpVal::Int(id as i128, CoreType::I64))
            }
            "bedrock_rwlock_free" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    self.mem.rwlocks.remove(&h);
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rwlock_rdlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(st) = self.mem.rwlocks.get_mut(&h) {
                        if *st >= 0 {
                            *st += 1;
                        }
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rwlock_tryrdlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                let ok = if h != 0 {
                    if let Some(st) = self.mem.rwlocks.get_mut(&h) {
                        if *st >= 0 {
                            *st += 1;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok(InterpVal::Int(if ok { 1 } else { 0 }, CoreType::I32))
            }
            "bedrock_rwlock_wrlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(st) = self.mem.rwlocks.get_mut(&h) {
                        *st = -1;
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_rwlock_trywrlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                let ok = if h != 0 {
                    if let Some(st) = self.mem.rwlocks.get_mut(&h) {
                        if *st == 0 {
                            *st = -1;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok(InterpVal::Int(if ok { 1 } else { 0 }, CoreType::I32))
            }
            "bedrock_rwlock_unlock" => {
                check_arity(1)?;
                let h = to_signed(64, extract_int(&args[0])?) as i64;
                if h != 0 {
                    if let Some(st) = self.mem.rwlocks.get_mut(&h) {
                        if *st < 0 {
                            *st = 0;
                        } else if *st > 0 {
                            *st -= 1;
                        }
                    }
                }
                Ok(InterpVal::Void)
            }
            "bedrock_sync_trap" => {
                check_arity(1)?;
                let code = to_signed(32, extract_int(&args[0])?) as i32;
                Err(Flow::Trap(format!(
                    "bedrock_sync_trap(code={}): reentrant mutable borrow conflict",
                    code
                )))
            }

            // -- MPSC queue --
            "bedrock_mpsc_create" => {
                check_arity(0)?;
                let h = self.mem.alloc_block(8, 8, true)?;
                self.mem.mpsc_queues.insert(h, VecDeque::new());
                self.mem.record_heap_alloc(8);
                Ok(InterpVal::Ptr(h))
            }
            "bedrock_mpsc_push" => {
                check_arity(2)?;
                let q = extract_ptr(&args[0])?;
                let payload = extract_ptr(&args[1])?;
                let Some(dq) = self.mem.mpsc_queues.get_mut(&q) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_mpsc_push: invalid queue handle 0x{:x}",
                        q
                    )));
                };
                dq.push_back(payload);
                Ok(InterpVal::Void)
            }
            "bedrock_mpsc_pop" => {
                check_arity(1)?;
                let q = extract_ptr(&args[0])?;
                let Some(dq) = self.mem.mpsc_queues.get_mut(&q) else {
                    return Err(Flow::Trap(format!(
                        "bedrock_mpsc_pop: invalid queue handle 0x{:x}",
                        q
                    )));
                };
                Ok(InterpVal::Ptr(dq.pop_front().unwrap_or(0)))
            }
            "bedrock_mpsc_destroy" => {
                check_arity(1)?;
                let q = extract_ptr(&args[0])?;
                if q != 0 {
                    if self.mem.mpsc_queues.remove(&q).is_none() {
                        return Err(Flow::Trap(format!(
                            "bedrock_mpsc_destroy: invalid or destroyed queue handle 0x{:x}",
                            q
                        )));
                    }
                    self.mem.free_block(q)?;
                    self.mem.record_heap_free();
                }
                Ok(InterpVal::Void)
            }

            _ => {
                if let Some(mut cb) = self.c_import_cb.take() {
                    let res = {
                        let mut hm = HostMem { mem: &mut self.mem };
                        cb(&mut hm, fn_name, args, ret_type)
                    };
                    self.c_import_cb = Some(cb);
                    res.map_err(Flow::Error)
                } else {
                    Err(Flow::Error(format!(
                        "no C import handler provided for `{}`",
                        fn_name
                    )))
                }
            }
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexpr::Loc;

    fn loc() -> Loc {
        Loc::unknown()
    }

    fn int_e(v: i128, ty: CoreType) -> CoreExpr {
        CoreExpr::Atom(CoreAtom::Int(v, ty))
    }

    fn var_e(name: &str, ty: CoreType) -> CoreExpr {
        CoreExpr::Atom(CoreAtom::Var(name.to_string(), ty))
    }

    fn make_fn(
        name: &str,
        params: Vec<(&str, CoreType)>,
        ret_types: Vec<CoreType>,
        body: CoreExpr,
    ) -> CoreFn {
        CoreFn {
            name: name.to_string(),
            export: true,
            params: params.into_iter().map(|(n, t)| (n.to_string(), t)).collect(),
            ret_types,
            body: body.into(),
            loc: loc(),
            attrs: CoreFnAttrs::default(),
        }
    }

    fn run_single(body: CoreExpr, ret_ty: CoreType) -> InterpResult {
        let prog = CoreProg {
            imports: vec![],
            fns: vec![make_fn("main", vec![], vec![ret_ty], body)],
            dispatch_tables: vec![],
        };
        interp_core_prog(&prog, "main", &[], &InterpOptions::default()).unwrap()
    }

    #[test]
    fn test_integer_arithmetic_crc_clmul_and_traps() {
        // Wrapping add + sub + mul (including nuw/nsw wrapping like core-interp.rkt)
        let e = CoreExpr::BinOp {
            op: CoreBinOp::AddNuw,
            ty: CoreType::I8,
            lhs: Box::new(int_e(250, CoreType::I8)),
            rhs: Box::new(int_e(10, CoreType::I8)),
            loc: loc(),
        };
        assert_eq!(
            run_single(e, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(4, CoreType::I8)])
        );

        // Signed/unsigned mulhi on i64
        let umulhi = CoreExpr::BinOp {
            op: CoreBinOp::UMulHi,
            ty: CoreType::I64,
            lhs: Box::new(int_e(-1, CoreType::I64)),
            rhs: Box::new(int_e(2, CoreType::I64)),
            loc: loc(),
        };
        assert_eq!(
            run_single(umulhi, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(1, CoreType::I64)])
        );

        let smulhi = CoreExpr::BinOp {
            op: CoreBinOp::SMulHi,
            ty: CoreType::I8,
            lhs: Box::new(int_e(-1, CoreType::I8)),
            rhs: Box::new(int_e(1, CoreType::I8)),
            loc: loc(),
        };
        assert_eq!(
            run_single(smulhi, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(255, CoreType::I8)])
        );

        // Division by zero & signed MIN / -1 trap
        let div0 = CoreExpr::BinOp {
            op: CoreBinOp::UDiv,
            ty: CoreType::I64,
            lhs: Box::new(int_e(10, CoreType::I64)),
            rhs: Box::new(int_e(0, CoreType::I64)),
            loc: loc(),
        };
        assert!(matches!(run_single(div0, CoreType::I64), InterpResult::Trap(_)));

        let sdiv_ovf = CoreExpr::BinOp {
            op: CoreBinOp::SDiv,
            ty: CoreType::I8,
            lhs: Box::new(int_e(-128, CoreType::I8)),
            rhs: Box::new(int_e(-1, CoreType::I8)),
            loc: loc(),
        };
        assert!(matches!(
            run_single(sdiv_ovf, CoreType::I8),
            InterpResult::Trap(_)
        ));

        // IEEE 802.3 CRC32 ("123456789" -> 0xcbf43926)
        let mut crc = 0xffff_ffffu64;
        for &b in b"123456789" {
            crc = ieee_crc_update(crc, b as u64, 8);
        }
        assert_eq!(crc ^ 0xffff_ffff, 0xcbf4_3926);

        // Clmul64 -> V2I64
        let clm = CoreExpr::BinOp {
            op: CoreBinOp::Clmul64,
            ty: CoreType::I64,
            lhs: Box::new(int_e(1i128 << 63, CoreType::I64)),
            rhs: Box::new(int_e(3, CoreType::I64)),
            loc: loc(),
        };
        assert_eq!(
            run_single(clm, CoreType::V2I64),
            InterpResult::Values(vec![InterpVal::Vec(
                vec![
                    InterpVal::Int(1i128 << 63, CoreType::I64),
                    InterpVal::Int(1, CoreType::I64),
                ],
                CoreType::V2I64
            )])
        );
    }

    #[test]
    fn test_simd_bitcast_and_masks() {
        let splat = CoreExpr::UnOp {
            op: CoreUnOp::VSplat,
            from_ty: CoreType::I32,
            to_ty: CoreType::V4I32,
            arg: Box::new(int_e(0x0403_0201, CoreType::I32)),
            loc: loc(),
        };
        let cast = CoreExpr::UnOp {
            op: CoreUnOp::Bitcast,
            from_ty: CoreType::V4I32,
            to_ty: CoreType::V16I8,
            arg: Box::new(splat),
            loc: loc(),
        };
        let lane5 = CoreExpr::VExtract {
            vec_ty: CoreType::V16I8,
            vec: Box::new(cast),
            idx: Box::new(int_e(5, CoreType::I64)),
            loc: loc(),
        };
        assert_eq!(
            run_single(lane5, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(2, CoreType::I8)])
        );

        // Compare two V4I32 vectors -> V4I1 -> VMovemask
        let a = CoreExpr::VInsert {
            vec_ty: CoreType::V4I32,
            vec: Box::new(CoreExpr::Atom(CoreAtom::Undef(CoreType::V4I32))),
            idx: Box::new(int_e(2, CoreType::I64)),
            val: Box::new(int_e(7, CoreType::I32)),
            loc: loc(),
        };
        let b = CoreExpr::UnOp {
            op: CoreUnOp::VSplat,
            from_ty: CoreType::I32,
            to_ty: CoreType::V4I32,
            arg: Box::new(int_e(7, CoreType::I32)),
            loc: loc(),
        };
        let cmp = CoreExpr::BinOp {
            op: CoreBinOp::Eq,
            ty: CoreType::V4I32,
            lhs: Box::new(a),
            rhs: Box::new(b),
            loc: loc(),
        };
        let mm = CoreExpr::UnOp {
            op: CoreUnOp::VMovemask,
            from_ty: CoreType::V4I1,
            to_ty: CoreType::I64,
            arg: Box::new(cmp),
            loc: loc(),
        };
        assert_eq!(
            run_single(mm, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(0b0100, CoreType::I64)])
        );
    }

    #[test]
    fn test_memory_uaf_readonly_and_scoped_slot_break() {
        // ScopedSlot escaped via Break -> UAF trap on subsequent load
        let prog = CoreProg {
            imports: vec![],
            dispatch_tables: vec![],
            fns: vec![make_fn(
                "main",
                vec![],
                vec![CoreType::I64],
                CoreExpr::Let {
                    name: "escaped".into(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::Loop {
                        label: None,
                        bindings: vec![],
                        body: Box::new(CoreExpr::ScopedSlot {
                            name: "s".into(),
                            size: 8,
                            align: 8,
                            body: Box::new(CoreExpr::Break {
                                label: None,
                                vals: vec![var_e("s", CoreType::Ptr)],
                                loc: loc(),
                            }),
                            loc: loc(),
                        }),
                        res_tys: vec![CoreType::Ptr],
                        loc: loc(),
                    }),
                    body: Box::new(CoreExpr::Load {
                        ty: CoreType::I64,
                        addr: Box::new(var_e("escaped", CoreType::Ptr)),
                        align: 8,
                        loc: loc(),
                    }),
                    loc: loc(),
                },
            )],
        };
        let res = interp_core_prog(&prog, "main", &[], &InterpOptions::default()).unwrap();
        assert!(matches!(res, InterpResult::Trap(ref s) if s.contains("use-after-free")));

        // Writing to read-only static storage traps
        let ro_write = CoreExpr::Begin {
            exprs: vec![
                CoreExpr::Store {
                    ty: CoreType::I8,
                    addr: Box::new(CoreExpr::Storage {
                        scope: CoreStorageScope::Static,
                        name: None,
                        bytes: vec![1, 2, 3, 4],
                        align: 1,
                        loc: loc(),
                    }),
                    val: Box::new(int_e(9, CoreType::I8)),
                    align: 1,
                    loc: loc(),
                },
                int_e(0, CoreType::I64),
            ],
            loc: loc(),
        };
        assert!(matches!(
            run_single(ro_write, CoreType::I64),
            InterpResult::Trap(ref s) if s.contains("read-only")
        ));
    }

    #[test]
    fn test_labeled_loops_and_step_limit() {
        // Outer loop sums i = 0..3, inner loop breaks to outer when j == 2
        let body = CoreExpr::Loop {
            label: Some("outer".into()),
            bindings: vec![("sum".into(), CoreType::I64, int_e(0, CoreType::I64))],
            body: Box::new(CoreExpr::Loop {
                label: None,
                bindings: vec![("j".into(), CoreType::I64, int_e(0, CoreType::I64))],
                body: Box::new(CoreExpr::If {
                    cond: Box::new(CoreExpr::BinOp {
                        op: CoreBinOp::Eq,
                        ty: CoreType::I64,
                        lhs: Box::new(var_e("j", CoreType::I64)),
                        rhs: Box::new(int_e(2, CoreType::I64)),
                        loc: loc(),
                    }),
                    then_br: Box::new(CoreExpr::Break {
                        label: Some("outer".into()),
                        vals: vec![var_e("sum", CoreType::I64)],
                        loc: loc(),
                    }),
                    else_br: Box::new(CoreExpr::Continue {
                        label: None,
                        args: vec![CoreExpr::BinOp {
                            op: CoreBinOp::Add,
                            ty: CoreType::I64,
                            lhs: Box::new(var_e("j", CoreType::I64)),
                            rhs: Box::new(int_e(1, CoreType::I64)),
                            loc: loc(),
                        }],
                        loc: loc(),
                    }),
                    tys: vec![CoreType::I64],
                    loc: loc(),
                }),
                res_tys: vec![CoreType::I64],
                loc: loc(),
            }),
            res_tys: vec![CoreType::I64],
            loc: loc(),
        };
        assert_eq!(
            run_single(body, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(0, CoreType::I64)])
        );

        // Infinite loop hits step_limit
        let inf = CoreExpr::Loop {
            label: None,
            bindings: vec![],
            body: Box::new(CoreExpr::Continue {
                label: None,
                args: vec![],
                loc: loc(),
            }),
            res_tys: vec![CoreType::I64],
            loc: loc(),
        };
        let prog = CoreProg {
            imports: vec![],
            fns: vec![make_fn("main", vec![], vec![CoreType::I64], inf)],
            dispatch_tables: vec![],
        };
        let opts = InterpOptions {
            step_limit: 50,
            ..Default::default()
        };
        let err = interp_core_prog(&prog, "main", &[], &opts).unwrap_err();
        assert_eq!(err, "interpreter step limit exceeded");
    }

    #[test]
    fn test_epoch_retire_with_fnptr_callback_and_cpu_features() {
        let drop_fn = make_fn(
            "my_drop",
            vec![("p", CoreType::Ptr)],
            vec![],
            CoreExpr::CallC {
                fn_name: "bedrock_free".into(),
                args: vec![var_e("p", CoreType::Ptr)],
                ret_type: CoreType::Void,
                loc: loc(),
            },
        );
        let main_fn = make_fn(
            "main",
            vec![],
            vec![CoreType::I64],
            CoreExpr::Let {
                name: "p".into(),
                ty: CoreType::Ptr,
                rhs: Box::new(CoreExpr::CallC {
                    fn_name: "bedrock_alloc".into(),
                    args: vec![int_e(8, CoreType::I64), int_e(8, CoreType::I64)],
                    ret_type: CoreType::Ptr,
                    loc: loc(),
                }),
                body: Box::new(CoreExpr::Begin {
                    exprs: vec![
                        CoreExpr::CallC {
                            fn_name: "bedrock_epoch_enter".into(),
                            args: vec![],
                            ret_type: CoreType::Void,
                            loc: loc(),
                        },
                        CoreExpr::CallC {
                            fn_name: "bedrock_epoch_retire".into(),
                            args: vec![
                                var_e("p", CoreType::Ptr),
                                CoreExpr::Atom(CoreAtom::FnPtr("my_drop".into())),
                            ],
                            ret_type: CoreType::Void,
                            loc: loc(),
                        },
                        // Still alive inside epoch!
                        CoreExpr::Store {
                            ty: CoreType::I64,
                            addr: Box::new(var_e("p", CoreType::Ptr)),
                            val: Box::new(int_e(123, CoreType::I64)),
                            align: 8,
                            loc: loc(),
                        },
                        CoreExpr::CallC {
                            fn_name: "bedrock_epoch_exit".into(),
                            args: vec![],
                            ret_type: CoreType::Void,
                            loc: loc(),
                        },
                        // Return static_cpu_features
                        CoreExpr::CallC {
                            fn_name: "bedrock_cpu_features".into(),
                            args: vec![],
                            ret_type: CoreType::I64,
                            loc: loc(),
                        },
                    ],
                    loc: loc(),
                }),
                loc: loc(),
            },
        );
        let prog = CoreProg {
            imports: vec![],
            fns: vec![drop_fn, main_fn],
            dispatch_tables: vec![],
        };
        let opts = InterpOptions {
            static_cpu_features: 0x2a,
            ..Default::default()
        };
        let res = interp_core_prog(&prog, "main", &[], &opts).unwrap();
        assert_eq!(
            res,
            InterpResult::Values(vec![InterpVal::Int(0x2a, CoreType::I64)])
        );
    }

    #[test]
    fn test_format_interp_val() {
        assert_eq!(format_interp_val(&InterpVal::Int(1, CoreType::I1)), "true");
        assert_eq!(format_interp_val(&InterpVal::Int(0, CoreType::I1)), "false");
        assert_eq!(format_interp_val(&InterpVal::Int(42, CoreType::I64)), "42");
        assert_eq!(format_interp_val(&InterpVal::Ptr(0)), "null");
        assert_eq!(format_interp_val(&InterpVal::Ptr(0x100000)), "0x100000");
        assert_eq!(format_interp_val(&InterpVal::Void), "void");
        assert_eq!(
            format_interp_val(&InterpVal::Vec(
                vec![
                    InterpVal::Int(1, CoreType::I64),
                    InterpVal::Int(2, CoreType::I64),
                ],
                CoreType::V2I64
            )),
            "[1, 2]"
        );
    }

    #[test]
    fn test_bitops_rotates_saturating_and_minmax() {
        // Rotl / Rotr on i8
        let rotl = CoreExpr::BinOp {
            op: CoreBinOp::Rotl,
            ty: CoreType::I8,
            lhs: Box::new(int_e(0b1000_0001, CoreType::I8)),
            rhs: Box::new(int_e(1, CoreType::I8)),
            loc: loc(),
        };
        assert_eq!(
            run_single(rotl, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(0b0000_0011, CoreType::I8)])
        );
        let rotr0 = CoreExpr::BinOp {
            op: CoreBinOp::Rotr,
            ty: CoreType::I64,
            lhs: Box::new(int_e(0xdead_beef, CoreType::I64)),
            rhs: Box::new(int_e(64, CoreType::I64)),
            loc: loc(),
        };
        assert_eq!(
            run_single(rotr0, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(0xdead_beef, CoreType::I64)])
        );

        // Saturating add/sub
        let uadd = CoreExpr::BinOp {
            op: CoreBinOp::UAddSat,
            ty: CoreType::I8,
            lhs: Box::new(int_e(200, CoreType::I8)),
            rhs: Box::new(int_e(100, CoreType::I8)),
            loc: loc(),
        };
        assert_eq!(
            run_single(uadd, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(255, CoreType::I8)])
        );
        let ssub = CoreExpr::BinOp {
            op: CoreBinOp::SSubSat,
            ty: CoreType::I8,
            lhs: Box::new(int_e(-100, CoreType::I8)),
            rhs: Box::new(int_e(50, CoreType::I8)),
            loc: loc(),
        };
        assert_eq!(
            run_single(ssub, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(128, CoreType::I8)]) // -128 unsigned
        );

        // Ctz / Clz / Popcnt / Bswap
        let clz0 = CoreExpr::UnOp {
            op: CoreUnOp::Clz,
            from_ty: CoreType::I16,
            to_ty: CoreType::I16,
            arg: Box::new(int_e(0, CoreType::I16)),
            loc: loc(),
        };
        assert_eq!(
            run_single(clz0, CoreType::I16),
            InterpResult::Values(vec![InterpVal::Int(16, CoreType::I16)])
        );
        let clz_val = CoreExpr::UnOp {
            op: CoreUnOp::Clz,
            from_ty: CoreType::I16,
            to_ty: CoreType::I16,
            arg: Box::new(int_e(0x0010, CoreType::I16)),
            loc: loc(),
        };
        assert_eq!(
            run_single(clz_val, CoreType::I16),
            InterpResult::Values(vec![InterpVal::Int(11, CoreType::I16)])
        );
        let bswap = CoreExpr::UnOp {
            op: CoreUnOp::Bswap,
            from_ty: CoreType::I32,
            to_ty: CoreType::I32,
            arg: Box::new(int_e(0x1234_5678, CoreType::I32)),
            loc: loc(),
        };
        assert_eq!(
            run_single(bswap, CoreType::I32),
            InterpResult::Values(vec![InterpVal::Int(0x7856_3412, CoreType::I32)])
        );
        // Shift >= width traps
        let bad_shl = CoreExpr::BinOp {
            op: CoreBinOp::Shl,
            ty: CoreType::I32,
            lhs: Box::new(int_e(1, CoreType::I32)),
            rhs: Box::new(int_e(32, CoreType::I32)),
            loc: loc(),
        };
        assert!(matches!(
            run_single(bad_shl, CoreType::I32),
            InterpResult::Trap(_)
        ));
    }

    #[test]
    fn test_float_nan_and_conversions() {
        let nan = CoreExpr::Atom(CoreAtom::Float(f64::NAN));
        let feq = CoreExpr::BinOp {
            op: CoreBinOp::FEq,
            ty: CoreType::F64,
            lhs: Box::new(nan.clone()),
            rhs: Box::new(nan.clone()),
            loc: loc(),
        };
        assert_eq!(
            run_single(feq, CoreType::I1),
            InterpResult::Values(vec![InterpVal::Int(0, CoreType::I1)])
        );
        let fne = CoreExpr::BinOp {
            op: CoreBinOp::FNe,
            ty: CoreType::F64,
            lhs: Box::new(nan.clone()),
            rhs: Box::new(nan),
            loc: loc(),
        };
        assert_eq!(
            run_single(fne, CoreType::I1),
            InterpResult::Values(vec![InterpVal::Int(1, CoreType::I1)])
        );

        // Exact i64::MIN succeeds, +2^63 traps
        let min_ok = CoreExpr::UnOp {
            op: CoreUnOp::FpToSi,
            from_ty: CoreType::F64,
            to_ty: CoreType::I64,
            arg: Box::new(CoreExpr::Atom(CoreAtom::Float(i64::MIN as f64))),
            loc: loc(),
        };
        assert_eq!(
            run_single(min_ok, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(1i128 << 63, CoreType::I64)])
        );
        let hi_trap = CoreExpr::UnOp {
            op: CoreUnOp::FpToSi,
            from_ty: CoreType::F64,
            to_ty: CoreType::I64,
            arg: Box::new(CoreExpr::Atom(CoreAtom::Float((1u128 << 63) as f64))),
            loc: loc(),
        };
        assert!(matches!(
            run_single(hi_trap, CoreType::I64),
            InterpResult::Trap(_)
        ));
        // FpToUi(-0.5) -> 0, FpToUi(-1.0) -> trap
        let neg_frac = CoreExpr::UnOp {
            op: CoreUnOp::FpToUi,
            from_ty: CoreType::F64,
            to_ty: CoreType::I64,
            arg: Box::new(CoreExpr::Atom(CoreAtom::Float(-0.5))),
            loc: loc(),
        };
        assert_eq!(
            run_single(neg_frac, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(0, CoreType::I64)])
        );
        let neg_one = CoreExpr::UnOp {
            op: CoreUnOp::FpToUi,
            from_ty: CoreType::F64,
            to_ty: CoreType::I64,
            arg: Box::new(CoreExpr::Atom(CoreAtom::Float(-1.0))),
            loc: loc(),
        };
        assert!(matches!(
            run_single(neg_one, CoreType::I64),
            InterpResult::Trap(_)
        ));
    }

    #[test]
    fn test_memops_table_loadrange_assume_and_atomics() {
        // Memset + overlapping Memmove + Memcmp + zero-length on null
        let body = CoreExpr::Let {
            name: "buf".into(),
            ty: CoreType::Ptr,
            rhs: Box::new(CoreExpr::StackSlot {
                size: 16,
                align: 8,
                loc: loc(),
            }),
            body: Box::new(CoreExpr::Begin {
                exprs: vec![
                    // Zero-length memcpy on null must succeed
                    CoreExpr::Memcpy {
                        dst: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                        src: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                        nbytes: Box::new(int_e(0, CoreType::I64)),
                        align: 1,
                        loc: loc(),
                    },
                    CoreExpr::Memset {
                        dst: Box::new(var_e("buf", CoreType::Ptr)),
                        val: Box::new(int_e(0x41, CoreType::I8)),
                        nbytes: Box::new(int_e(4, CoreType::I64)),
                        align: 1,
                        loc: loc(),
                    },
                    CoreExpr::Memmove {
                        dst: Box::new(CoreExpr::PtrAdd {
                            base: Box::new(var_e("buf", CoreType::Ptr)),
                            offset: Box::new(int_e(2, CoreType::I64)),
                            loc: loc(),
                        }),
                        src: Box::new(var_e("buf", CoreType::Ptr)),
                        nbytes: Box::new(int_e(4, CoreType::I64)),
                        align: 1,
                        loc: loc(),
                    },
                    CoreExpr::Memcmp {
                        a: Box::new(var_e("buf", CoreType::Ptr)),
                        b: Box::new(CoreExpr::PtrAdd {
                            base: Box::new(var_e("buf", CoreType::Ptr)),
                            offset: Box::new(int_e(2, CoreType::I64)),
                            loc: loc(),
                        }),
                        nbytes: Box::new(int_e(4, CoreType::I64)),
                        loc: loc(),
                    },
                ],
                loc: loc(),
            }),
            loc: loc(),
        };
        assert_eq!(
            run_single(body, CoreType::I32),
            InterpResult::Values(vec![InterpVal::Int(0, CoreType::I32)])
        );

        // Assume(false) traps, Assume(true) passes
        let assume_ok = CoreExpr::Begin {
            exprs: vec![
                CoreExpr::Assume {
                    cond: Box::new(int_e(1, CoreType::I1)),
                    loc: loc(),
                },
                int_e(7, CoreType::I64),
            ],
            loc: loc(),
        };
        assert_eq!(
            run_single(assume_ok, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(7, CoreType::I64)])
        );
        let assume_bad = CoreExpr::Begin {
            exprs: vec![
                CoreExpr::Assume {
                    cond: Box::new(int_e(0, CoreType::I1)),
                    loc: loc(),
                },
                int_e(7, CoreType::I64),
            ],
            loc: loc(),
        };
        assert!(matches!(
            run_single(assume_bad, CoreType::I64),
            InterpResult::Trap(_)
        ));

        // Atomics: store 10, rmw add 5 -> old 10 (now 15), cas(15 -> 42) -> 1, load -> 42
        let atom = CoreExpr::Let {
            name: "p".into(),
            ty: CoreType::Ptr,
            rhs: Box::new(CoreExpr::StackSlot {
                size: 8,
                align: 8,
                loc: loc(),
            }),
            body: Box::new(CoreExpr::Begin {
                exprs: vec![
                    CoreExpr::AtomicStore {
                        ty: CoreType::I64,
                        addr: Box::new(var_e("p", CoreType::Ptr)),
                        val: Box::new(int_e(10, CoreType::I64)),
                        order: CoreAtomicOrder::SeqCst,
                        loc: loc(),
                    },
                    CoreExpr::AtomicRmw {
                        op: CoreAtomicRmwOp::Add,
                        ty: CoreType::I64,
                        addr: Box::new(var_e("p", CoreType::Ptr)),
                        delta: Box::new(int_e(5, CoreType::I64)),
                        order: CoreAtomicOrder::AcqRel,
                        loc: loc(),
                    },
                    CoreExpr::If {
                        cond: Box::new(CoreExpr::AtomicCas {
                            ty: CoreType::I64,
                            addr: Box::new(var_e("p", CoreType::Ptr)),
                            expected: Box::new(int_e(15, CoreType::I64)),
                            desired: Box::new(int_e(42, CoreType::I64)),
                            order: CoreAtomicOrder::SeqCst,
                            loc: loc(),
                        }),
                        then_br: Box::new(CoreExpr::AtomicLoad {
                            ty: CoreType::I64,
                            addr: Box::new(var_e("p", CoreType::Ptr)),
                            order: CoreAtomicOrder::Acquire,
                            loc: loc(),
                        }),
                        else_br: Box::new(int_e(0, CoreType::I64)),
                        tys: vec![CoreType::I64],
                        loc: loc(),
                    },
                ],
                loc: loc(),
            }),
            loc: loc(),
        };
        assert_eq!(
            run_single(atom, CoreType::I64),
            InterpResult::Values(vec![InterpVal::Int(42, CoreType::I64)])
        );

        // TableRef valid & OOB trap
        let tbl_ok = CoreExpr::TableRef {
            ty: CoreType::I8,
            data: CoreTableData::Ints(vec![-1, 10, 20]),
            idx: Box::new(int_e(0, CoreType::I64)),
            loc: loc(),
        };
        assert_eq!(
            run_single(tbl_ok, CoreType::I8),
            InterpResult::Values(vec![InterpVal::Int(255, CoreType::I8)])
        );
        let tbl_oob = CoreExpr::TableRef {
            ty: CoreType::I8,
            data: CoreTableData::Ints(vec![10, 20]),
            idx: Box::new(int_e(2, CoreType::I64)),
            loc: loc(),
        };
        assert!(matches!(
            run_single(tbl_oob, CoreType::I8),
            InterpResult::Trap(_)
        ));
    }

    #[test]
    fn test_switch_multivalue_actor_and_wasm32_ptrs() {
        // Multi-value function + LetValues + Switch with signed negative case
        let helper = make_fn(
            "pair_fn",
            vec![("x", CoreType::I8)],
            vec![CoreType::I8, CoreType::I64],
            CoreExpr::Return {
                vals: vec![
                    var_e("x", CoreType::I8),
                    CoreExpr::Switch {
                        ty: CoreType::I8,
                        val: Box::new(var_e("x", CoreType::I8)),
                        cases: vec![(vec![-1], int_e(99, CoreType::I64))],
                        default: Box::new(int_e(0, CoreType::I64)),
                        res_tys: vec![CoreType::I64],
                        loc: loc(),
                    },
                ],
                loc: loc(),
            },
        );
        let main_fn = make_fn(
            "main",
            vec![],
            vec![CoreType::I64],
            CoreExpr::LetValues {
                names: vec!["tag".into(), "val".into()],
                tys: vec![CoreType::I8, CoreType::I64],
                rhs: Box::new(CoreExpr::Call {
                    fn_name: "pair_fn".into(),
                    args: vec![int_e(-1, CoreType::I8)],
                    ret_types: vec![CoreType::I8, CoreType::I64],
                    musttail: false,
                    loc: loc(),
                }),
                body: Box::new(var_e("val", CoreType::I64)),
                loc: loc(),
            },
        );
        let prog = CoreProg {
            imports: vec![],
            fns: vec![helper, main_fn],
            dispatch_tables: vec![],
        };
        let opts32 = InterpOptions {
            ptr_size: 4,
            ..Default::default()
        };
        assert_eq!(
            interp_core_prog(&prog, "main", &[], &opts32).unwrap(),
            InterpResult::Values(vec![InterpVal::Int(99, CoreType::I64)])
        );

        // Native actor init + msg_new + post -> deliver callback updates self state
        let deliver_fn = make_fn(
            "deliver_add",
            vec![
                ("self_p", CoreType::Ptr),
                ("env_p", CoreType::Ptr),
                ("reply_p", CoreType::Ptr),
                ("run_flag", CoreType::I32),
            ],
            vec![],
            CoreExpr::Let {
                name: "cur".into(),
                ty: CoreType::I64,
                rhs: Box::new(CoreExpr::Load {
                    ty: CoreType::I64,
                    addr: Box::new(var_e("self_p", CoreType::Ptr)),
                    align: 8,
                    loc: loc(),
                }),
                body: Box::new(CoreExpr::Let {
                    name: "delta".into(),
                    ty: CoreType::I64,
                    rhs: Box::new(CoreExpr::Load {
                        ty: CoreType::I64,
                        addr: Box::new(var_e("env_p", CoreType::Ptr)),
                        align: 8,
                        loc: loc(),
                    }),
                    body: Box::new(CoreExpr::Store {
                        ty: CoreType::I64,
                        addr: Box::new(var_e("self_p", CoreType::Ptr)),
                        val: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Add,
                            ty: CoreType::I64,
                            lhs: Box::new(var_e("cur", CoreType::I64)),
                            rhs: Box::new(var_e("delta", CoreType::I64)),
                            loc: loc(),
                        }),
                        align: 8,
                        loc: loc(),
                    }),
                    loc: loc(),
                }),
                loc: loc(),
            },
        );
        let actor_main = make_fn(
            "main",
            vec![],
            vec![CoreType::I64],
            CoreExpr::Let {
                name: "hdr".into(),
                ty: CoreType::Ptr,
                rhs: Box::new(CoreExpr::StackSlot {
                    size: 64,
                    align: 8,
                    loc: loc(),
                }),
                body: Box::new(CoreExpr::Let {
                    name: "st".into(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::StackSlot {
                        size: 8,
                        align: 8,
                        loc: loc(),
                    }),
                    body: Box::new(CoreExpr::Begin {
                        exprs: vec![
                            CoreExpr::Store {
                                ty: CoreType::I64,
                                addr: Box::new(var_e("st", CoreType::Ptr)),
                                val: Box::new(int_e(10, CoreType::I64)),
                                align: 8,
                                loc: loc(),
                            },
                            CoreExpr::CallC {
                                fn_name: "bedrock_actor_init".into(),
                                args: vec![
                                    var_e("hdr", CoreType::Ptr),
                                    var_e("st", CoreType::Ptr),
                                    CoreExpr::Atom(CoreAtom::Null),
                                ],
                                ret_type: CoreType::Void,
                                loc: loc(),
                            },
                            CoreExpr::Let {
                                name: "env".into(),
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_actor_msg_new".into(),
                                    args: vec![int_e(8, CoreType::I64), int_e(8, CoreType::I64)],
                                    ret_type: CoreType::Ptr,
                                    loc: loc(),
                                }),
                                body: Box::new(CoreExpr::Begin {
                                    exprs: vec![
                                        CoreExpr::Store {
                                            ty: CoreType::I64,
                                            addr: Box::new(var_e("env", CoreType::Ptr)),
                                            val: Box::new(int_e(32, CoreType::I64)),
                                            align: 8,
                                            loc: loc(),
                                        },
                                        CoreExpr::CallC {
                                            fn_name: "bedrock_actor_post".into(),
                                            args: vec![
                                                var_e("hdr", CoreType::Ptr),
                                                CoreExpr::Atom(CoreAtom::FnPtr(
                                                    "deliver_add".into(),
                                                )),
                                                var_e("env", CoreType::Ptr),
                                            ],
                                            ret_type: CoreType::Void,
                                            loc: loc(),
                                        },
                                    ],
                                    loc: loc(),
                                }),
                                loc: loc(),
                            },
                            CoreExpr::Load {
                                ty: CoreType::I64,
                                addr: Box::new(var_e("st", CoreType::Ptr)),
                                align: 8,
                                loc: loc(),
                            },
                        ],
                        loc: loc(),
                    }),
                    loc: loc(),
                }),
                loc: loc(),
            },
        );
        let aprog = CoreProg {
            imports: vec![],
            fns: vec![deliver_fn, actor_main],
            dispatch_tables: vec![],
        };
        // Test on BOTH 64-bit and 32-bit pointer sizes!
        assert_eq!(
            interp_core_prog(&aprog, "main", &[], &InterpOptions::default()).unwrap(),
            InterpResult::Values(vec![InterpVal::Int(42, CoreType::I64)])
        );
        assert_eq!(
            interp_core_prog(&aprog, "main", &[], &opts32).unwrap(),
            InterpResult::Values(vec![InterpVal::Int(42, CoreType::I64)])
        );
    }
}
