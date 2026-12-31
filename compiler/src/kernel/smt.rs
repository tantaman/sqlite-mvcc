//! Pass 5: 3-Tier SMT Obligation Discharge.
//!   Tier 1: Constant evaluation + signed/unsigned Interval & DBM abstract domain + unsigned closure
//!   Tier 2: Content-addressed disk proof cache (`.bedrock-proof-cache/`, alpha-canonicalized)
//!   Tier 3: Parallel in-process `libz3` (`QF_BV` direct AST calls, zero subprocess spawning!)

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::kernel::ast::{
    ix_field_key, ix_var_key, AuditEntry, Ip, Ix, IxBinOp, IxCastOp, IxCmpOp, IxUnOp, NoOvfOp,
    Obligation, ObligationOutcome, ProofTier,
};
use crate::sha256::sha256_hex;
use crate::z3_ffi::{z3_version_string, Z3Verdict, Z3Worker};

const COMPILER_ID: &str = env!("BEDROCKC_SOURCE_ID");
static PROOF_TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Debug, Default)]
pub struct SmtStats {
    pub total: usize,
    pub tier1_proven: usize,
    pub tier2_cache_hits: usize,
    pub tier3_z3_calls: usize,
    pub z3_total_ms: f64,
    pub z3_max_ms: f64,
    pub trapped: usize,
    pub rlimit: u32,
}

impl SmtStats {
    pub fn merge(&mut self, other: &SmtStats) {
        self.total += other.total;
        self.tier1_proven += other.tier1_proven;
        self.tier2_cache_hits += other.tier2_cache_hits;
        self.tier3_z3_calls += other.tier3_z3_calls;
        self.z3_total_ms += other.z3_total_ms;
        if other.z3_max_ms > self.z3_max_ms {
            self.z3_max_ms = other.z3_max_ms;
        }
        self.trapped += other.trapped;
        if other.rlimit > 0 {
            self.rlimit = other.rlimit;
        }
    }
}

fn bv_mask(w: u32) -> u128 {
    if w >= 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    }
}

fn bv_unsigned(v: i128, w: u32) -> u128 {
    (v as u128) & bv_mask(w)
}

fn bv_signed(v: i128, w: u32) -> i128 {
    if w == 0 {
        return 0;
    }
    if w >= 128 {
        return v;
    }
    let u = bv_unsigned(v, w);
    let sign = 1u128 << (w - 1);
    if u >= sign {
        (u as i128) - ((1u128 << w) as i128)
    } else {
        u as i128
    }
}

fn ix_signed(ix: &Ix) -> bool {
    match ix {
        Ix::Var(_, _, s) => *s,
        Ix::Field(f) => f.signed,
        Ix::Cast(IxCastOp::Sext, _, _, _) => true,
        Ix::BinOp(IxBinOp::AShr, _, _, _) => true,
        Ix::BinOp(_, l, r, _) => ix_signed(l) || ix_signed(r),
        Ix::UnOp(_, a, _) => ix_signed(a),
        _ => false,
    }
}

fn lit_fits_width(v: i128, w: u32, signed: bool) -> bool {
    if w == 0 {
        return false;
    }
    if signed {
        if w >= 128 {
            true
        } else {
            let half = 1i128 << (w - 1);
            v >= -half && v < half
        }
    } else {
        v >= 0 && (v as u128) <= bv_mask(w)
    }
}

fn same_unsigned_width(a: &Ix, b: &Ix) -> bool {
    !ix_signed(a)
        && !ix_signed(b)
        && (a.width() == b.width()
            || matches!(a, Ix::Lit(v, lw) if lit_fits_width(*v, *lw, false) && lit_fits_width(*v, b.width(), false))
            || matches!(b, Ix::Lit(v, rw) if lit_fits_width(*v, *rw, false) && lit_fits_width(*v, a.width(), false)))
}

fn widens_signed(ix: &Ix, w: u32) -> bool {
    ix.width() < w && ix_signed(ix)
}

pub fn eval_const_ix(ix: &Ix) -> Option<(u128, u32)> {
    match ix {
        Ix::Lit(v, w) => Some((bv_unsigned(*v, *w), *w)),
        Ix::Var(_, _, _) | Ix::Field(_) | Ix::SizeOf(_) => None,
        Ix::UnOp(op, a, w) => {
            let (av, _) = eval_const_ix(a)?;
            let res = match op {
                IxUnOp::BitNot => (!av) & bv_mask(*w),
                IxUnOp::Neg => (0u128.wrapping_sub(av)) & bv_mask(*w),
            };
            Some((res, *w))
        }
        Ix::Cast(op, a, fw, tw) => {
            let (av, _) = eval_const_ix(a)?;
            let res = match op {
                IxCastOp::Zext | IxCastOp::Trunc => av & bv_mask(*tw),
                IxCastOp::Sext => {
                    let s = bv_signed(av as i128, *fw);
                    bv_unsigned(s, *tw)
                }
            };
            Some((res, *tw))
        }
        Ix::BinOp(op, l, r, w) => {
            let (lv, _) = eval_const_ix(l)?;
            let (rv, _) = eval_const_ix(r)?;
            let m = bv_mask(*w);
            let res = match op {
                IxBinOp::Add => lv.wrapping_add(rv) & m,
                IxBinOp::Sub => lv.wrapping_sub(rv) & m,
                IxBinOp::Mul => lv.wrapping_mul(rv) & m,
                IxBinOp::BitAnd => (lv & rv) & m,
                IxBinOp::BitOr => (lv | rv) & m,
                IxBinOp::BitXor => (lv ^ rv) & m,
                IxBinOp::Shl => {
                    if rv >= (*w as u128) {
                        0
                    } else {
                        (lv << (rv as u32)) & m
                    }
                }
                IxBinOp::LShr => {
                    if rv >= (*w as u128) {
                        0
                    } else {
                        lv >> (rv as u32)
                    }
                }
                IxBinOp::AShr => {
                    let s = bv_signed(lv as i128, *w);
                    let sh = if rv >= (*w as u128) { *w - 1 } else { rv as u32 };
                    bv_unsigned(s >> sh, *w)
                }
            };
            Some((res, *w))
        }
    }
}

pub fn eval_const_ip(ip: &Ip) -> Option<bool> {
    match ip {
        Ip::Bool(b) => Some(*b),
        Ip::Cmp(op, l, r, signed) => {
            let (lv, lw) = eval_const_ix(l)?;
            let (rv, rw) = eval_const_ix(r)?;
            let w = lw.max(rw);
            let res = if *signed {
                let ls = bv_signed(lv as i128, lw);
                let rs = bv_signed(rv as i128, rw);
                match op {
                    IxCmpOp::Eq => ls == rs,
                    IxCmpOp::Ne => ls != rs,
                    IxCmpOp::Lt => ls < rs,
                    IxCmpOp::Le => ls <= rs,
                    IxCmpOp::Gt => ls > rs,
                    IxCmpOp::Ge => ls >= rs,
                }
            } else {
                let lu = lv & bv_mask(w);
                let ru = rv & bv_mask(w);
                match op {
                    IxCmpOp::Eq => lu == ru,
                    IxCmpOp::Ne => lu != ru,
                    IxCmpOp::Lt => lu < ru,
                    IxCmpOp::Le => lu <= ru,
                    IxCmpOp::Gt => lu > ru,
                    IxCmpOp::Ge => lu >= ru,
                }
            };
            Some(res)
        }
        Ip::And(ps) => {
            let mut unknown = false;
            for p in ps {
                match eval_const_ip(p) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(true) }
        }
        Ip::Or(ps) => {
            let mut unknown = false;
            for p in ps {
                match eval_const_ip(p) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(false) }
        }
        Ip::Not(p) => eval_const_ip(p).map(|b| !b),
        Ip::NoOvf(op, l, r, w, signed) => {
            let (lv, lw) = eval_const_ix(l)?;
            let (rv, rw) = eval_const_ix(r)?;
            let ok = if *signed {
                let ls = if lw < *w {
                    bv_signed(lv as i128, lw)
                } else {
                    bv_signed(lv as i128, *w)
                };
                let rs = if rw < *w {
                    bv_signed(rv as i128, rw)
                } else {
                    bv_signed(rv as i128, *w)
                };
                let min = -(1i128 << (*w - 1));
                let max = (1i128 << (*w - 1)) - 1;
                let exact = match op {
                    NoOvfOp::Add => ls + rs,
                    NoOvfOp::Sub => ls - rs,
                    NoOvfOp::Mul => ls * rs,
                };
                exact >= min && exact <= max
            } else {
                let m = bv_mask(*w);
                let lu = lv & m;
                let ru = rv & m;
                match op {
                    NoOvfOp::Add => lu + ru <= m,
                    NoOvfOp::Sub => lu >= ru,
                    NoOvfOp::Mul => lu.checked_mul(ru).map(|p| p <= m).unwrap_or(false),
                }
            };
            Some(ok)
        }
    }
}

// ============================================================================
// Tier 1: Fast Unsigned Fact Closure
// ============================================================================

fn flatten_facts(facts: &[Ip]) -> Vec<Ip> {
    let mut out = Vec::with_capacity(facts.len());
    fn go(p: &Ip, out: &mut Vec<Ip>) {
        match p {
            Ip::And(ps) => {
                for sub in ps {
                    go(sub, out);
                }
            }
            Ip::Bool(true) => {}
            other => out.push(other.clone()),
        }
    }
    for f in facts {
        go(f, &mut out);
    }
    out
}

fn complementary_guards(g1: &Ip, g2: &Ip) -> bool {
    match (g1, g2) {
        (Ip::Not(p), q) | (q, Ip::Not(p)) if p.as_ref() == q => true,
        (Ip::Cmp(op1, a1, b1, s1), Ip::Cmp(op2, a2, b2, s2))
            if s1 == s2 && a1 == a2 && b1 == b2 && op1.negate() == *op2 =>
        {
            true
        }
        _ => false,
    }
}

fn strip_zero_arith(mut ix: &Ix) -> &Ix {
    loop {
        match ix {
            Ix::BinOp(IxBinOp::Sub, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(l) == ix_signed(ix)
                    && matches!(eval_const_ix(r), Some((0, _))) =>
            {
                ix = l;
            }
            Ix::BinOp(IxBinOp::Add, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(l) == ix_signed(ix)
                    && matches!(eval_const_ix(r), Some((0, _))) =>
            {
                ix = l;
            }
            Ix::BinOp(IxBinOp::Add, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(r) == ix_signed(ix)
                    && matches!(eval_const_ix(l), Some((0, _))) =>
            {
                ix = r;
            }
            _ => return ix,
        }
    }
}

fn match_add_const(ix: &Ix, w: u32) -> Option<(&Ix, u128)> {
    if let Ix::BinOp(IxBinOp::Add, l, r, w2) = ix {
        if *w2 == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) {
            if let Some((rv, _)) = eval_const_ix(r) {
                return Some((l.as_ref(), rv & bv_mask(w)));
            }
            if let Some((lv, _)) = eval_const_ix(l) {
                return Some((r.as_ref(), lv & bv_mask(w)));
            }
        }
    }
    None
}

// Arithmetic identities below apply to operands in the same bitvector sort.
fn operands(expr: &Ix, op: IxBinOp) -> Option<(&Ix, &Ix)> {
    match expr {
        Ix::BinOp(actual, l, r, w)
            if *actual == op
                && l.width() == *w
                && r.width() == *w
                && !ix_signed(l)
                && !ix_signed(r) =>
        {
            Some((l, r))
        }
        _ => None,
    }
}

struct FactIndex {
    fact_set: HashSet<Ip>,
    eqs: HashMap<Ix, Vec<Ix>>,
    ule_out: HashMap<Ix, HashSet<Ix>>,
    ult_out: HashMap<Ix, HashSet<Ix>>,
    nonzero: HashSet<Ix>,
    branch_choices: HashMap<Ix, Vec<(Ix, Ix)>>,
    dbm: IntervalDbm,
}

// ============================================================================
// Tier 1b: Sound Signed + Unsigned Interval & Difference-Bound Matrix (DBM)
// ============================================================================

const MAX_DBM_NODES: usize = 64;
const MAX_DBM_WIDTH: u32 = 120;
const DBM_INF: i128 = i128::MAX / 4;

fn dbm_min_val(w: u32, signed: bool) -> i128 {
    if signed {
        -(1i128 << (w - 1))
    } else {
        0
    }
}

fn dbm_max_val(w: u32, signed: bool) -> i128 {
    if signed {
        (1i128 << (w - 1)) - 1
    } else {
        (1i128 << w) - 1
    }
}

fn dbm_half_max(w: u32) -> i128 {
    (1i128 << (w - 1)) - 1
}

fn dbm_cmp_width(l: &Ix, r: &Ix, signed: bool) -> u32 {
    let lw = l.width();
    let rw = r.width();
    if lw == rw {
        return lw;
    }
    if let Ix::Lit(v, _) = r {
        if lit_fits_width(*v, lw, signed) {
            return lw;
        }
    }
    if let Ix::Lit(v, _) = l {
        if lit_fits_width(*v, rw, signed) {
            return rw;
        }
    }
    lw.max(rw)
}

fn ix_widths_match(ix: &Ix, expected_w: u32) -> bool {
    if expected_w == 0 || expected_w > MAX_DBM_WIDTH {
        return false;
    }
    match ix {
        Ix::Lit(_, w) => *w == expected_w,
        Ix::Var(_, w, _) => *w == expected_w,
        Ix::Field(f) => f.width == expected_w,
        Ix::SizeOf(_) => false,
        Ix::UnOp(_, a, w) => *w == expected_w && ix_widths_match(a, *w),
        Ix::BinOp(_, l, r, w) => {
            *w == expected_w && ix_widths_match(l, *w) && ix_widths_match(r, *w)
        }
        Ix::Cast(_, a, fw, tw) => {
            *tw == expected_w && *fw > 0 && *fw <= MAX_DBM_WIDTH && ix_widths_match(a, *fw)
        }
    }
}

fn eval_const_at(ix: &Ix, w: u32, signed: bool) -> Option<i128> {
    if w == 0 || w > MAX_DBM_WIDTH {
        return None;
    }
    if let Ix::Lit(v, lw) = ix {
        if *lw == w || (lit_fits_width(*v, *lw, signed) && lit_fits_width(*v, w, signed)) {
            return Some(if signed {
                bv_signed(*v, w)
            } else {
                bv_unsigned(*v, w) as i128
            });
        }
        return None;
    }
    if !ix_widths_match(ix, w) {
        return None;
    }
    let (u, iw) = eval_const_ix(ix)?;
    if iw != w {
        return None;
    }
    Some(if signed {
        bv_signed(u as i128, w)
    } else {
        (u & bv_mask(w)) as i128
    })
}

fn coerce_for_dbm(ix: &Ix, cw: u32, signed: bool) -> Option<Ix> {
    if cw == 0 || cw > MAX_DBM_WIDTH {
        return None;
    }
    if let Ix::Lit(v, lw) = ix {
        if *lw == cw || (lit_fits_width(*v, *lw, signed) && lit_fits_width(*v, cw, signed)) {
            return Some(Ix::Lit(*v, cw));
        }
        return None;
    }
    let raw_w = ix.width();
    if raw_w == cw && ix_widths_match(ix, cw) {
        return Some(ix.clone());
    }
    if raw_w < cw && ix_widths_match(ix, raw_w) {
        if !signed && !ix_signed(ix) {
            return Some(Ix::Cast(IxCastOp::Zext, Box::new(ix.clone()), raw_w, cw));
        }
        if signed && ix_signed(ix) {
            return Some(Ix::Cast(IxCastOp::Sext, Box::new(ix.clone()), raw_w, cw));
        }
    }
    None
}

fn normalize_fact_into(ip: &Ip, out: &mut Vec<Ip>) {
    match ip {
        Ip::Bool(true) => {}
        Ip::And(ps) => {
            for p in ps {
                normalize_fact_into(p, out);
            }
        }
        Ip::Not(inner) => match inner.as_ref() {
            Ip::Bool(b) => out.push(Ip::Bool(!b)),
            Ip::Not(p) => normalize_fact_into(p, out),
            Ip::Cmp(op, l, r, s) => out.push(Ip::Cmp(op.negate(), l.clone(), r.clone(), *s)),
            Ip::Or(ps) => {
                for p in ps {
                    normalize_fact_into(&Ip::Not(Box::new(p.clone())), out);
                }
            }
            _ => out.push(ip.clone()),
        },
        _ => out.push(ip.clone()),
    }
}

struct DbmPartition {
    width: u32,
    signed: bool,
    min_val: i128,
    max_val: i128,
    /// `terms[0]` is `None` (zero sentinel); `terms[1..]` are non-constant `Ix` terms.
    terms: Vec<Option<Ix>>,
    term_to_id: HashMap<Ix, usize>,
    /// `dist[u][v] = c` represents exact mathematical `val(u) - val(v) <= c`.
    dist: Vec<Vec<i128>>,
    ne_pairs: Vec<(usize, usize)>,
    ne_consts: Vec<(usize, i128)>,
    branch_choices: Vec<(usize, Ix, Ix)>,
    unsat: bool,
    dirty: bool,
}

impl DbmPartition {
    fn new(width: u32, signed: bool) -> Self {
        Self {
            width,
            signed,
            min_val: dbm_min_val(width, signed),
            max_val: dbm_max_val(width, signed),
            terms: vec![None],
            term_to_id: HashMap::new(),
            dist: vec![vec![0]],
            ne_pairs: Vec::new(),
            ne_consts: Vec::new(),
            branch_choices: Vec::new(),
            unsat: false,
            dirty: false,
        }
    }

    fn len(&self) -> usize {
        self.terms.len()
    }

    fn get_node(&self, ix: &Ix) -> Option<usize> {
        self.term_to_id.get(ix).copied()
    }

    fn ensure_node(&mut self, ix: &Ix) -> Option<usize> {
        if let Some(&id) = self.term_to_id.get(ix) {
            return Some(id);
        }
        let n = self.terms.len();
        if n >= MAX_DBM_NODES {
            return None;
        }
        self.terms.push(Some(ix.clone()));
        self.term_to_id.insert(ix.clone(), n);
        for row in &mut self.dist {
            row.push(DBM_INF);
        }
        let mut new_row = vec![DBM_INF; n + 1];
        new_row[n] = 0;
        new_row[0] = self.max_val;
        self.dist.push(new_row);
        self.dist[0][n] = -self.min_val;
        self.dirty = true;
        Some(n)
    }

    fn add_edge(&mut self, u: usize, v: usize, c: i128) -> bool {
        if self.unsat || c >= DBM_INF {
            return false;
        }
        if u == v {
            if c < 0 {
                self.unsat = true;
                return true;
            }
            return false;
        }
        if c < self.dist[u][v] {
            self.dist[u][v] = c;
            self.dirty = true;
            if let Some(cycle) = c.checked_add(self.dist[v][u]) {
                if self.dist[v][u] < DBM_INF && cycle < 0 {
                    self.unsat = true;
                }
            }
            return true;
        }
        false
    }

    fn lo(&self, u: usize) -> i128 {
        if u == 0 {
            0
        } else {
            -self.dist[0][u]
        }
    }

    fn hi(&self, u: usize) -> i128 {
        if u == 0 {
            0
        } else {
            self.dist[u][0]
        }
    }

    fn tighten_lo(&mut self, u: usize, lo: i128) -> bool {
        if lo > self.max_val {
            self.unsat = true;
            return true;
        }
        if lo <= self.min_val {
            return false;
        }
        self.add_edge(0, u, -lo)
    }

    fn tighten_hi(&mut self, u: usize, hi: i128) -> bool {
        if hi < self.min_val {
            self.unsat = true;
            return true;
        }
        if hi >= self.max_val {
            return false;
        }
        self.add_edge(u, 0, hi)
    }

    fn floyd_warshall(&mut self) {
        if self.unsat || !self.dirty {
            return;
        }
        let n = self.dist.len();
        for k in 0..n {
            for i in 0..n {
                let d_ik = self.dist[i][k];
                if d_ik >= DBM_INF {
                    continue;
                }
                for j in 0..n {
                    let d_kj = self.dist[k][j];
                    if d_kj >= DBM_INF {
                        continue;
                    }
                    if let Some(cand) = d_ik.checked_add(d_kj) {
                        if cand < self.dist[i][j] {
                            self.dist[i][j] = cand;
                            if i == j && cand < 0 {
                                self.unsat = true;
                                self.dirty = false;
                                return;
                            }
                        }
                    }
                }
            }
        }
        for u in 1..n {
            if self.lo(u) > self.hi(u) {
                self.unsat = true;
                break;
            }
        }
        self.dirty = false;
    }

    fn term_interval(&self, ix: &Ix) -> (i128, i128) {
        if let Some(c) = eval_const_at(ix, self.width, self.signed) {
            return (c, c);
        }
        if let Some(u) = self.get_node(ix) {
            return (self.lo(u), self.hi(u));
        }
        (self.min_val, self.max_val)
    }

    fn same_eq_nodes(&self, u: usize, v: usize) -> bool {
        u == v || (self.dist[u][v] <= 0 && self.dist[v][u] <= 0)
    }

    fn propagate_ne(&mut self) -> bool {
        if self.unsat {
            return false;
        }
        let mut changed = false;
        let ne_pairs = self.ne_pairs.clone();
        for (u, v) in ne_pairs {
            if self.unsat {
                return true;
            }
            let u_le_v = self.dist[u][v] <= 0;
            let v_le_u = self.dist[v][u] <= 0;
            if u_le_v && v_le_u {
                self.unsat = true;
                return true;
            }
            if u_le_v && self.add_edge(u, v, -1) {
                changed = true;
            }
            if v_le_u && self.add_edge(v, u, -1) {
                changed = true;
            }
        }
        let ne_consts = self.ne_consts.clone();
        for (u, c) in ne_consts {
            if self.unsat {
                return true;
            }
            let lo = self.lo(u);
            let hi = self.hi(u);
            if lo == c && hi == c {
                self.unsat = true;
                return true;
            }
            if lo == c && self.tighten_lo(u, c + 1) {
                changed = true;
            }
            if hi == c && self.tighten_hi(u, c - 1) {
                changed = true;
            }
        }
        changed
    }

    fn propagate_branches(&mut self) -> bool {
        if self.unsat || self.branch_choices.is_empty() {
            return false;
        }
        let mut changed = false;
        let choices = self.branch_choices.clone();
        let n = self.len();
        for (v, t_ix, f_ix) in choices {
            if self.unsat {
                return true;
            }
            let (lt, ht) = self.term_interval(&t_ix);
            let (lf, hf) = self.term_interval(&f_ix);
            if self.tighten_lo(v, lt.min(lf)) {
                changed = true;
            }
            if self.tighten_hi(v, ht.max(hf)) {
                changed = true;
            }
            let t_node = if let Some(c) = eval_const_at(&t_ix, self.width, self.signed) {
                Some((0usize, c))
            } else {
                self.get_node(&t_ix).map(|id| (id, 0))
            };
            let f_node = if let Some(c) = eval_const_at(&f_ix, self.width, self.signed) {
                Some((0usize, c))
            } else {
                self.get_node(&f_ix).map(|id| (id, 0))
            };
            if let (Some((tn, toff)), Some((fn_, foff))) = (t_node, f_node) {
                for u in 0..n {
                    if u == v {
                        continue;
                    }
                    let d_tu = self.dist[tn][u];
                    let d_fu = self.dist[fn_][u];
                    if d_tu < DBM_INF && d_fu < DBM_INF {
                        if let (Some(a), Some(b)) = (d_tu.checked_add(toff), d_fu.checked_add(foff)) {
                            if self.add_edge(v, u, a.max(b)) {
                                changed = true;
                            }
                        }
                    }
                    let d_ut = self.dist[u][tn];
                    let d_uf = self.dist[u][fn_];
                    if d_ut < DBM_INF && d_uf < DBM_INF {
                        if let (Some(a), Some(b)) = (d_ut.checked_sub(toff), d_uf.checked_sub(foff)) {
                            if self.add_edge(u, v, a.max(b)) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        changed
    }

    fn has_diff_le_neg_k(&self, u_x: usize, k: i128) -> bool {
        // k > 0: if exists u with val(x) - val(u) <= -k, then val(x) + k <= val(u) <= max_val.
        let target = -k;
        for u in 0..self.len() {
            if self.dist[u_x][u] <= target {
                return true;
            }
        }
        false
    }

    fn has_rev_diff_le(&self, u_x: usize, bound: i128) -> bool {
        // bound < 0: if exists u with val(u) - val(x) <= bound, then val(x) + bound >= val(u) >= min_val.
        for u in 0..self.len() {
            if self.dist[u][u_x] <= bound {
                return true;
            }
        }
        false
    }

    fn propagate_arithmetic(&mut self, no_ovf_facts: &HashSet<(NoOvfOp, Ix, Ix, u32, bool)>) -> bool {
        if self.unsat {
            return false;
        }
        let mut changed = false;
        let n = self.len();
        let w = self.width;
        let signed = self.signed;
        let min_v = self.min_val;
        let max_v = self.max_val;

        for u_e in 1..n {
            if self.unsat {
                return true;
            }
            let Some(term) = self.terms[u_e].clone() else {
                continue;
            };
            match &term {
                Ix::BinOp(IxBinOp::Add, l, r, bw) if *bw == w => {
                    let (ll, lh) = self.term_interval(l);
                    let (rl, rh) = self.term_interval(r);
                    let u_l = self.get_node(l);
                    let u_r = self.get_node(r);
                    let explicit_no_ovf = no_ovf_facts.contains(&(
                        NoOvfOp::Add,
                        (**l).clone(),
                        (**r).clone(),
                        w,
                        signed,
                    )) || no_ovf_facts.contains(&(
                        NoOvfOp::Add,
                        (**r).clone(),
                        (**l).clone(),
                        w,
                        signed,
                    ));
                    let interval_no_wrap = ll
                        .checked_add(rl)
                        .zip(lh.checked_add(rh))
                        .map_or(false, |(slo, shi)| slo >= min_v && shi <= max_v);

                    let mut non_wrap = explicit_no_ovf || interval_no_wrap;

                    // Constant-step non-wrapping gate: Add(x, Lit(k)) or Add(Lit(k), x)
                    let mut const_step: Option<(usize, i128)> = None;
                    if let (Some(ux), Some(k)) = (u_l, eval_const_at(r, w, signed)) {
                        const_step = Some((ux, k));
                    } else if let (Some(ux), Some(k)) = (u_r, eval_const_at(l, w, signed)) {
                        const_step = Some((ux, k));
                    }
                    if let Some((ux, k)) = const_step {
                        let step_ok = non_wrap
                            || k == 0
                            || (k > 0 && self.has_diff_le_neg_k(ux, k))
                            || (k < 0 && self.has_rev_diff_le(ux, k));
                        if step_ok {
                            non_wrap = true;
                            if self.add_edge(u_e, ux, k) {
                                changed = true;
                            }
                            if self.add_edge(ux, u_e, -k) {
                                changed = true;
                            }
                        }
                    }

                    if non_wrap {
                        if let Some(slo) = ll.checked_add(rl) {
                            if self.tighten_lo(u_e, slo.max(min_v)) {
                                changed = true;
                            }
                        }
                        if let Some(shi) = lh.checked_add(rh) {
                            if self.tighten_hi(u_e, shi.min(max_v)) {
                                changed = true;
                            }
                        }
                        if let Some(ul) = u_l {
                            if self.add_edge(u_e, ul, rh) {
                                changed = true;
                            }
                            if self.add_edge(ul, u_e, -rl) {
                                changed = true;
                            }
                        }
                        if let Some(ur) = u_r {
                            if self.add_edge(u_e, ur, lh) {
                                changed = true;
                            }
                            if self.add_edge(ur, u_e, -ll) {
                                changed = true;
                            }
                        }
                    }
                }

                Ix::BinOp(IxBinOp::Sub, l, r, bw) if *bw == w => {
                    let (ll, lh) = self.term_interval(l);
                    let (rl, rh) = self.term_interval(r);
                    let u_l = self.get_node(l);
                    let u_r = self.get_node(r);
                    let explicit_no_ovf = no_ovf_facts.contains(&(
                        NoOvfOp::Sub,
                        (**l).clone(),
                        (**r).clone(),
                        w,
                        signed,
                    ));
                    let interval_no_wrap = ll
                        .checked_sub(rh)
                        .zip(lh.checked_sub(rl))
                        .map_or(false, |(dlo, dhi)| dlo >= min_v && dhi <= max_v);

                    let mut non_wrap = explicit_no_ovf || interval_no_wrap;

                    // Constant RHS: Sub(x, Lit(k))
                    if let (Some(ux), Some(k)) = (u_l, eval_const_at(r, w, signed)) {
                        let step_ok = non_wrap
                            || k == 0
                            || (k > 0 && self.has_rev_diff_le(ux, -k))
                            || (k < 0 && self.has_diff_le_neg_k(ux, -k));
                        if step_ok {
                            non_wrap = true;
                            if self.add_edge(u_e, ux, -k) {
                                changed = true;
                            }
                            if self.add_edge(ux, u_e, k) {
                                changed = true;
                            }
                        }
                    }

                    // Unsigned Sub(n, x): non-wrapping once x <=u n (dist[u_r][u_l] <= 0)
                    if !signed {
                        if let (Some(un), Some(ux)) = (u_l, u_r) {
                            if self.dist[ux][un] <= 0 {
                                non_wrap = true;
                            }
                        }
                    }

                    if non_wrap {
                        if let Some(dlo) = ll.checked_sub(rh) {
                            if self.tighten_lo(u_e, dlo.max(min_v)) {
                                changed = true;
                            }
                        }
                        if let Some(dhi) = lh.checked_sub(rl) {
                            if self.tighten_hi(u_e, dhi.min(max_v)) {
                                changed = true;
                            }
                        }
                        if let Some(un) = u_l {
                            if self.add_edge(u_e, un, -rl) {
                                changed = true;
                            }
                            if self.add_edge(un, u_e, rh) {
                                changed = true;
                            }
                        }
                        if let (Some(un), Some(ux)) = (u_l, u_r) {
                            // Exact identity val(e) == val(n) - val(x):
                            // Bidirectional slack propagation between e and (n - x).
                            let lo_e = self.lo(u_e);
                            let hi_e = self.hi(u_e);
                            if self.add_edge(ux, un, -lo_e) {
                                changed = true;
                            }
                            if self.add_edge(un, ux, hi_e) {
                                changed = true;
                            }
                            let d_xn = self.dist[ux][un];
                            if d_xn < DBM_INF {
                                if self.tighten_lo(u_e, (-d_xn).max(min_v)) {
                                    changed = true;
                                }
                            }
                            let d_nx = self.dist[un][ux];
                            if d_nx < DBM_INF {
                                if self.tighten_hi(u_e, d_nx.min(max_v)) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }

                Ix::BinOp(IxBinOp::Mul, l, r, bw) if *bw == w => {
                    let (ll, lh) = self.term_interval(l);
                    let (rl, rh) = self.term_interval(r);
                    if let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
                        ll.checked_mul(rl),
                        ll.checked_mul(rh),
                        lh.checked_mul(rl),
                        lh.checked_mul(rh),
                    ) {
                        let plo = p1.min(p2).min(p3).min(p4);
                        let phi = p1.max(p2).max(p3).max(p4);
                        if plo >= min_v && phi <= max_v {
                            if self.tighten_lo(u_e, plo) {
                                changed = true;
                            }
                            if self.tighten_hi(u_e, phi) {
                                changed = true;
                            }
                        }
                    }
                    if rl == 1 && rh == 1 {
                        if let Some(ul) = self.get_node(l) {
                            if self.add_edge(u_e, ul, 0) | self.add_edge(ul, u_e, 0) {
                                changed = true;
                            }
                        }
                    } else if ll == 1 && lh == 1 {
                        if let Some(ur) = self.get_node(r) {
                            if self.add_edge(u_e, ur, 0) | self.add_edge(ur, u_e, 0) {
                                changed = true;
                            }
                        }
                    }
                }

                Ix::UnOp(IxUnOp::Neg, a, bw) if *bw == w => {
                    let (al, ah) = self.term_interval(a);
                    if signed {
                        if al > min_v {
                            if self.tighten_lo(u_e, -ah) {
                                changed = true;
                            }
                            if self.tighten_hi(u_e, -al) {
                                changed = true;
                            }
                        }
                    } else if al == 0 && ah == 0 {
                        if self.tighten_hi(u_e, 0) {
                            changed = true;
                        }
                    }
                }

                Ix::BinOp(IxBinOp::Shl, l, r, bw) if *bw == w => {
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= w as i128 {
                            if self.tighten_lo(u_e, 0) | self.tighten_hi(u_e, 0) {
                                changed = true;
                            }
                        } else if ku >= 0 {
                            let sh = ku as u32;
                            if sh == 0 {
                                if let Some(ul) = self.get_node(l) {
                                    if self.add_edge(u_e, ul, 0) | self.add_edge(ul, u_e, 0) {
                                        changed = true;
                                    }
                                }
                            } else {
                                let (ll, lh) = self.term_interval(l);
                                let factor = 1i128 << sh;
                                if let (Some(slo), Some(shi)) =
                                    (ll.checked_mul(factor), lh.checked_mul(factor))
                                {
                                    if slo >= min_v && shi <= max_v {
                                        if self.tighten_lo(u_e, slo) {
                                            changed = true;
                                        }
                                        if self.tighten_hi(u_e, shi) {
                                            changed = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                Ix::BinOp(IxBinOp::BitAnd, l, r, bw) if *bw == w => {
                    let (ll, lh) = self.term_interval(l);
                    let (rl, rh) = self.term_interval(r);
                    if !signed {
                        if self.tighten_hi(u_e, lh.min(rh)) {
                            changed = true;
                        }
                        if let Some(ul) = self.get_node(l) {
                            if self.add_edge(u_e, ul, 0) {
                                changed = true;
                            }
                        }
                        if let Some(ur) = self.get_node(r) {
                            if self.add_edge(u_e, ur, 0) {
                                changed = true;
                            }
                        }
                    } else {
                        if ll >= 0 {
                            if self.tighten_lo(u_e, 0) | self.tighten_hi(u_e, lh) {
                                changed = true;
                            }
                            if let Some(ul) = self.get_node(l) {
                                if self.add_edge(u_e, ul, 0) {
                                    changed = true;
                                }
                            }
                        }
                        if rl >= 0 {
                            if self.tighten_lo(u_e, 0) | self.tighten_hi(u_e, rh) {
                                changed = true;
                            }
                            if let Some(ur) = self.get_node(r) {
                                if self.add_edge(u_e, ur, 0) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }

                Ix::BinOp(IxBinOp::LShr, l, r, bw) if *bw == w && !signed => {
                    let (ll, lh) = self.term_interval(l);
                    if let Some(ul) = self.get_node(l) {
                        if self.add_edge(u_e, ul, 0) {
                            changed = true;
                        }
                    }
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= w as i128 {
                            if self.tighten_hi(u_e, 0) {
                                changed = true;
                            }
                        } else if ku >= 0 {
                            let sh = ku as u32;
                            if self.tighten_lo(u_e, ll >> sh) {
                                changed = true;
                            }
                            if self.tighten_hi(u_e, lh >> sh) {
                                changed = true;
                            }
                            if sh == 0 {
                                if let Some(ul) = self.get_node(l) {
                                    if self.add_edge(ul, u_e, 0) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    } else if self.tighten_hi(u_e, lh) {
                        changed = true;
                    }
                }

                Ix::BinOp(IxBinOp::AShr, l, r, bw) if *bw == w && signed => {
                    let (ll, lh) = self.term_interval(l);
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= 0 {
                            let sh = (ku as u32).min(w - 1);
                            if self.tighten_lo(u_e, ll >> sh) {
                                changed = true;
                            }
                            if self.tighten_hi(u_e, lh >> sh) {
                                changed = true;
                            }
                            if let Some(ul) = self.get_node(l) {
                                if sh == 0 {
                                    if self.add_edge(u_e, ul, 0) | self.add_edge(ul, u_e, 0) {
                                        changed = true;
                                    }
                                } else if ll >= 0 {
                                    if self.add_edge(u_e, ul, 0) {
                                        changed = true;
                                    }
                                } else if lh <= 0 {
                                    if self.add_edge(ul, u_e, 0) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                }

                Ix::Cast(IxCastOp::Zext, _, fw, tw) if *tw == w && *fw > 0 && *fw < *tw => {
                    let ub = (1i128 << *fw) - 1;
                    if self.tighten_lo(u_e, 0) {
                        changed = true;
                    }
                    if self.tighten_hi(u_e, ub) {
                        changed = true;
                    }
                }

                Ix::Cast(IxCastOp::Sext, _, fw, tw)
                    if *tw == w && signed && *fw > 0 && *fw < *tw =>
                {
                    let lb = -(1i128 << (*fw - 1));
                    let ub = (1i128 << (*fw - 1)) - 1;
                    if self.tighten_lo(u_e, lb) {
                        changed = true;
                    }
                    if self.tighten_hi(u_e, ub) {
                        changed = true;
                    }
                }

                _ => {}
            }
        }
        changed
    }
}

struct IntervalDbm {
    partitions: HashMap<(u32, bool), DbmPartition>,
    no_ovf_facts: HashSet<(NoOvfOp, Ix, Ix, u32, bool)>,
    or_facts: Vec<Vec<Ip>>,
    unsat: bool,
}

impl IntervalDbm {
    fn build(flat: &[Ip]) -> Self {
        let mut dbm = Self {
            partitions: HashMap::new(),
            no_ovf_facts: HashSet::new(),
            or_facts: Vec::new(),
            unsat: false,
        };
        let mut norm = Vec::with_capacity(flat.len());
        for f in flat {
            normalize_fact_into(f, &mut norm);
        }

        let mut bit_eqs: Vec<(Ix, Ix, u32)> = Vec::new();
        let mut bit_nes: Vec<(Ix, Ix, u32)> = Vec::new();
        let mut guarded_eqs: HashMap<(Ix, u32, bool), Vec<(Ip, Ix)>> = HashMap::new();

        for f in &norm {
            if dbm.unsat {
                break;
            }
            match f {
                Ip::Bool(false) => {
                    dbm.unsat = true;
                    break;
                }
                Ip::NoOvf(op, l, r, w, s) => {
                    if *w > 0 && *w <= MAX_DBM_WIDTH {
                        if let (Some(lc), Some(rc)) =
                            (coerce_for_dbm(l, *w, *s), coerce_for_dbm(r, *w, *s))
                        {
                            dbm.no_ovf_facts.insert((*op, lc.clone(), rc.clone(), *w, *s));
                            dbm.register_term(&lc, *w, *s);
                            dbm.register_term(&rc, *w, *s);
                        }
                    }
                }
                Ip::Cmp(op, l, r, s) => {
                    let cw = dbm_cmp_width(l, r, *s);
                    if cw > 0 && cw <= MAX_DBM_WIDTH {
                        dbm.seed_cmp(*op, l, r, *s);
                        if matches!(op, IxCmpOp::Eq | IxCmpOp::Ne)
                            && l.width() == cw
                            && r.width() == cw
                            && ix_widths_match(l, cw)
                            && ix_widths_match(r, cw)
                        {
                            if *op == IxCmpOp::Eq {
                                bit_eqs.push((l.clone(), r.clone(), cw));
                            } else {
                                bit_nes.push((l.clone(), r.clone(), cw));
                            }
                        }
                    }
                }
                Ip::Or(ps) => {
                    if ps.is_empty() {
                        dbm.unsat = true;
                        break;
                    }
                    dbm.or_facts.push(ps.clone());
                    if ps.len() == 2 {
                        match (&ps[0], &ps[1]) {
                            (
                                Ip::Cmp(IxCmpOp::Eq, v1, t, s1),
                                Ip::Cmp(IxCmpOp::Eq, v2, f_ix, s2),
                            ) if v1 == v2 && s1 == s2 => {
                                let w = v1.width();
                                if w > 0
                                    && w <= MAX_DBM_WIDTH
                                    && ix_widths_match(v1, w)
                                    && coerce_for_dbm(t, w, *s1).is_some()
                                    && coerce_for_dbm(f_ix, w, *s1).is_some()
                                {
                                    let tc = coerce_for_dbm(t, w, *s1).unwrap();
                                    let fc = coerce_for_dbm(f_ix, w, *s1).unwrap();
                                    dbm.add_branch_choice(v1, tc, fc, w, *s1);
                                }
                            }
                            (g, Ip::Cmp(IxCmpOp::Eq, v, val, s))
                            | (Ip::Cmp(IxCmpOp::Eq, v, val, s), g) => {
                                let w = dbm_cmp_width(v, val, *s);
                                if w > 0 && w <= MAX_DBM_WIDTH {
                                    if let (Some(vc), Some(valc)) =
                                        (coerce_for_dbm(v, w, *s), coerce_for_dbm(val, w, *s))
                                    {
                                        if eval_const_at(&vc, w, *s).is_none() {
                                            guarded_eqs
                                                .entry((vc.clone(), w, *s))
                                                .or_default()
                                                .push((g.clone(), valc.clone()));
                                        }
                                        if eval_const_at(&valc, w, *s).is_none()
                                            && matches!(valc, Ix::Var(_, _, _) | Ix::Field(_))
                                        {
                                            guarded_eqs
                                                .entry((valc, w, *s))
                                                .or_default()
                                                .push((g.clone(), vc));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        // Complementary guarded equalities: (or ~c (= v t)) /\ (or c (= v f)) => v = ite(c, t, f)
        // Handles both signed and unsigned partitions!
        for ((v, w, s), gvs) in &guarded_eqs {
            if dbm.unsat {
                break;
            }
            for i in 0..gvs.len() {
                let (ref g1, ref val1) = gvs[i];
                for (g2, val2) in &gvs[i + 1..] {
                    if complementary_guards(g1, g2) {
                        dbm.add_branch_choice(v, val1.clone(), val2.clone(), *w, *s);
                        let mut add_ite_bounds = |cond: &Ip, tval: &Ix, fval: &Ix| {
                            if let Ip::Cmp(op, a, b, cs) = cond {
                                if *cs == *s {
                                    let cw = dbm_cmp_width(a, b, *s);
                                    if cw == *w {
                                        if let (Some(ac), Some(bc)) =
                                            (coerce_for_dbm(a, *w, *s), coerce_for_dbm(b, *w, *s))
                                        {
                                            match op {
                                                IxCmpOp::Lt | IxCmpOp::Le => {
                                                    if tval == &ac && fval == &bc {
                                                        dbm.seed_cmp(IxCmpOp::Le, v, &ac, *s);
                                                        dbm.seed_cmp(IxCmpOp::Le, v, &bc, *s);
                                                    } else if tval == &bc && fval == &ac {
                                                        dbm.seed_cmp(IxCmpOp::Le, &ac, v, *s);
                                                        dbm.seed_cmp(IxCmpOp::Le, &bc, v, *s);
                                                    }
                                                }
                                                IxCmpOp::Gt | IxCmpOp::Ge => {
                                                    if tval == &bc && fval == &ac {
                                                        dbm.seed_cmp(IxCmpOp::Le, v, &ac, *s);
                                                        dbm.seed_cmp(IxCmpOp::Le, v, &bc, *s);
                                                    } else if tval == &ac && fval == &bc {
                                                        dbm.seed_cmp(IxCmpOp::Le, &ac, v, *s);
                                                        dbm.seed_cmp(IxCmpOp::Le, &bc, v, *s);
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        add_ite_bounds(g2, val1, val2);
                        add_ite_bounds(g1, val2, val1);
                    }
                }
            }
        }

        // Mirror bit-level equalities and inequalities into any existing opposite-signedness partition.
        for (a, b, cw) in &bit_eqs {
            if dbm.unsat {
                break;
            }
            for s in [false, true] {
                if dbm.partitions.contains_key(&(*cw, s)) {
                    dbm.seed_cmp(IxCmpOp::Eq, a, b, s);
                }
            }
        }
        for (a, b, cw) in &bit_nes {
            if dbm.unsat {
                break;
            }
            for s in [false, true] {
                if dbm.partitions.contains_key(&(*cw, s)) {
                    dbm.seed_cmp(IxCmpOp::Ne, a, b, s);
                }
            }
        }

        // Iterative closure: up to 3 rounds of Floyd-Warshall + arithmetic + bridges + unit prop.
        for _round in 0..3 {
            if dbm.unsat {
                break;
            }
            dbm.close_all();
            if dbm.unsat {
                break;
            }
            let mut changed = false;
            let keys: Vec<(u32, bool)> = dbm.partitions.keys().copied().collect();
            for key in &keys {
                if dbm.unsat {
                    break;
                }
                if let Some(p) = dbm.partitions.get_mut(key) {
                    if p.propagate_ne() {
                        changed = true;
                    }
                    if p.propagate_branches() {
                        changed = true;
                    }
                    if p.propagate_arithmetic(&dbm.no_ovf_facts) {
                        changed = true;
                    }
                    if p.unsat {
                        dbm.unsat = true;
                    }
                }
            }
            if dbm.unsat {
                break;
            }
            if dbm.propagate_signed_unsigned_bridge() {
                changed = true;
            }
            if dbm.unsat {
                break;
            }
            if dbm.propagate_casts() {
                changed = true;
            }
            if dbm.unsat {
                break;
            }
            if dbm.propagate_unit_ors() {
                changed = true;
            }
            if !changed {
                break;
            }
        }
        if !dbm.unsat {
            dbm.close_all();
        }
        dbm
    }

    fn is_unsat(&self) -> bool {
        self.unsat
    }

    fn close_all(&mut self) {
        for p in self.partitions.values_mut() {
            p.floyd_warshall();
            if p.unsat {
                self.unsat = true;
                return;
            }
        }
    }

    fn partition_mut(&mut self, w: u32, signed: bool) -> &mut DbmPartition {
        self.partitions
            .entry((w, signed))
            .or_insert_with(|| DbmPartition::new(w, signed))
    }

    fn register_term(&mut self, ix: &Ix, w: u32, signed: bool) -> Option<usize> {
        if w == 0 || w > MAX_DBM_WIDTH {
            return None;
        }
        if eval_const_at(ix, w, signed).is_some() {
            return None;
        }
        let id = self.partition_mut(w, signed).ensure_node(ix)?;
        match ix {
            Ix::BinOp(_, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) {
                    self.register_term(l, w, signed);
                }
                if ix_widths_match(r, w) {
                    self.register_term(r, w, signed);
                }
            }
            Ix::UnOp(_, a, bw) if *bw == w => {
                if ix_widths_match(a, w) {
                    self.register_term(a, w, signed);
                }
            }
            Ix::Cast(IxCastOp::Zext, a, fw, tw) if *tw == w && *fw > 0 && *fw <= MAX_DBM_WIDTH => {
                if ix_widths_match(a, *fw) {
                    self.register_term(a, *fw, false);
                }
            }
            Ix::Cast(IxCastOp::Sext, a, fw, tw) if *tw == w && *fw > 0 && *fw <= MAX_DBM_WIDTH => {
                if ix_widths_match(a, *fw) {
                    self.register_term(a, *fw, true);
                }
            }
            Ix::Cast(IxCastOp::Trunc, a, fw, tw) if *tw == w && *fw > 0 && *fw <= MAX_DBM_WIDTH => {
                if ix_widths_match(a, *fw) {
                    self.register_term(a, *fw, signed);
                }
            }
            _ => {}
        }
        Some(id)
    }

    fn add_branch_choice(&mut self, v: &Ix, t: Ix, f: Ix, w: u32, signed: bool) {
        if let Some(uv) = self.register_term(v, w, signed) {
            self.register_term(&t, w, signed);
            self.register_term(&f, w, signed);
            let p = self.partition_mut(w, signed);
            if !p
                .branch_choices
                .iter()
                .any(|(u, t0, f0)| *u == uv && t0 == &t && f0 == &f)
            {
                p.branch_choices.push((uv, t, f));
            }
        }
    }

    fn seed_cmp(&mut self, op: IxCmpOp, l: &Ix, r: &Ix, signed: bool) -> bool {
        if self.unsat {
            return false;
        }
        let cw = dbm_cmp_width(l, r, signed);
        let (Some(lc), Some(rc)) = (coerce_for_dbm(l, cw, signed), coerce_for_dbm(r, cw, signed))
        else {
            return false;
        };
        let c_l = eval_const_at(&lc, cw, signed);
        let c_r = eval_const_at(&rc, cw, signed);
        match (c_l, c_r) {
            (Some(lv), Some(rv)) => {
                let holds = match op {
                    IxCmpOp::Eq => lv == rv,
                    IxCmpOp::Ne => lv != rv,
                    IxCmpOp::Lt => lv < rv,
                    IxCmpOp::Le => lv <= rv,
                    IxCmpOp::Gt => lv > rv,
                    IxCmpOp::Ge => lv >= rv,
                };
                if !holds {
                    self.unsat = true;
                    return true;
                }
                false
            }
            (None, Some(rv)) => {
                let Some(ul) = self.register_term(&lc, cw, signed) else {
                    return false;
                };
                let p = self.partition_mut(cw, signed);
                let ch = match op {
                    IxCmpOp::Eq => p.tighten_lo(ul, rv) | p.tighten_hi(ul, rv),
                    IxCmpOp::Ne => {
                        if !p.ne_consts.contains(&(ul, rv)) {
                            p.ne_consts.push((ul, rv));
                            true
                        } else {
                            false
                        }
                    }
                    IxCmpOp::Le => p.tighten_hi(ul, rv),
                    IxCmpOp::Lt => p.tighten_hi(ul, rv - 1),
                    IxCmpOp::Ge => p.tighten_lo(ul, rv),
                    IxCmpOp::Gt => p.tighten_lo(ul, rv + 1),
                };
                if p.unsat {
                    self.unsat = true;
                }
                ch
            }
            (Some(lv), None) => {
                let Some(ur) = self.register_term(&rc, cw, signed) else {
                    return false;
                };
                let p = self.partition_mut(cw, signed);
                let ch = match op {
                    IxCmpOp::Eq => p.tighten_lo(ur, lv) | p.tighten_hi(ur, lv),
                    IxCmpOp::Ne => {
                        if !p.ne_consts.contains(&(ur, lv)) {
                            p.ne_consts.push((ur, lv));
                            true
                        } else {
                            false
                        }
                    }
                    IxCmpOp::Le => p.tighten_lo(ur, lv),
                    IxCmpOp::Lt => p.tighten_lo(ur, lv + 1),
                    IxCmpOp::Ge => p.tighten_hi(ur, lv),
                    IxCmpOp::Gt => p.tighten_hi(ur, lv - 1),
                };
                if p.unsat {
                    self.unsat = true;
                }
                ch
            }
            (None, None) => {
                let Some(ul) = self.register_term(&lc, cw, signed) else {
                    return false;
                };
                let Some(ur) = self.register_term(&rc, cw, signed) else {
                    return false;
                };
                let p = self.partition_mut(cw, signed);
                let ch = match op {
                    IxCmpOp::Eq => p.add_edge(ul, ur, 0) | p.add_edge(ur, ul, 0),
                    IxCmpOp::Ne => {
                        if ul == ur {
                            p.unsat = true;
                            true
                        } else if !p.ne_pairs.contains(&(ul, ur)) && !p.ne_pairs.contains(&(ur, ul)) {
                            p.ne_pairs.push((ul, ur));
                            true
                        } else {
                            false
                        }
                    }
                    IxCmpOp::Le => p.add_edge(ul, ur, 0),
                    IxCmpOp::Lt => p.add_edge(ul, ur, -1),
                    IxCmpOp::Ge => p.add_edge(ur, ul, 0),
                    IxCmpOp::Gt => p.add_edge(ur, ul, -1),
                };
                if p.unsat {
                    self.unsat = true;
                }
                ch
            }
        }
    }

    /// Mirror non-negative (and contiguous negative) bounds and equalities/differences
    /// between `(w, true)` and `(w, false)` whenever both partitions exist.
    fn propagate_signed_unsigned_bridge(&mut self) -> bool {
        let mut widths: Vec<u32> = self
            .partitions
            .keys()
            .filter(|(w, s)| *s && self.partitions.contains_key(&(*w, false)))
            .map(|(w, _)| *w)
            .collect();
        widths.sort_unstable();
        widths.dedup();
        let mut changed = false;

        for w in widths {
            if self.unsat {
                return true;
            }
            let half = dbm_half_max(w);
            let full = 1i128 << w;

            for src_signed in [true, false] {
                let dst_signed = !src_signed;
                let mut interval_updates: Vec<(Ix, i128, i128)> = Vec::new();
                let mut nonneg_nodes: Vec<(Ix, usize)> = Vec::new();
                let mut diff_updates: Vec<(Ix, Ix, i128)> = Vec::new();

                if let Some(src) = self.partitions.get(&(w, src_signed)) {
                    if src.unsat {
                        self.unsat = true;
                        return true;
                    }
                    for u in 1..src.len() {
                        let Some(ref t) = src.terms[u] else {
                            continue;
                        };
                        if !ix_widths_match(t, w) {
                            continue;
                        }
                        let lo = src.lo(u);
                        let hi = src.hi(u);
                        if src_signed {
                            if lo >= 0 {
                                interval_updates.push((t.clone(), lo, hi));
                                nonneg_nodes.push((t.clone(), u));
                            } else if hi < 0 {
                                interval_updates.push((t.clone(), lo + full, hi + full));
                            }
                        } else if hi <= half {
                            interval_updates.push((t.clone(), lo, hi));
                            nonneg_nodes.push((t.clone(), u));
                        } else if lo > half {
                            interval_updates.push((t.clone(), lo - full, hi - full));
                        }
                    }
                    for (t1, u1) in &nonneg_nodes {
                        for (t2, u2) in &nonneg_nodes {
                            if u1 == u2 {
                                continue;
                            }
                            let d = src.dist[*u1][*u2];
                            if d < DBM_INF {
                                diff_updates.push((t1.clone(), t2.clone(), d));
                            }
                        }
                    }
                }

                if let Some(dst) = self.partitions.get_mut(&(w, dst_signed)) {
                    for (t, lo, hi) in interval_updates {
                        if let Some(du) = dst.get_node(&t) {
                            if dst.tighten_lo(du, lo) | dst.tighten_hi(du, hi) {
                                changed = true;
                            }
                        }
                    }
                    for (t1, t2, d) in diff_updates {
                        if let (Some(u1), Some(u2)) = (dst.get_node(&t1), dst.get_node(&t2)) {
                            if dst.add_edge(u1, u2, d) {
                                changed = true;
                            }
                        }
                    }
                    if dst.unsat {
                        self.unsat = true;
                        return true;
                    }
                }
            }
        }
        changed
    }

    /// Cross-width Zext/Sext/Trunc interval and monotonicity propagation.
    fn propagate_casts(&mut self) -> bool {
        let mut changed = false;
        let keys: Vec<(u32, bool)> = self.partitions.keys().copied().collect();

        // Collect all cast nodes per destination partition.
        let mut zext_groups: HashMap<(u32, u32, bool), Vec<(usize, Ix)>> = HashMap::new();
        let mut sext_groups: HashMap<(u32, u32), Vec<(usize, Ix)>> = HashMap::new();
        let mut trunc_items: Vec<(u32, bool, usize, u32, Ix)> = Vec::new();

        for (tw, ts) in &keys {
            if let Some(p) = self.partitions.get(&(*tw, *ts)) {
                for u in 1..p.len() {
                    let Some(ref t) = p.terms[u] else {
                        continue;
                    };
                    match t {
                        Ix::Cast(IxCastOp::Zext, a, fw, ctw)
                            if *ctw == *tw && *fw > 0 && *fw < *tw =>
                        {
                            zext_groups
                                .entry((*fw, *tw, *ts))
                                .or_default()
                                .push((u, (**a).clone()));
                        }
                        Ix::Cast(IxCastOp::Sext, a, fw, ctw)
                            if *ctw == *tw && *ts && *fw > 0 && *fw < *tw =>
                        {
                            sext_groups
                                .entry((*fw, *tw))
                                .or_default()
                                .push((u, (**a).clone()));
                        }
                        Ix::Cast(IxCastOp::Trunc, a, fw, ctw)
                            if *ctw == *tw && *fw > *tw && *fw <= MAX_DBM_WIDTH =>
                        {
                            trunc_items.push((*tw, *ts, u, *fw, (**a).clone()));
                        }
                        _ => {}
                    }
                }
            }
        }

        // Zext: fw (unsigned) <-> tw (unsigned or signed, since 2^fw - 1 <= 2^(tw-1) - 1)
        for ((fw, tw, ts), items) in zext_groups {
            let mut dst_intervals: Vec<(usize, i128, i128)> = Vec::new();
            let mut dst_diffs: Vec<(usize, usize, i128)> = Vec::new();
            let mut src_intervals: Vec<(Ix, i128, i128)> = Vec::new();
            let mut src_diffs: Vec<(Ix, Ix, i128)> = Vec::new();

            if let Some(src) = self.partitions.get(&(fw, false)) {
                for (u_dst, a) in &items {
                    let (la, ha) = src.term_interval(a);
                    dst_intervals.push((*u_dst, la, ha));
                }
                for i in 0..items.len() {
                    let (u1, ref a1) = items[i];
                    let Some(s1) = src.get_node(a1) else { continue };
                    for j in 0..items.len() {
                        if i == j {
                            continue;
                        }
                        let (u2, ref a2) = items[j];
                        let Some(s2) = src.get_node(a2) else { continue };
                        let d = src.dist[s1][s2];
                        if d < DBM_INF {
                            dst_diffs.push((u1, u2, d));
                        }
                    }
                }
            }
            if let Some(dst) = self.partitions.get_mut(&(tw, ts)) {
                for (u_dst, la, ha) in dst_intervals {
                    if dst.tighten_lo(u_dst, la) | dst.tighten_hi(u_dst, ha) {
                        changed = true;
                    }
                }
                for (u1, u2, d) in dst_diffs {
                    if dst.add_edge(u1, u2, d) {
                        changed = true;
                    }
                }
                if dst.unsat {
                    self.unsat = true;
                    return true;
                }
                for (u_dst, a) in &items {
                    src_intervals.push((a.clone(), dst.lo(*u_dst), dst.hi(*u_dst)));
                }
                for i in 0..items.len() {
                    let (u1, ref a1) = items[i];
                    for j in 0..items.len() {
                        if i == j {
                            continue;
                        }
                        let (u2, ref a2) = items[j];
                        let d = dst.dist[u1][u2];
                        if d < DBM_INF {
                            src_diffs.push((a1.clone(), a2.clone(), d));
                        }
                    }
                }
            }
            if let Some(src) = self.partitions.get_mut(&(fw, false)) {
                for (a, lo, hi) in src_intervals {
                    if let Some(sa) = src.get_node(&a) {
                        if src.tighten_lo(sa, lo) | src.tighten_hi(sa, hi) {
                            changed = true;
                        }
                    }
                }
                for (a1, a2, d) in src_diffs {
                    if let (Some(s1), Some(s2)) = (src.get_node(&a1), src.get_node(&a2)) {
                        if src.add_edge(s1, s2, d) {
                            changed = true;
                        }
                    }
                }
                if src.unsat {
                    self.unsat = true;
                    return true;
                }
            }
        }

        // Sext: fw (signed) <-> tw (signed)
        for ((fw, tw), items) in sext_groups {
            let mut dst_intervals: Vec<(usize, i128, i128)> = Vec::new();
            let mut dst_diffs: Vec<(usize, usize, i128)> = Vec::new();
            let mut src_intervals: Vec<(Ix, i128, i128)> = Vec::new();
            let mut src_diffs: Vec<(Ix, Ix, i128)> = Vec::new();

            if let Some(src) = self.partitions.get(&(fw, true)) {
                for (u_dst, a) in &items {
                    let (la, ha) = src.term_interval(a);
                    dst_intervals.push((*u_dst, la, ha));
                }
                for i in 0..items.len() {
                    let (u1, ref a1) = items[i];
                    let Some(s1) = src.get_node(a1) else { continue };
                    for j in 0..items.len() {
                        if i == j {
                            continue;
                        }
                        let (u2, ref a2) = items[j];
                        let Some(s2) = src.get_node(a2) else { continue };
                        let d = src.dist[s1][s2];
                        if d < DBM_INF {
                            dst_diffs.push((u1, u2, d));
                        }
                    }
                }
            }
            if let Some(dst) = self.partitions.get_mut(&(tw, true)) {
                for (u_dst, la, ha) in dst_intervals {
                    if dst.tighten_lo(u_dst, la) | dst.tighten_hi(u_dst, ha) {
                        changed = true;
                    }
                }
                for (u1, u2, d) in dst_diffs {
                    if dst.add_edge(u1, u2, d) {
                        changed = true;
                    }
                }
                if dst.unsat {
                    self.unsat = true;
                    return true;
                }
                for (u_dst, a) in &items {
                    src_intervals.push((a.clone(), dst.lo(*u_dst), dst.hi(*u_dst)));
                }
                for i in 0..items.len() {
                    let (u1, ref a1) = items[i];
                    for j in 0..items.len() {
                        if i == j {
                            continue;
                        }
                        let (u2, ref a2) = items[j];
                        let d = dst.dist[u1][u2];
                        if d < DBM_INF {
                            src_diffs.push((a1.clone(), a2.clone(), d));
                        }
                    }
                }
            }
            if let Some(src) = self.partitions.get_mut(&(fw, true)) {
                for (a, lo, hi) in src_intervals {
                    if let Some(sa) = src.get_node(&a) {
                        if src.tighten_lo(sa, lo) | src.tighten_hi(sa, hi) {
                            changed = true;
                        }
                    }
                }
                for (a1, a2, d) in src_diffs {
                    if let (Some(s1), Some(s2)) = (src.get_node(&a1), src.get_node(&a2)) {
                        if src.add_edge(s1, s2, d) {
                            changed = true;
                        }
                    }
                }
                if src.unsat {
                    self.unsat = true;
                    return true;
                }
            }
        }

        // Trunc: exact only when source interval fits in target [min, max]
        for (tw, ts, u_dst, fw, a) in trunc_items {
            let tmin = dbm_min_val(tw, ts);
            let tmax = dbm_max_val(tw, ts);
            let bounds = self.partitions.get(&(fw, ts)).map(|src| src.term_interval(&a));
            if let Some((la, ha)) = bounds {
                if la >= tmin && ha <= tmax {
                    if let Some(dst) = self.partitions.get_mut(&(tw, ts)) {
                        if dst.tighten_lo(u_dst, la) | dst.tighten_hi(u_dst, ha) {
                            changed = true;
                        }
                        if dst.unsat {
                            self.unsat = true;
                            return true;
                        }
                    }
                }
            }
        }

        changed
    }

    /// Unit propagation on disjunctive facts: if all disjuncts except one are refuted by the DBM,
    /// assert the surviving disjunct (e.g., `(or (= b 0) (< rem b))` with `b != 0` => `rem < b`).
    fn propagate_unit_ors(&mut self) -> bool {
        if self.unsat || self.or_facts.is_empty() {
            return false;
        }
        let mut to_assert: Vec<Ip> = Vec::new();
        for ps in &self.or_facts {
            let mut surviving: Option<&Ip> = None;
            let mut count = 0usize;
            for p in ps {
                if self.is_refuted(p) {
                    continue;
                }
                surviving = Some(p);
                count += 1;
                if count > 1 {
                    break;
                }
            }
            if count == 0 {
                self.unsat = true;
                return true;
            }
            if count == 1 {
                if let Some(s) = surviving {
                    to_assert.push(s.clone());
                }
            }
        }
        let mut changed = false;
        for fact in to_assert {
            let mut norm = Vec::new();
            normalize_fact_into(&fact, &mut norm);
            for nf in norm {
                if let Ip::Cmp(op, l, r, s) = nf {
                    if self.seed_cmp(op, &l, &r, s) {
                        changed = true;
                    }
                    if matches!(op, IxCmpOp::Eq | IxCmpOp::Ne) {
                        let cw = dbm_cmp_width(&l, &r, s);
                        if cw > 0
                            && cw <= MAX_DBM_WIDTH
                            && l.width() == cw
                            && r.width() == cw
                            && ix_widths_match(&l, cw)
                            && ix_widths_match(&r, cw)
                            && self.partitions.contains_key(&(cw, !s))
                        {
                            if self.seed_cmp(op, &l, &r, !s) {
                                changed = true;
                            }
                        }
                    }
                } else if matches!(nf, Ip::Bool(false)) {
                    self.unsat = true;
                    return true;
                }
            }
        }
        changed
    }

    fn is_refuted(&self, ip: &Ip) -> bool {
        match ip {
            Ip::Bool(false) => true,
            Ip::Bool(true) => false,
            Ip::Not(p) => self.is_implied(p, 0),
            Ip::Cmp(op, l, r, s) => self.is_implied(&Ip::Cmp(op.negate(), l.clone(), r.clone(), *s), 0),
            Ip::And(ps) => ps.iter().any(|p| self.is_refuted(p)),
            Ip::Or(ps) => ps.iter().all(|p| self.is_refuted(p)),
            Ip::NoOvf(_, _, _, _, _) => false,
        }
    }

    fn eval_interval(&self, ix: &Ix, w: u32, signed: bool, depth: usize, allow_bridge: bool) -> (i128, i128) {
        if w == 0 || w > MAX_DBM_WIDTH {
            return (i128::MIN / 4, i128::MAX / 4);
        }
        let min_v = dbm_min_val(w, signed);
        let max_v = dbm_max_val(w, signed);
        if let Some(c) = eval_const_at(ix, w, signed) {
            return (c, c);
        }
        let mut lo = min_v;
        let mut hi = max_v;
        if let Some(p) = self.partitions.get(&(w, signed)) {
            if let Some(u) = p.get_node(ix) {
                lo = lo.max(p.lo(u));
                hi = hi.min(p.hi(u));
            }
        }
        if allow_bridge && ix_widths_match(ix, w) && self.partitions.contains_key(&(w, !signed)) {
            let (alo, ahi) = self.eval_interval(ix, w, !signed, depth, false);
            let half = dbm_half_max(w);
            let full = 1i128 << w;
            if signed {
                if ahi <= half {
                    lo = lo.max(alo);
                    hi = hi.min(ahi);
                } else if alo > half {
                    lo = lo.max(alo - full);
                    hi = hi.min(ahi - full);
                }
            } else if alo >= 0 {
                lo = lo.max(alo);
                hi = hi.min(ahi);
            } else if ahi < 0 {
                lo = lo.max(alo + full);
                hi = hi.min(ahi + full);
            }
        }
        if depth >= 4 {
            return (lo, hi);
        }
        match ix {
            Ix::BinOp(IxBinOp::Add, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) && ix_widths_match(r, w) {
                    let (ll, lh) = self.eval_interval(l, w, signed, depth + 1, allow_bridge);
                    let (rl, rh) = self.eval_interval(r, w, signed, depth + 1, allow_bridge);
                    if let (Some(slo), Some(shi)) = (ll.checked_add(rl), lh.checked_add(rh)) {
                        if slo >= min_v && shi <= max_v {
                            lo = lo.max(slo);
                            hi = hi.min(shi);
                        }
                    }
                }
            }
            Ix::BinOp(IxBinOp::Sub, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) && ix_widths_match(r, w) {
                    let (ll, lh) = self.eval_interval(l, w, signed, depth + 1, allow_bridge);
                    let (rl, rh) = self.eval_interval(r, w, signed, depth + 1, allow_bridge);
                    if let (Some(dlo), Some(dhi)) = (ll.checked_sub(rh), lh.checked_sub(rl)) {
                        if dlo >= min_v && dhi <= max_v {
                            lo = lo.max(dlo);
                            hi = hi.min(dhi);
                        }
                    }
                    let d_rl = self.query_diff_bound(r, l, w, signed, depth + 1, allow_bridge);
                    let d_lr = self.query_diff_bound(l, r, w, signed, depth + 1, allow_bridge);
                    let diff_no_wrap = if !signed {
                        d_rl.map_or(false, |d| d <= 0)
                    } else {
                        d_lr.map_or(false, |d| d <= max_v) && d_rl.map_or(false, |d| d <= -min_v)
                    };
                    if diff_no_wrap {
                        if let Some(d) = d_rl {
                            lo = lo.max((-d).max(min_v));
                        }
                        if let Some(d) = d_lr {
                            hi = hi.min(d.min(max_v));
                        }
                    }
                }
            }
            Ix::BinOp(IxBinOp::Mul, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) && ix_widths_match(r, w) {
                    let (ll, lh) = self.eval_interval(l, w, signed, depth + 1, allow_bridge);
                    let (rl, rh) = self.eval_interval(r, w, signed, depth + 1, allow_bridge);
                    if let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
                        ll.checked_mul(rl),
                        ll.checked_mul(rh),
                        lh.checked_mul(rl),
                        lh.checked_mul(rh),
                    ) {
                        let plo = p1.min(p2).min(p3).min(p4);
                        let phi = p1.max(p2).max(p3).max(p4);
                        if plo >= min_v && phi <= max_v {
                            lo = lo.max(plo);
                            hi = hi.min(phi);
                        }
                    }
                }
            }
            Ix::UnOp(IxUnOp::Neg, a, bw) if *bw == w => {
                if ix_widths_match(a, w) {
                    let (al, ah) = self.eval_interval(a, w, signed, depth + 1, allow_bridge);
                    if signed && al > min_v {
                        lo = lo.max(-ah);
                        hi = hi.min(-al);
                    } else if !signed && al == 0 && ah == 0 {
                        hi = hi.min(0);
                    }
                }
            }
            Ix::BinOp(IxBinOp::Shl, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) {
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= w as i128 {
                            lo = lo.max(0);
                            hi = hi.min(0);
                        } else if ku >= 0 {
                            let (ll, lh) = self.eval_interval(l, w, signed, depth + 1, allow_bridge);
                            let factor = 1i128 << (ku as u32);
                            if let (Some(slo), Some(shi)) =
                                (ll.checked_mul(factor), lh.checked_mul(factor))
                            {
                                if slo >= min_v && shi <= max_v {
                                    lo = lo.max(slo);
                                    hi = hi.min(shi);
                                }
                            }
                        }
                    }
                }
            }
            Ix::BinOp(IxBinOp::BitAnd, l, r, bw) if *bw == w => {
                if ix_widths_match(l, w) && ix_widths_match(r, w) {
                    let (ll, lh) = self.eval_interval(l, w, signed, depth + 1, allow_bridge);
                    let (rl, rh) = self.eval_interval(r, w, signed, depth + 1, allow_bridge);
                    if !signed {
                        hi = hi.min(lh.min(rh));
                    } else {
                        if ll >= 0 {
                            lo = lo.max(0);
                            hi = hi.min(lh);
                        }
                        if rl >= 0 {
                            lo = lo.max(0);
                            hi = hi.min(rh);
                        }
                    }
                }
            }
            Ix::BinOp(IxBinOp::LShr, l, r, bw) if *bw == w && !signed => {
                if ix_widths_match(l, w) {
                    let (ll, lh) = self.eval_interval(l, w, false, depth + 1, allow_bridge);
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= w as i128 {
                            hi = hi.min(0);
                        } else if ku >= 0 {
                            let sh = ku as u32;
                            lo = lo.max(ll >> sh);
                            hi = hi.min(lh >> sh);
                        }
                    } else {
                        hi = hi.min(lh);
                    }
                }
            }
            Ix::BinOp(IxBinOp::AShr, l, r, bw) if *bw == w && signed => {
                if ix_widths_match(l, w) {
                    if let Some(ku) = eval_const_at(r, w, false) {
                        if ku >= 0 {
                            let sh = (ku as u32).min(w - 1);
                            let (ll, lh) = self.eval_interval(l, w, true, depth + 1, allow_bridge);
                            lo = lo.max(ll >> sh);
                            hi = hi.min(lh >> sh);
                        }
                    }
                }
            }
            Ix::Cast(IxCastOp::Zext, a, fw, tw) if *tw == w && *fw > 0 && *fw < *tw => {
                let (la, ha) = self.eval_interval(a, *fw, false, depth + 1, true);
                lo = lo.max(la.max(0));
                hi = hi.min(ha.min((1i128 << *fw) - 1));
            }
            Ix::Cast(IxCastOp::Sext, a, fw, tw) if *tw == w && signed && *fw > 0 && *fw < *tw => {
                let (la, ha) = self.eval_interval(a, *fw, true, depth + 1, true);
                lo = lo.max(la.max(-(1i128 << (*fw - 1))));
                hi = hi.min(ha.min((1i128 << (*fw - 1)) - 1));
            }
            Ix::Cast(IxCastOp::Trunc, a, fw, tw)
                if *tw == w && *fw > *tw && *fw <= MAX_DBM_WIDTH =>
            {
                let (la, ha) = self.eval_interval(a, *fw, signed, depth + 1, true);
                if la >= min_v && ha <= max_v {
                    lo = lo.max(la);
                    hi = hi.min(ha);
                }
            }
            _ => {}
        }
        (lo, hi)
    }

    /// Decompose `ix` into exact mathematical `(node_id, offset)` (`val(ix) == val(node) + offset`)
    /// in partition `(w, signed)`, strictly gating all arithmetic on non-wrapping!
    fn affine_form(&self, ix: &Ix, w: u32, signed: bool, depth: usize) -> Option<(usize, i128)> {
        if depth > 4 || w == 0 || w > MAX_DBM_WIDTH {
            return None;
        }
        if let Some(c) = eval_const_at(ix, w, signed) {
            return Some((0, c));
        }
        let p = self.partitions.get(&(w, signed))?;
        if let Some(u) = p.get_node(ix) {
            return Some((u, 0));
        }
        let min_v = p.min_val;
        let max_v = p.max_val;
        match ix {
            Ix::BinOp(IxBinOp::Add, l, r, bw) if *bw == w => {
                let try_step = |base: &Ix, k_ix: &Ix| -> Option<(usize, i128)> {
                    let k = eval_const_at(k_ix, w, signed)?;
                    let (u, off) = self.affine_form(base, w, signed, depth + 1)?;
                    let (bl, bh) = self.eval_interval(base, w, signed, depth + 1, true);
                    let no_wrap = k == 0
                        || bl
                            .checked_add(k)
                            .zip(bh.checked_add(k))
                            .map_or(false, |(slo, shi)| slo >= min_v && shi <= max_v)
                        || self.no_ovf_facts.contains(&(
                            NoOvfOp::Add,
                            base.clone(),
                            k_ix.clone(),
                            w,
                            signed,
                        ))
                        || self.no_ovf_facts.contains(&(
                            NoOvfOp::Add,
                            k_ix.clone(),
                            base.clone(),
                            w,
                            signed,
                        ));
                    if no_wrap {
                        off.checked_add(k).map(|no| (u, no))
                    } else {
                        None
                    }
                };
                try_step(l, r).or_else(|| try_step(r, l))
            }
            Ix::BinOp(IxBinOp::Sub, l, r, bw) if *bw == w => {
                let k = eval_const_at(r, w, signed)?;
                let (u, off) = self.affine_form(l, w, signed, depth + 1)?;
                let (bl, bh) = self.eval_interval(l, w, signed, depth + 1, true);
                let no_wrap = k == 0
                    || bl
                        .checked_sub(k)
                        .zip(bh.checked_sub(k))
                        .map_or(false, |(dlo, dhi)| dlo >= min_v && dhi <= max_v)
                    || self.no_ovf_facts.contains(&(
                        NoOvfOp::Sub,
                        (**l).clone(),
                        (**r).clone(),
                        w,
                        signed,
                    ));
                if no_wrap {
                    off.checked_sub(k).map(|no| (u, no))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Sound upper bound `d` such that `val(a) - val(b) <= d` in partition `(w, signed)`.
    fn query_diff_bound(
        &self,
        a: &Ix,
        b: &Ix,
        w: u32,
        signed: bool,
        depth: usize,
        allow_bridge: bool,
    ) -> Option<i128> {
        if w == 0 || w > MAX_DBM_WIDTH {
            return None;
        }
        if a == b {
            return Some(0);
        }
        let mut best: Option<i128> = None;
        let mut update = |cand: i128| {
            best = Some(match best {
                Some(cur) => cur.min(cand),
                None => cand,
            });
        };

        // 1. Interval difference bound: val(a) - val(b) <= hi(a) - lo(b)
        let (la, ha) = self.eval_interval(a, w, signed, depth, allow_bridge);
        let (lb, hb) = self.eval_interval(b, w, signed, depth, allow_bridge);
        if la > ha || lb > hb {
            return Some(i128::MIN / 4);
        }
        if let Some(d) = ha.checked_sub(lb) {
            update(d);
        }

        // 2. Affine DBM query
        if let Some(p) = self.partitions.get(&(w, signed)) {
            if let (Some((ua, oa)), Some((ub, ob))) =
                (self.affine_form(a, w, signed, depth), self.affine_form(b, w, signed, depth))
            {
                let d_ab = p.dist[ua][ub];
                if d_ab < DBM_INF {
                    if let Some(cand) = d_ab.checked_add(oa).and_then(|x| x.checked_sub(ob)) {
                        update(cand);
                    }
                }
            }
        }

        if depth >= 4 {
            return best;
        }

        // 3. Cross-width Zext / Sext monotonicity
        match (a, b) {
            (Ix::Cast(IxCastOp::Zext, a0, fw1, tw1), Ix::Cast(IxCastOp::Zext, b0, fw2, tw2))
                if *tw1 == w && *tw2 == w && *fw1 == *fw2 && *fw1 > 0 && *fw1 < w =>
            {
                if let Some(d) = self.query_diff_bound(a0, b0, *fw1, false, depth + 1, true) {
                    update(d);
                }
            }
            (Ix::Cast(IxCastOp::Sext, a0, fw1, tw1), Ix::Cast(IxCastOp::Sext, b0, fw2, tw2))
                if signed && *tw1 == w && *tw2 == w && *fw1 == *fw2 && *fw1 > 0 && *fw1 < w =>
            {
                if let Some(d) = self.query_diff_bound(a0, b0, *fw1, true, depth + 1, true) {
                    update(d);
                }
            }
            _ => {}
        }

        // 4. Signed <-> Unsigned non-negative (or both-negative) bridge
        if allow_bridge
            && ix_widths_match(a, w)
            && ix_widths_match(b, w)
            && self.partitions.contains_key(&(w, !signed))
        {
            let (alo, ahi) = self.eval_interval(a, w, !signed, depth + 1, false);
            let (blo, bhi) = self.eval_interval(b, w, !signed, depth + 1, false);
            let half = dbm_half_max(w);
            let same_region = if signed {
                (ahi <= half && bhi <= half) || (alo > half && blo > half)
            } else {
                (alo >= 0 && blo >= 0) || (ahi < 0 && bhi < 0)
            };
            if same_region {
                if let Some(d) = self.query_diff_bound(a, b, w, !signed, depth + 1, false) {
                    update(d);
                }
            }
        }

        best
    }

    fn proves_ne_direct(&self, a: &Ix, b: &Ix, w: u32, signed: bool) -> bool {
        let Some(p) = self.partitions.get(&(w, signed)) else {
            return false;
        };
        let ca = eval_const_at(a, w, signed);
        let cb = eval_const_at(b, w, signed);
        match (ca, cb) {
            (Some(av), Some(bv)) => av != bv,
            (None, Some(bv)) => {
                if let Some((ua, oa)) = self.affine_form(a, w, signed, 0) {
                    if let Some(target) = bv.checked_sub(oa) {
                        for &(u, c) in &p.ne_consts {
                            if c == target && p.same_eq_nodes(ua, u) {
                                return true;
                            }
                        }
                    }
                }
                false
            }
            (Some(_av), None) => self.proves_ne_direct(b, a, w, signed),
            (None, None) => {
                if let (Some((ua, oa)), Some((ub, ob))) =
                    (self.affine_form(a, w, signed, 0), self.affine_form(b, w, signed, 0))
                {
                    if oa == ob {
                        for &(u, v) in &p.ne_pairs {
                            if (p.same_eq_nodes(ua, u) && p.same_eq_nodes(ub, v))
                                || (p.same_eq_nodes(ua, v) && p.same_eq_nodes(ub, u))
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            }
        }
    }

    fn is_implied(&self, goal: &Ip, depth: usize) -> bool {
        if self.unsat {
            return true;
        }
        if depth > 6 {
            return false;
        }
        if eval_const_ip(goal) == Some(true) {
            return true;
        }
        match goal {
            Ip::Bool(b) => *b,
            Ip::And(ps) => ps.iter().all(|p| self.is_implied(p, depth + 1)),
            Ip::Or(ps) => ps.iter().any(|p| self.is_implied(p, depth + 1)),
            Ip::Not(inner) => match inner.as_ref() {
                Ip::Bool(b) => !*b,
                Ip::Not(p) => self.is_implied(p, depth + 1),
                Ip::Cmp(op, l, r, s) => {
                    self.is_implied(&Ip::Cmp(op.negate(), l.clone(), r.clone(), *s), depth + 1)
                }
                Ip::Or(ps) => ps
                    .iter()
                    .all(|p| self.is_implied(&Ip::Not(Box::new(p.clone())), depth + 1)),
                Ip::And(ps) => {
                    if ps
                        .iter()
                        .any(|p| self.is_implied(&Ip::Not(Box::new(p.clone())), depth + 1))
                    {
                        return true;
                    }
                    // Signed division MIN / -1 (and general impossible joint equalities):
                    // Not(And([Eq(a, c1), Eq(b, c2)])) holds if a - b cannot equal c1 - c2.
                    if ps.len() == 2 {
                        if let (
                            Ip::Cmp(IxCmpOp::Eq, a1, a2, s1),
                            Ip::Cmp(IxCmpOp::Eq, b1, b2, s2),
                        ) = (&ps[0], &ps[1])
                        {
                            if s1 == s2 {
                                let w1 = dbm_cmp_width(a1, a2, *s1);
                                let w2 = dbm_cmp_width(b1, b2, *s2);
                                if w1 == w2 && w1 > 0 && w1 <= MAX_DBM_WIDTH {
                                    let split = |x: &Ix, y: &Ix| -> Option<(Ix, i128)> {
                                        let xc = coerce_for_dbm(x, w1, *s1)?;
                                        let yc = coerce_for_dbm(y, w1, *s1)?;
                                        if let Some(c) = eval_const_at(&yc, w1, *s1) {
                                            Some((xc, c))
                                        } else if let Some(c) = eval_const_at(&xc, w1, *s1) {
                                            Some((yc, c))
                                        } else {
                                            None
                                        }
                                    };
                                    if let (Some((va, ca)), Some((vb, cb))) =
                                        (split(a1, a2), split(b1, b2))
                                    {
                                        if let Some(d_ab) =
                                            self.query_diff_bound(&va, &vb, w1, *s1, 0, true)
                                        {
                                            if let Some(target) = ca.checked_sub(cb) {
                                                if d_ab < target {
                                                    return true;
                                                }
                                            }
                                        }
                                        if let Some(d_ba) =
                                            self.query_diff_bound(&vb, &va, w1, *s1, 0, true)
                                        {
                                            if let Some(target) = cb.checked_sub(ca) {
                                                if d_ba < target {
                                                    return true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    false
                }
                Ip::NoOvf(_, _, _, _, _) => false,
            },
            Ip::Cmp(op, l, r, s) => {
                let cw = dbm_cmp_width(l, r, *s);
                let (Some(lc), Some(rc)) =
                    (coerce_for_dbm(l, cw, *s), coerce_for_dbm(r, cw, *s))
                else {
                    return false;
                };
                match op {
                    IxCmpOp::Le => self
                        .query_diff_bound(&lc, &rc, cw, *s, 0, true)
                        .map_or(false, |d| d <= 0),
                    IxCmpOp::Lt => self
                        .query_diff_bound(&lc, &rc, cw, *s, 0, true)
                        .map_or(false, |d| d <= -1),
                    IxCmpOp::Ge => self
                        .query_diff_bound(&rc, &lc, cw, *s, 0, true)
                        .map_or(false, |d| d <= 0),
                    IxCmpOp::Gt => self
                        .query_diff_bound(&rc, &lc, cw, *s, 0, true)
                        .map_or(false, |d| d <= -1),
                    IxCmpOp::Eq => {
                        if lc == rc {
                            return true;
                        }
                        let check_eq = |signed: bool| -> bool {
                            self.query_diff_bound(&lc, &rc, cw, signed, 0, true)
                                .map_or(false, |d| d <= 0)
                                && self
                                    .query_diff_bound(&rc, &lc, cw, signed, 0, true)
                                    .map_or(false, |d| d <= 0)
                        };
                        if check_eq(*s) {
                            return true;
                        }
                        if ix_widths_match(&lc, cw) && ix_widths_match(&rc, cw) {
                            return check_eq(!*s);
                        }
                        false
                    }
                    IxCmpOp::Ne => {
                        let check_ne = |signed: bool| -> bool {
                            self.query_diff_bound(&lc, &rc, cw, signed, 0, true)
                                .map_or(false, |d| d <= -1)
                                || self
                                    .query_diff_bound(&rc, &lc, cw, signed, 0, true)
                                    .map_or(false, |d| d <= -1)
                                || self.proves_ne_direct(&lc, &rc, cw, signed)
                        };
                        if check_ne(*s) {
                            return true;
                        }
                        if ix_widths_match(&lc, cw) && ix_widths_match(&rc, cw) {
                            return check_ne(!*s);
                        }
                        false
                    }
                }
            }
            Ip::NoOvf(op, l, r, w, signed) => {
                if *w == 0 || *w > MAX_DBM_WIDTH {
                    return false;
                }
                let (Some(lc), Some(rc)) =
                    (coerce_for_dbm(l, *w, *signed), coerce_for_dbm(r, *w, *signed))
                else {
                    return false;
                };
                if self
                    .no_ovf_facts
                    .contains(&(*op, lc.clone(), rc.clone(), *w, *signed))
                {
                    return true;
                }
                if matches!(op, NoOvfOp::Add | NoOvfOp::Mul)
                    && self
                        .no_ovf_facts
                        .contains(&(*op, rc.clone(), lc.clone(), *w, *signed))
                {
                    return true;
                }
                let min_v = dbm_min_val(*w, *signed);
                let max_v = dbm_max_val(*w, *signed);
                let (ll, lh) = self.eval_interval(&lc, *w, *signed, 0, true);
                let (rl, rh) = self.eval_interval(&rc, *w, *signed, 0, true);
                if ll > lh || rl > rh {
                    return true;
                }
                match op {
                    NoOvfOp::Add => ll
                        .checked_add(rl)
                        .zip(lh.checked_add(rh))
                        .map_or(false, |(slo, shi)| slo >= min_v && shi <= max_v),
                    NoOvfOp::Sub => {
                        if ll
                            .checked_sub(rh)
                            .zip(lh.checked_sub(rl))
                            .map_or(false, |(dlo, dhi)| dlo >= min_v && dhi <= max_v)
                        {
                            return true;
                        }
                        if !*signed {
                            return self
                                .query_diff_bound(&rc, &lc, *w, false, 0, true)
                                .map_or(false, |d| d <= 0);
                        }
                        // Signed l - r does not overflow iff min_v <= l - r <= max_v.
                        self.query_diff_bound(&lc, &rc, *w, true, 0, true)
                            .map_or(false, |d| d <= max_v)
                            && self
                                .query_diff_bound(&rc, &lc, *w, true, 0, true)
                                .map_or(false, |d| d <= -min_v)
                    }
                    NoOvfOp::Mul => {
                        if let (Some(p1), Some(p2), Some(p3), Some(p4)) = (
                            ll.checked_mul(rl),
                            ll.checked_mul(rh),
                            lh.checked_mul(rl),
                            lh.checked_mul(rh),
                        ) {
                            let plo = p1.min(p2).min(p3).min(p4);
                            let phi = p1.max(p2).max(p3).max(p4);
                            plo >= min_v && phi <= max_v
                        } else {
                            false
                        }
                    }
                }
            }
        }
    }
}

impl FactIndex {
    fn build(flat: &[Ip]) -> Self {
        let mut fact_set = HashSet::with_capacity(flat.len());
        let mut eqs: HashMap<Ix, Vec<Ix>> = HashMap::new();
        let mut ule_out: HashMap<Ix, HashSet<Ix>> = HashMap::new();
        let mut ult_out: HashMap<Ix, HashSet<Ix>> = HashMap::new();
        let mut nonzero: HashSet<Ix> = HashSet::new();
        let mut branch_choices: HashMap<Ix, Vec<(Ix, Ix)>> = HashMap::new();
        let mut guarded_eqs: HashMap<Ix, Vec<(Ip, Ix)>> = HashMap::new();

        for f in flat {
            fact_set.insert(f.clone());
            match f {
                Ip::Cmp(IxCmpOp::Eq, a, b, _) => {
                    if same_unsigned_width(a, b) {
                        eqs.entry(a.clone()).or_default().push(b.clone());
                        eqs.entry(b.clone()).or_default().push(a.clone());
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ult_out.entry(a.clone()).or_default().insert(b.clone());
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                        nonzero.insert(b.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ult_out.entry(b.clone()).or_default().insert(a.clone());
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                        nonzero.insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Ne, a, b, _) => {
                    if !ix_signed(a) && matches!(eval_const_ix(b), Some((0, _))) {
                        nonzero.insert(a.clone());
                    }
                    if !ix_signed(b) && matches!(eval_const_ix(a), Some((0, _))) {
                        nonzero.insert(b.clone());
                    }
                }
                Ip::Not(inner) => match inner.as_ref() {
                    Ip::Cmp(IxCmpOp::Eq, a, b, _) => {
                        if !ix_signed(a) && matches!(eval_const_ix(b), Some((0, _))) {
                            nonzero.insert(a.clone());
                        }
                        if !ix_signed(b) && matches!(eval_const_ix(a), Some((0, _))) {
                            nonzero.insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ule_out.entry(a.clone()).or_default().insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ule_out.entry(b.clone()).or_default().insert(a.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ult_out.entry(a.clone()).or_default().insert(b.clone());
                            ule_out.entry(a.clone()).or_default().insert(b.clone());
                            nonzero.insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ult_out.entry(b.clone()).or_default().insert(a.clone());
                            ule_out.entry(b.clone()).or_default().insert(a.clone());
                            nonzero.insert(a.clone());
                        }
                    }
                    _ => {}
                },
                Ip::Or(ps) if ps.len() == 2 => {
                    match (&ps[0], &ps[1]) {
                        (Ip::Cmp(IxCmpOp::Eq, v1, t, _), Ip::Cmp(IxCmpOp::Eq, v2, f_ix, _))
                            if v1 == v2 && same_unsigned_width(v1, t) && same_unsigned_width(v1, f_ix) =>
                        {
                            branch_choices
                                .entry(v1.clone())
                                .or_default()
                                .push((t.clone(), f_ix.clone()));
                        }
                        (g, Ip::Cmp(IxCmpOp::Eq, v, val, _))
                        | (Ip::Cmp(IxCmpOp::Eq, v, val, _), g)
                            if same_unsigned_width(v, val) =>
                        {
                            guarded_eqs
                                .entry(v.clone())
                                .or_default()
                                .push((g.clone(), val.clone()));
                            if matches!(val, Ix::Var(_, _, _)) {
                                guarded_eqs
                                    .entry(val.clone())
                                    .or_default()
                                    .push((g.clone(), v.clone()));
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        // Complementary guarded equalities: (or ~c (= v t)) /\ (or c (= v f)) => v = ite(c, t, f)
        for (v, gvs) in &guarded_eqs {
            for i in 0..gvs.len() {
                let (ref g1, ref val1) = gvs[i];
                for (g2, val2) in &gvs[i + 1..] {
                    if complementary_guards(g1, g2) {
                        branch_choices
                            .entry(v.clone())
                            .or_default()
                            .push((val1.clone(), val2.clone()));
                        // When g2 holds, g1 (= ~g2) is false so v = val1; when g1 holds, v = val2.
                        let mut add_ite_bounds = |cond: &Ip, tval: &Ix, fval: &Ix| {
                            if let Ip::Cmp(op, a, b, false) = cond {
                                if same_unsigned_width(a, b) {
                                    match op {
                                        IxCmpOp::Lt | IxCmpOp::Le => {
                                            if tval == a && fval == b {
                                                ule_out.entry(v.clone()).or_default().insert(a.clone());
                                                ule_out.entry(v.clone()).or_default().insert(b.clone());
                                            } else if tval == b && fval == a {
                                                ule_out.entry(a.clone()).or_default().insert(v.clone());
                                                ule_out.entry(b.clone()).or_default().insert(v.clone());
                                            }
                                        }
                                        IxCmpOp::Gt | IxCmpOp::Ge => {
                                            if tval == b && fval == a {
                                                ule_out.entry(v.clone()).or_default().insert(a.clone());
                                                ule_out.entry(v.clone()).or_default().insert(b.clone());
                                            } else if tval == a && fval == b {
                                                ule_out.entry(a.clone()).or_default().insert(v.clone());
                                                ule_out.entry(b.clone()).or_default().insert(v.clone());
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        };
                        add_ite_bounds(g2, val1, val2);
                        add_ite_bounds(g1, val2, val1);
                    }
                }
            }
        }
        let dbm = IntervalDbm::build(flat);
        Self {
            fact_set,
            eqs,
            ule_out,
            ult_out,
            nonzero,
            branch_choices,
            dbm,
        }
    }

    fn ule_reachable(&self, start: &Ix, target: &Ix) -> bool {
        if start == target {
            return true;
        }
        let mut visited = HashSet::new();
        let mut stack = vec![start];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(nexts) = self.ule_out.get(cur) {
                for n in nexts {
                    if n == target {
                        return true;
                    }
                    if !visited.contains(n) {
                        stack.push(n);
                    }
                }
            }
        }
        false
    }

    fn ult_reachable(&self, start: &Ix, target: &Ix) -> bool {
        // BFS tracking whether we took at least one strict `<` edge
        let mut visited_le = HashSet::new();
        let mut visited_lt = HashSet::new();
        let mut stack = vec![(start, false)];
        while let Some((cur, strict)) = stack.pop() {
            let set = if strict { &mut visited_lt } else { &mut visited_le };
            if !set.insert(cur) {
                continue;
            }
            if let Some(strict_nexts) = self.ult_out.get(cur) {
                for n in strict_nexts {
                    if n == target {
                        return true;
                    }
                    if !visited_lt.contains(n) {
                        stack.push((n, true));
                    }
                }
            }
            if let Some(le_nexts) = self.ule_out.get(cur) {
                for n in le_nexts {
                    if strict && n == target {
                        return true;
                    }
                    let next_set = if strict { &visited_lt } else { &visited_le };
                    if !next_set.contains(n) {
                        stack.push((n, strict));
                    }
                }
            }
        }
        false
    }

    fn is_nonzero(&self, x: &Ix) -> bool {
        let w = x.width();
        if let Some((v, _)) = eval_const_ix(x) {
            return (v & bv_mask(w)) != 0;
        }
        if self.nonzero.contains(x) {
            return true;
        }
        if let Some(al) = self.eqs.get(x) {
            for eq in al {
                if self.nonzero.contains(eq) {
                    return true;
                }
                if let Some((v, _)) = eval_const_ix(eq) {
                    if (v & bv_mask(w)) != 0 {
                        return true;
                    }
                }
            }
        }
        self.const_ule(1, x, w)
    }

    /// Check whether facts establish `need <=u rhs` (at width `w`, unsigned).
    fn const_ule(&self, need: u128, rhs: &Ix, w: u32) -> bool {
        if rhs.width() != w || ix_signed(rhs) {
            return false;
        }
        if need == 0 {
            return true;
        }
        if let Some((rv, _)) = eval_const_ix(rhs) {
            if (rv & bv_mask(w)) >= need {
                return true;
            }
        }
        for (k, _) in &self.ule_out {
            if let Ix::Lit(kv, kw) = k {
                if *kw == w && bv_unsigned(*kv, w) >= need && self.ule_reachable(k, rhs) {
                    return true;
                }
            }
        }
        for (k, _) in &self.ult_out {
            if let Ix::Lit(kv, kw) = k {
                if *kw == w
                    && bv_unsigned(*kv, w).saturating_add(1) >= need
                    && self.ult_reachable(k, rhs)
                {
                    return true;
                }
            }
        }
        false
    }

    fn ule_or_const(&self, a: &Ix, b: &Ix, w: u32) -> bool {
        if a.width() != w || b.width() != w || ix_signed(a) || ix_signed(b) {
            return false;
        }
        if self.ule_reachable(a, b) {
            return true;
        }
        if let Some((av, _)) = eval_const_ix(a) {
            return self.const_ule(av & bv_mask(w), b, w);
        }
        false
    }

    /// Sound constant unsigned upper bound of `ix` (always <= bv_mask(ix.width())).
    fn const_ub(&self, ix: &Ix, depth: usize) -> u128 {
        let w = ix.width();
        let max_u = bv_mask(w);
        if ix_signed(ix) {
            return max_u;
        }
        if let Some((cv, _)) = eval_const_ix(ix) {
            return cv & max_u;
        }
        if depth > 2 {
            return max_u;
        }
        let structural = match ix {
            Ix::BinOp(IxBinOp::BitAnd, l, r, bw) if *bw == w && l.width() == w && r.width() == w => {
                self.const_ub(l, depth + 1).min(self.const_ub(r, depth + 1))
            }
            Ix::BinOp(IxBinOp::Add, l, r, bw)
                if *bw == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) =>
            {
                self.const_ub(l, depth + 1)
                    .checked_add(self.const_ub(r, depth + 1))
                    .filter(|&s| s <= max_u)
                    .unwrap_or(max_u)
            }
            Ix::BinOp(IxBinOp::Mul, l, r, bw)
                if *bw == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) =>
            {
                self.const_ub(l, depth + 1)
                    .checked_mul(self.const_ub(r, depth + 1))
                    .filter(|&p| p <= max_u)
                    .unwrap_or(max_u)
            }
            Ix::BinOp(IxBinOp::Shl, l, r, bw) if *bw == w && l.width() == w && !ix_signed(l) => {
                if let Some((sv, _)) = eval_const_ix(r) {
                    if sv < (w as u128) {
                        let lu = self.const_ub(l, depth + 1);
                        let sh = sv as u32;
                        lu.checked_shl(sh)
                            .filter(|&p| p <= max_u && (p >> sh) == lu)
                            .unwrap_or(max_u)
                    } else {
                        max_u
                    }
                } else {
                    max_u
                }
            }
            Ix::BinOp(IxBinOp::LShr, l, r, bw) if *bw == w && l.width() == w => {
                let lu = self.const_ub(l, depth + 1);
                if let Some((sv, _)) = eval_const_ix(r) {
                    if sv < (w as u128) {
                        lu >> (sv as u32)
                    } else {
                        lu
                    }
                } else {
                    lu
                }
            }
            Ix::Cast(IxCastOp::Zext, a, fw, _) => {
                self.const_ub(a, depth + 1).min(bv_mask(*fw))
            }
            Ix::Cast(IxCastOp::Trunc, _, _, tw) => bv_mask(*tw),
            _ => max_u,
        };
        let mut best = structural;
        let mut cands = vec![ix];
        if let Some(al) = self.eqs.get(ix) {
            cands.extend(al.iter());
        }
        for &cand in &cands {
            if cand != ix && cand.width() == w && !ix_signed(cand) {
                best = best.min(self.const_ub(cand, depth + 1));
            }
            if let Some(us) = self.ule_out.get(cand) {
                for u in us {
                    if u.width() == w && !ix_signed(u) {
                        if let Some((uv, _)) = eval_const_ix(u) {
                            best = best.min(uv & max_u);
                        }
                    }
                }
            }
            if let Some(us) = self.ult_out.get(cand) {
                for u in us {
                    if u.width() == w && !ix_signed(u) {
                        if let Some((uv, _)) = eval_const_ix(u) {
                            let uu = uv & max_u;
                            if uu > 0 {
                                best = best.min(uu - 1);
                            }
                        }
                    }
                }
            }
        }
        if let Some(pairs) = self.branch_choices.get(ix) {
            for (t, f_ix) in pairs {
                if t.width() == w && f_ix.width() == w && !ix_signed(t) && !ix_signed(f_ix) {
                    let tu = self.const_ub(t, depth + 1);
                    let fu = self.const_ub(f_ix, depth + 1);
                    best = best.min(tu.max(fu));
                }
            }
        }
        best
    }

    /// Largest known non-negative constant S such that `x <=u n /\ S <=u (n - x)` (no wrap).
    fn const_slack(&self, x: &Ix, n: &Ix, w: u32) -> Option<u128> {
        if x.width() != w || n.width() != w || ix_signed(x) || ix_signed(n) {
            return None;
        }
        let max_u = bv_mask(w);
        let mut best: Option<u128> = None;
        fn bump(best: &mut Option<u128>, s: u128) {
            *best = Some(match *best {
                Some(cur) => cur.max(s),
                None => s,
            });
        }
        if self.ult_reachable(x, n) {
            bump(&mut best, 1);
        }
        if self.ule_reachable(x, n) {
            bump(&mut best, 0);
        }
        if let Some((nv, _)) = eval_const_ix(n) {
            let nu = nv & max_u;
            let xu = self.const_ub(x, 0);
            if xu <= nu {
                bump(&mut best, nu - xu);
            }
        }
        if best.is_some() {
            let diff = Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(x.clone()), w);
            for (k, _) in &self.ule_out {
                if let Ix::Lit(kv, kw) = k {
                    if *kw == w && self.ule_reachable(k, &diff) {
                        bump(&mut best, bv_unsigned(*kv, w));
                    }
                }
            }
            for (k, _) in &self.ult_out {
                if let Ix::Lit(kv, kw) = k {
                    if *kw == w && self.ult_reachable(k, &diff) {
                        let ku = bv_unsigned(*kv, w);
                        if ku < max_u {
                            bump(&mut best, ku + 1);
                        }
                    }
                }
            }
        }
        // Pre-subtracted limits: x <=u (n - k) or x <u (n - k) when k <=u n (no underflow)
        let mut n_cands: HashSet<&Ix> = HashSet::new();
        n_cands.insert(n);
        if let Some(al) = self.eqs.get(n) {
            for e in al {
                n_cands.insert(e);
            }
        }
        let scan_sub = |m: &Ix, strict: bool, best: &mut Option<u128>| {
            let mut mcands = vec![m];
            if let Some(al) = self.eqs.get(m) {
                mcands.extend(al.iter());
            }
            for mc in mcands {
                if let Ix::BinOp(IxBinOp::Sub, n2, k, w2) = mc {
                    if *w2 == w && n_cands.contains(n2.as_ref()) && k.width() == w && !ix_signed(k)
                    {
                        if let Some((kv, _)) = eval_const_ix(k) {
                            let ku = kv & max_u;
                            if self.const_ule(ku, n, w) {
                                if strict {
                                    if ku < max_u {
                                        bump(best, ku + 1);
                                    }
                                } else {
                                    bump(best, ku);
                                }
                            }
                        } else if self.ule_or_const(k, n, w) {
                            if self.is_nonzero(k) {
                                bump(best, if strict { 2u128.min(max_u) } else { 1 });
                            } else if strict {
                                bump(best, 1);
                            } else {
                                bump(best, 0);
                            }
                        }
                    }
                }
            }
        };
        // Walk all ule/ult targets reachable from x (1-hop + eq aliases)
        let mut x_cands = vec![x];
        if let Some(al) = self.eqs.get(x) {
            x_cands.extend(al.iter());
        }
        for xc in x_cands {
            if let Some(us) = self.ule_out.get(xc) {
                for m in us {
                    scan_sub(m, false, &mut best);
                }
            }
            if let Some(us) = self.ult_out.get(xc) {
                for m in us {
                    scan_sub(m, true, &mut best);
                }
            }
        }
        best
    }

    // Each candidate is equal to the argument in this proof context.
    fn aliases<'a>(&'a self, x: &'a Ix) -> impl Iterator<Item = &'a Ix> {
        std::iter::once(x).chain(self.eqs.get(x).into_iter().flatten())
    }

    // Prove start + need <= end over mathematical unsigned integers. A
    // lower bound on the BITVECTOR end - start only carries this meaning
    // once we independently know that the subtraction does not wrap.
    fn gap(&self, start: &Ix, end: &Ix, need: u128) -> bool {
        let w = start.width();
        if w != end.width() || ix_signed(start) || ix_signed(end) || need > bv_mask(w) {
            return false;
        }
        if need == 0 {
            return self.ule_reachable(start, end);
        }
        if need == 1 && self.ult_reachable(start, end) {
            return true;
        }
        // The SIMD loop form checks n >= k and i <= n - k. Without
        // the first guard the subtracted limit might itself have wrapped.
        if self.ule_out.get(start).is_some_and(|limits| {
            limits.iter().any(|limit| {
                let Some((n, k @ Ix::Lit(v, _))) = operands(limit, IxBinOp::Sub) else {
                    return false;
                };
                n == end && bv_unsigned(*v, w) >= need && self.ule_reachable(k, n)
            })
        }) {
            return true;
        }
        if !self.ule_reachable(start, end) {
            return false;
        }
        let diff = Ix::BinOp(
            IxBinOp::Sub,
            Box::new(end.clone()),
            Box::new(start.clone()),
            w,
        );
        if need == 1
            && (self.is_nonzero(&diff)
                || self
                    .fact_set
                    .contains(&Ip::Cmp(IxCmpOp::Ne, start.clone(), end.clone(), false)))
        {
            return true;
        }
        // A vector tail often excludes 0, 1, ..., need-1 explicitly.
        if need <= 8
            && self.aliases(&diff).any(|x| {
                (0..need).all(|k| {
                    self.fact_set.contains(&Ip::Cmp(
                        IxCmpOp::Ne,
                        x.clone(),
                        Ix::Lit(k as i128, w),
                        false,
                    ))
                })
            })
        {
            return true;
        }
        self.ule_out.keys().any(|k| match k {
            Ix::Lit(v, kw) if *kw == w => {
                let lower = bv_unsigned(*v, w);
                (lower >= need && self.ule_reachable(k, &diff))
                    || (lower == need - 1 && self.ult_reachable(k, &diff))
            }
            _ => false,
        })
    }

    // A gap established up to an intermediate end remains valid when
    // widening the slice. Do not feed derived facts back into the index.
    fn room(&self, start: &Ix, end: &Ix, need: u128) -> bool {
        // A decoded prefix of known length consumes part of a proven
        // gap. Check the whole span before advancing the start, so that
        // neither the addition nor the remaining length can wrap.
        if let Some((base, Ix::Lit(step, w))) = operands(start, IxBinOp::Add) {
            if *w == start.width()
                && *w == end.width()
                && need
                    .checked_add(bv_unsigned(*step, *w))
                    .is_some_and(|span| self.gap(base, end, span))
            {
                return true;
            }
        }
        self.gap(start, end, need)
            || self.ule_out.get(start).is_some_and(|ends| {
                ends.iter()
                    .any(|e| e != end && self.ule_reachable(e, end) && self.gap(start, e, need))
            })
    }

    fn can_advance(&self, x: &Ix, by: u128) -> bool {
        self.ule_out
            .get(x)
            .is_some_and(|ends| ends.iter().any(|end| self.gap(x, end, by)))
            || self.aliases(x).any(|e| {
                if let Some((n, k)) = operands(e, IxBinOp::Sub) {
                    return self.ule_reachable(k, n) && by == 1 && self.is_nonzero(k);
                }
                false
            })
    }

    // Bound the offset of an unrolled load such as off + i * 4.
    fn offset_bound(&self, x: &Ix) -> Option<u128> {
        if let Ix::Lit(v, w) = x {
            return Some(bv_unsigned(*v, *w));
        }
        let (index, stride) = operands(x, IxBinOp::Mul)?;
        let Ix::Lit(k, w) = stride else { return None };
        self.ult_out
            .get(index)?
            .iter()
            .filter_map(|limit| {
                let Ix::Lit(v, _) = limit else { return None };
                bv_unsigned(*v, *w)
                    .checked_sub(1)?
                    .checked_mul(bv_unsigned(*k, *w))
            })
            .min()
    }

    fn unsigned_bound(&self, a: &Ix, b: &Ix, strict: bool, depth: usize) -> bool {
        if a.width() != b.width() || ix_signed(a) || ix_signed(b) || depth > 5 {
            return false;
        }
        let prove = |x: &Ix, y: &Ix, lt: bool| {
            let op = if lt { IxCmpOp::Lt } else { IxCmpOp::Le };
            self.is_implied(&Ip::Cmp(op, x.clone(), y.clone(), false), depth + 1)
        };
        for lhs in self.aliases(a) {
            if let Some((end, off)) = operands(lhs, IxBinOp::Sub) {
                // A sub-slice can be widened at either end.
                for rhs in self.aliases(b) {
                    if let Some((n, start)) = operands(rhs, IxBinOp::Sub) {
                        if (self.ule_reachable(start, off) || matches!(start, Ix::Lit(0, _)))
                            && prove(end, n, strict)
                            && prove(off, end, false)
                        {
                            return true;
                        }
                    }
                }
                if self.ule_reachable(end, b)
                    && (!strict || self.is_nonzero(off) || self.ult_reachable(end, b))
                    && (self.ule_reachable(off, end)
                        || (matches!(off, Ix::Lit(1, _)) && self.is_nonzero(end)))
                {
                    return true;
                }
            }
            let (start, inc) = if let Some((x, y)) = operands(lhs, IxBinOp::Add) {
                // Loop over a bounded prefix: start <= n - len, len <= n,
                // i < len imply start + i < n.
                if self.ule_out.get(x).is_some_and(|limits| {
                    limits.iter().any(|limit| {
                        let Some((n, len)) = operands(limit, IxBinOp::Sub) else {
                            return false;
                        };
                        self.ule_reachable(n, b)
                            && self.ule_reachable(len, n)
                            && self.ult_reachable(y, len)
                    })
                }) {
                    return true;
                }
                if let Some((delta, Ix::Lit(1, _))) = operands(y, IxBinOp::LShr) {
                    // Binary search: lo + ((hi - lo) >> 1) < hi.
                    if let Some((hi, lo)) = operands(delta, IxBinOp::Sub) {
                        if x == lo && self.ult_reachable(lo, hi) && self.ule_reachable(hi, b) {
                            return true;
                        }
                    }
                }
                let Some(k) = self.offset_bound(y) else {
                    continue;
                };
                if k == 1 && !strict && prove(x, b, true) {
                    return true;
                }
                (x, k)
            } else {
                (lhs, 0)
            };
            let Some(need) = inc.checked_add(u128::from(strict)) else {
                continue;
            };
            for rhs in self.aliases(b) {
                if let Some((n, k)) = operands(rhs, IxBinOp::Sub) {
                    if let Ix::Lit(v, w) = k {
                        if need
                            .checked_add(bv_unsigned(*v, *w))
                            .is_some_and(|d| self.room(start, n, d))
                        {
                            return true;
                        }
                    }
                    if let Ix::Lit(v, w) = lhs {
                        let len = bv_unsigned(*v, *w);
                        if len
                            .checked_add(u128::from(strict))
                            .is_some_and(|d| self.room(k, n, d))
                        {
                            return true;
                        }
                    }
                }
                if let Some((x, Ix::Lit(v, w))) = operands(rhs, IxBinOp::Add) {
                    // Monotonicity requires room for the *right* addition.
                    let step = bv_unsigned(*v, *w);
                    if need <= step && self.ule_reachable(start, x) && self.can_advance(x, step) {
                        return true;
                    }
                }
                if need > 0 && self.room(start, rhs, need) {
                    return true;
                }
            }
        }
        false
    }

    fn is_implied(&self, goal: &Ip, depth: usize) -> bool {
        if self.dbm.is_unsat() {
            return true;
        }
        if depth > 6 {
            return false;
        }
        if eval_const_ip(goal) == Some(true) || self.fact_set.contains(goal) {
            return true;
        }
        if self.dbm.is_implied(goal, depth) {
            return true;
        }
        match goal {
            Ip::And(ps) => ps.iter().all(|p| self.is_implied(p, depth + 1)),
            Ip::Or(ps) => ps.iter().any(|p| self.is_implied(p, depth + 1)),
            Ip::Cmp(IxCmpOp::Eq, a, b, _) => a == b || self.eqs.get(a).map_or(false, |v| v.contains(b)),
            Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                let a_norm = strip_zero_arith(a);
                let b_norm = strip_zero_arith(b);
                if a_norm != a || b_norm != b {
                    if self.is_implied(
                        &Ip::Cmp(IxCmpOp::Le, a_norm.clone(), b_norm.clone(), false),
                        depth + 1,
                    ) {
                        return true;
                    }
                }
                let cw = a.width().max(b.width());
                if widens_signed(a, cw) || widens_signed(b, cw) {
                    return false;
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    return true;
                }
                if self.ule_reachable(a, b) {
                    return true;
                }
                let mut a_cands = vec![a];
                if let Some(al) = self.eqs.get(a) {
                    a_cands.extend(al.iter());
                }
                if a.width() == cw && b.width() == cw && !ix_signed(a) && !ix_signed(b) {
                    if let Some((bv, _)) = eval_const_ix(b) {
                        if self.const_ub(a, 0) <= (bv & bv_mask(cw)) {
                            return true;
                        }
                    }
                    if let Some((av, _)) = eval_const_ix(a) {
                        if self.const_ule(av & bv_mask(cw), b, cw) {
                            return true;
                        }
                    }
                    // Bounded-step addition (following `=` aliases):
                    // `(+ x d) <=u b` when `const_ub(d) <= slack(x, b)`
                    for &ac in &a_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, wa) = ac {
                            if *wa == cw
                                && x.width() == cw
                                && y.width() == cw
                                && !ix_signed(ac)
                            {
                                for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())] {
                                    let du = self.const_ub(delta, 0);
                                    if let Some(sl) = self.const_slack(base, b, cw) {
                                        if du <= sl {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // `(+ x d) <=u (- n k2)` / `a <=u (- n k2)` / `k <=u (- n x)`
                    if let Ix::BinOp(IxBinOp::Sub, n, k2, wb) = b {
                        if *wb == cw && n.width() == cw && k2.width() == cw && !ix_signed(n) && !ix_signed(k2) {
                            if let Some((k2v, _)) = eval_const_ix(k2) {
                                let k2u = k2v & bv_mask(cw);
                                if let Some(sl) = self.const_slack(a, n, cw) {
                                    if k2u <= sl {
                                        return true;
                                    }
                                }
                                for &ac in &a_cands {
                                    if let Ix::BinOp(IxBinOp::Add, x, y, wa) = ac {
                                        if *wa == cw
                                            && x.width() == cw
                                            && y.width() == cw
                                            && !ix_signed(ac)
                                        {
                                            for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())] {
                                                let du = self.const_ub(delta, 0);
                                                if let Some(need) = du.checked_add(k2u) {
                                                    if need <= bv_mask(cw) {
                                                        if let Some(sl) = self.const_slack(base, n, cw) {
                                                            if need <= sl {
                                                                return true;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some((av, _)) = eval_const_ix(a) {
                                if let Some(sl) = self.const_slack(k2, n, cw) {
                                    if (av & bv_mask(cw)) <= sl {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                    // Monotone non-overflowing addition on RHS: `a <=u x` /\ `no-ovf(+u, x, y)` => `a <=u (+ x y)`
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for &bc in &b_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, wb) = bc {
                            if *wb == cw
                                && x.width() == cw
                                && y.width() == cw
                                && !ix_signed(bc)
                                && (self.ule_reachable(a, x) || self.ule_reachable(a, y))
                                && self.is_implied(
                                    &Ip::NoOvf(
                                        NoOvfOp::Add,
                                        x.as_ref().clone(),
                                        y.as_ref().clone(),
                                        cw,
                                        false,
                                    ),
                                    depth + 1,
                                )
                            {
                                return true;
                            }
                        }
                    }
                }
                // `a < b` implies `a + 1 <= b` (unsigned)
                // and `x <= b /\ y <= (b - x)` implies `x + y <= b` (unsigned, no wrap)
                for &ac in &a_cands {
                    if let Ix::BinOp(IxBinOp::Add, x, y, w) = ac {
                        if b.width() == *w
                            && x.width() == *w
                            && y.width() == *w
                            && !ix_signed(ac)
                            && !ix_signed(b)
                        {
                            if let Some((1, _)) = eval_const_ix(y) {
                                if self.ult_reachable(x, b) {
                                    return true;
                                }
                            }
                            if let Some((1, _)) = eval_const_ix(x) {
                                if self.ult_reachable(y, b) {
                                    return true;
                                }
                            }
                            let sub_bx = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), x.clone(), *w);
                            if self.ule_reachable(x, b) && self.ule_reachable(y, &sub_bx) {
                                return true;
                            }
                            let sub_by = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), y.clone(), *w);
                            if self.ule_reachable(y, b) && self.ule_reachable(x, &sub_by) {
                                return true;
                            }
                        }
                    }
                }
                // Reverse-step subtraction: (- x y) <=u b when y <=u x and x <=u b (same width, unsigned)
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    for cand in &cands {
                        if let Ix::BinOp(IxBinOp::Sub, x, y, w) = cand {
                            if b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                                && self.ule_or_const(y, x, *w)
                                && self.ule_reachable(x, b)
                            {
                                return true;
                            }
                        }
                        // `(bitand x m) <= m` and `(bitand x m) <= x`
                        if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = cand {
                            if b.width() == *w
                                && l.width() == *w
                                && r.width() == *w
                                && !ix_signed(cand)
                                && (self.ule_reachable(l, b) || self.ule_reachable(r, b))
                            {
                                return true;
                            }
                        }
                    }
                    // Monotone subtraction: (- end s) <=u (- n s) when s <=u end <=u n (same width, unsigned)
                    if let Ix::BinOp(IxBinOp::Sub, n, s, wb) = b {
                        if n.width() == *wb && s.width() == *wb && !ix_signed(n) && !ix_signed(s) {
                            for cand in &cands {
                                if let Ix::BinOp(IxBinOp::Sub, end, s2, w2) = cand {
                                    if *w2 == *wb
                                        && end.width() == *wb
                                        && s2.width() == *wb
                                        && !ix_signed(end)
                                        && !ix_signed(s2)
                                        && (s2 == s
                                            || self
                                                .eqs
                                                .get(s.as_ref())
                                                .map_or(false, |v| v.contains(s2.as_ref())))
                                        && self.ule_reachable(s, end)
                                        && self.ule_reachable(end, n)
                                    {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                // `(bitand x m) <= m` and `(bitand x m) <= x`
                if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = a {
                    if b.width() == *w
                        && l.width() == *w
                        && r.width() == *w
                        && !ix_signed(a)
                        && !ix_signed(b)
                        && (self.ule_reachable(l, b) || self.ule_reachable(r, b))
                    {
                        return true;
                    }
                }
                // Branch choices for `<=u`
                if depth < 2 {
                    if let Some(pairs) = self.branch_choices.get(a) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, t.clone(), b.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, f_ix.clone(), b.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                    if let Some(pairs) = self.branch_choices.get(b) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, a.clone(), t.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, a.clone(), f_ix.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                self.unsigned_bound(a, b, false, depth)
            }
            Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                self.is_implied(&Ip::Cmp(IxCmpOp::Le, b.clone(), a.clone(), false), depth + 1)
            }
            Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                let cw = a.width().max(b.width());
                if widens_signed(a, cw) || widens_signed(b, cw) {
                    return false;
                }
                if self.ult_reachable(a, b) {
                    return true;
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    if !ix_signed(b) && self.is_nonzero(b) {
                        return true;
                    }
                }
                if a.width() == cw && b.width() == cw && !ix_signed(a) && !ix_signed(b) {
                    let max_u = bv_mask(cw);
                    if let Some((bv, _)) = eval_const_ix(b) {
                        let bu = bv & max_u;
                        if bu > 0 && self.const_ub(a, 0) < bu {
                            return true;
                        }
                    }
                    if let Some((av, _)) = eval_const_ix(a) {
                        let au = av & max_u;
                        if au < max_u && self.const_ule(au + 1, b, cw) {
                            return true;
                        }
                    }
                    if let Some((x, k)) = match_add_const(a, cw) {
                        if k < max_u {
                            if let Some(sl) = self.const_slack(x, b, cw) {
                                if k + 1 <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                    if let Ix::BinOp(IxBinOp::Sub, n, k2, wb) = b {
                        if *wb == cw && n.width() == cw && k2.width() == cw && !ix_signed(n) && !ix_signed(k2) {
                            if let Some((k2v, _)) = eval_const_ix(k2) {
                                let k2u = k2v & max_u;
                                if k2u < max_u {
                                    if let Some(sl) = self.const_slack(a, n, cw) {
                                        if k2u + 1 <= sl {
                                            return true;
                                        }
                                    }
                                }
                                if let Some((x, k1u)) = match_add_const(a, cw) {
                                    if let Some(need) = k1u.checked_add(k2u).and_then(|s| s.checked_add(1)) {
                                        if need <= max_u {
                                            if let Some(sl) = self.const_slack(x, n, cw) {
                                                if need <= sl {
                                                    return true;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some((av, _)) = eval_const_ix(a) {
                                let au = av & max_u;
                                if au < max_u {
                                    if let Some(sl) = self.const_slack(k2, n, cw) {
                                        if au + 1 <= sl {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // `x <= b /\ y < (b - x)` implies `x + y < b` (unsigned, exact modular identity!)
                if let Ix::BinOp(IxBinOp::Add, x, y, w) = a {
                    if b.width() == *w
                        && x.width() == *w
                        && y.width() == *w
                        && !ix_signed(a)
                        && !ix_signed(b)
                    {
                        let sub_bx = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), x.clone(), *w);
                        if self.ule_reachable(x, b) && self.ult_reachable(y, &sub_bx) {
                            return true;
                        }
                        let sub_by = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), y.clone(), *w);
                        if self.ule_reachable(y, b) && self.ult_reachable(x, &sub_by) {
                            return true;
                        }
                    }
                }
                // Non-wrapping positive step on RHS: `a <u (+ a d)` when `d != 0` and
                //   - `d == 1` with any strict upper bound `a <u u` (so `a < MAX`), or
                //   - `a <=u n` and `d <=u (- n a)` for some `n` (so `a + d <= n <= MAX`).
                if !ix_signed(a) && !ix_signed(b) {
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for &bc in &b_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, w) = bc {
                            if a.width() != *w
                                || x.width() != *w
                                || y.width() != *w
                                || ix_signed(bc)
                            {
                                continue;
                            }
                            let eq_a = |t: &Ix| {
                                t == a || self.eqs.get(a).map_or(false, |v| v.contains(t))
                            };
                            for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())]
                            {
                                if !eq_a(base) || !self.is_nonzero(delta) {
                                    continue;
                                }
                                if let Some((dv, _)) = eval_const_ix(delta) {
                                    let has_same_w_ult = |src: &Ix| {
                                        self.ult_out.get(src).map_or(false, |v| {
                                            v.iter().any(|u| u.width() == *w && !ix_signed(u))
                                        })
                                    };
                                    if (dv & bv_mask(*w)) == 1
                                        && (has_same_w_ult(a) || has_same_w_ult(base))
                                    {
                                        return true;
                                    }
                                }
                                let mut upper_n: Vec<&Ix> = Vec::new();
                                for src in [a, base] {
                                    if let Some(us) = self.ule_out.get(src) {
                                        upper_n.extend(us.iter());
                                    }
                                    if let Some(us) = self.ult_out.get(src) {
                                        upper_n.extend(us.iter());
                                    }
                                }
                                for u in upper_n {
                                    if u.width() == *w && !ix_signed(u) {
                                        let sub_ub = Ix::BinOp(
                                            IxBinOp::Sub,
                                            Box::new(u.clone()),
                                            Box::new(base.clone()),
                                            *w,
                                        );
                                        let sub_ua = Ix::BinOp(
                                            IxBinOp::Sub,
                                            Box::new(u.clone()),
                                            Box::new(a.clone()),
                                            *w,
                                        );
                                        if self.ule_reachable(delta, &sub_ub)
                                            || self.ule_reachable(delta, &sub_ua)
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Reverse-step subtraction: (- x y) <u b when y <=u x <=u b and y != 0
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for cand in &cands {
                        if let Ix::BinOp(IxBinOp::Sub, x, y, w) = cand {
                            if b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                                && self.ule_or_const(y, x, *w)
                                && self.ule_reachable(x, b)
                                && self.is_nonzero(y)
                            {
                                return true;
                            }
                            // Antitone/monotone subtraction (key for `#:decreases (- limit i)`):
                            //   (- n y) <u (- n x)  when x <u y <=u n
                            //   (- n1 y) <u (- n2 y) when y <=u n1 <u n2
                            if depth < 2
                                && b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                            {
                                for bcand in &b_cands {
                                    if let Ix::BinOp(IxBinOp::Sub, bx, by, bw) = bcand {
                                        if *bw != *w
                                            || bx.width() != *w
                                            || by.width() != *w
                                            || ix_signed(bcand)
                                        {
                                            continue;
                                        }
                                        let same_hi = x == bx
                                            || self
                                                .eqs
                                                .get(x.as_ref())
                                                .map_or(false, |v| v.contains(bx.as_ref()));
                                        if same_hi
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Lt, (**by).clone(), (**y).clone(), false),
                                                depth + 1,
                                            )
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Le, (**y).clone(), (**x).clone(), false),
                                                depth + 1,
                                            )
                                        {
                                            return true;
                                        }
                                        let same_lo = y == by
                                            || self
                                                .eqs
                                                .get(y.as_ref())
                                                .map_or(false, |v| v.contains(by.as_ref()));
                                        if same_lo
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Le, (**y).clone(), (**x).clone(), false),
                                                depth + 1,
                                            )
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Lt, (**x).clone(), (**bx).clone(), false),
                                                depth + 1,
                                            )
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Bitmask bound: (bitand l r) < b if l < b, r < b, or mask = b - 1 with b != 0
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    for cand in cands {
                        if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = cand {
                            if b.width() != *w
                                || l.width() != *w
                                || r.width() != *w
                                || ix_signed(cand)
                            {
                                continue;
                            }
                            if self.ult_reachable(l, b) || self.ult_reachable(r, b) {
                                return true;
                            }
                            let is_b_minus_1 = |m: &Ix| {
                                let check = |mc: &Ix| match mc {
                                    Ix::BinOp(IxBinOp::Sub, n, k, sw) if *sw == *w => {
                                        eval_const_ix(k)
                                            .map_or(false, |(kv, _)| (kv & bv_mask(*w)) == 1)
                                            && (n.as_ref() == b
                                                || self
                                                    .eqs
                                                    .get(b)
                                                    .map_or(false, |v| v.contains(n)))
                                    }
                                    _ => false,
                                };
                                check(m) || self.eqs.get(m).map_or(false, |v| v.iter().any(check))
                            };
                            if (is_b_minus_1(l) || is_b_minus_1(r)) && self.is_nonzero(b) {
                                return true;
                            }
                        }
                    }
                }
                // Branch choices for `<u`
                if depth < 2 {
                    if let Some(pairs) = self.branch_choices.get(a) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, t.clone(), b.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, f_ix.clone(), b.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                    if let Some(pairs) = self.branch_choices.get(b) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, a.clone(), t.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, a.clone(), f_ix.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                self.unsigned_bound(a, b, true, depth)
            }
            Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                self.is_implied(&Ip::Cmp(IxCmpOp::Lt, b.clone(), a.clone(), false), depth + 1)
            }
            Ip::Cmp(IxCmpOp::Ne, a, b, _) => {
                if let Some((0, _)) = eval_const_ix(b) {
                    return !ix_signed(a) && self.is_nonzero(a);
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    return !ix_signed(b) && self.is_nonzero(b);
                }
                false
            }
            Ip::NoOvf(NoOvfOp::Sub, x, y, w, false) => self.ule_or_const(y, x, *w),
            Ip::NoOvf(NoOvfOp::Add, x, y, w, false) => {
                if x.width() != *w || y.width() != *w || ix_signed(x) || ix_signed(y) {
                    return false;
                }
                let max_u = bv_mask(*w);
                if self
                    .const_ub(x, 0)
                    .checked_add(self.const_ub(y, 0))
                    .map_or(false, |s| s <= max_u)
                {
                    return true;
                }
                let yv = eval_const_ix(y).map(|(v, _)| v & max_u);
                let xv = eval_const_ix(x).map(|(v, _)| v & max_u);
                // x < n (at width *w) and y == 1 => x + 1 no-ovf
                if yv == Some(1) {
                    if self
                        .ult_out
                        .get(x)
                        .map_or(false, |s| s.iter().any(|n| n.width() == *w))
                    {
                        return true;
                    }
                }
                if xv == Some(1) {
                    if self
                        .ult_out
                        .get(y)
                        .map_or(false, |s| s.iter().any(|n| n.width() == *w))
                    {
                        return true;
                    }
                }
                // x <= n /\ (y <= (n - x) \/ const y <= slack(x, n)) => no-ovf(+u, x, y)
                if let Some(ubs) = self.ule_out.get(x) {
                    for n in ubs {
                        if n.width() != *w {
                            continue;
                        }
                        let sub_nx =
                            Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(x.clone()), *w);
                        if self.ule_reachable(y, &sub_nx) {
                            return true;
                        }
                        if let Some(yu) = yv {
                            if let Some(sl) = self.const_slack(x, n, *w) {
                                if yu <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                }
                if let Some(ubs) = self.ule_out.get(y) {
                    for n in ubs {
                        if n.width() != *w {
                            continue;
                        }
                        let sub_ny =
                            Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(y.clone()), *w);
                        if self.ule_reachable(x, &sub_ny) {
                            return true;
                        }
                        if let Some(xu) = xv {
                            if let Some(sl) = self.const_slack(y, n, *w) {
                                if xu <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }
}

enum Tier1Result {
    Proven,
    Refuted,
    Inconclusive,
}

fn facts_contradictory(flat: &[Ip]) -> bool {
    let mut fset: HashSet<&Ip> = HashSet::with_capacity(flat.len());
    for f in flat {
        if eval_const_ip(f) == Some(false) {
            return true;
        }
        fset.insert(f);
    }
    for f in flat {
        if let Ip::Not(inner) = f {
            if fset.contains(inner.as_ref()) {
                return true;
            }
        }
    }
    false
}

fn tier1_check_flat(flat: &[Ip], goal: &Ip) -> Tier1Result {
    if facts_contradictory(flat) {
        return Tier1Result::Proven;
    }
    let idx = FactIndex::build(flat);
    if idx.is_implied(goal, 0) {
        return Tier1Result::Proven;
    }
    if flat.is_empty() && eval_const_ip(goal) == Some(false) {
        return Tier1Result::Refuted;
    }
    Tier1Result::Inconclusive
}

pub fn tier1_filter_proven(facts: &[Ip], goals: &[Ip]) -> Vec<bool> {
    if goals.is_empty() {
        return Vec::new();
    }
    let flat = flatten_facts(facts);
    if facts_contradictory(&flat) {
        return vec![true; goals.len()];
    }
    let idx = FactIndex::build(&flat);
    goals.iter().map(|g| idx.is_implied(g, 0)).collect()
}

fn tier1_check(obl: &Obligation) -> Tier1Result {
    let flat = flatten_facts(&obl.facts);
    if facts_contradictory(&flat) {
        return Tier1Result::Proven;
    }
    if flat.len() > 24 {
        let sliced = slice_relevant_facts_flat(&flat, &obl.goal);
        if sliced.len() < flat.len() {
            let res = tier1_check_flat(&sliced, &obl.goal);
            if matches!(res, Tier1Result::Proven) {
                return res;
            }
        }
    }
    tier1_check_flat(&flat, &obl.goal)
}

// ============================================================================
// Cone-of-Influence (COI) Fact Slicing & Alpha-Canonical Cache Key
// ============================================================================

fn slice_relevant_facts_flat(flat: &[Ip], goal: &Ip) -> Vec<Ip> {
    let mut relevant_vars = HashSet::new();
    goal.collect_vars(&mut relevant_vars);
    let fact_vars: Vec<HashSet<String>> = flat
        .iter()
        .map(|f| {
            let mut s = HashSet::new();
            f.collect_vars(&mut s);
            s
        })
        .collect();
    let mut kept = vec![false; flat.len()];
    loop {
        let mut changed = false;
        for (i, fvs) in fact_vars.iter().enumerate() {
            if kept[i] {
                continue;
            }
            if fvs.is_empty() || fvs.iter().any(|v| relevant_vars.contains(v)) {
                kept[i] = true;
                for v in fvs {
                    if relevant_vars.insert(v.clone()) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    flat.iter()
        .enumerate()
        .filter(|(i, _)| kept[*i])
        .map(|(_, f)| f.clone())
        .collect()
}

fn format_refutation_facts(obl: &Obligation) -> String {
    let flat = flatten_facts(&obl.facts);
    if flat.is_empty() {
        return "(none)".to_string();
    }
    let rel = slice_relevant_facts_flat(&flat, &obl.goal);
    if rel.is_empty() {
        return format!(
            "(none relevant to goal; {} unrelated fact(s) in scope)",
            flat.len()
        );
    }
    let limit = 8usize;
    let shown = &rel[..rel.len().min(limit)];
    let base = shown
        .iter()
        .map(|f| f.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if rel.len() > limit {
        format!("{}, ... (+{} more)", base, rel.len() - limit)
    } else {
        base
    }
}

fn parse_ce_unsigned(ce: &str) -> HashMap<String, u128> {
    let mut map = HashMap::new();
    for part in ce.split(',') {
        let p = part.trim();
        if let Some((lhs, rhs)) = p.split_once("->") {
            let name = lhs.trim().trim_matches('|');
            let val_s = rhs.trim();
            let parsed = if let Some(hex) = val_s.strip_prefix("#x") {
                u128::from_str_radix(hex.trim(), 16).ok()
            } else if let Some(bin) = val_s.strip_prefix("#b") {
                u128::from_str_radix(bin.trim(), 2).ok()
            } else {
                val_s.parse::<u128>().ok()
            };
            if let Some(u) = parsed {
                map.insert(name.to_string(), u);
            }
        } else if let Some((lhs, rhs)) = p.split_once('=') {
            let name = lhs.trim().trim_matches('|');
            let parsed = if let Some(idx) = rhs.find("#x") {
                let hex_tail: String = rhs[idx + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                u128::from_str_radix(&hex_tail, 16).ok()
            } else {
                rhs.trim().parse::<u128>().ok()
            };
            if let Some(u) = parsed {
                map.insert(name.to_string(), u);
            }
        }
    }
    map
}

fn format_refutation_hint(obl: &Obligation, ce: &str) -> Option<String> {
    if obl.reason.contains("is compiled with #:target") {
        return None;
    }
    let flat = flatten_facts(&obl.facts);
    let rel = slice_relevant_facts_flat(&flat, &obl.goal);
    let ce_u = parse_ce_unsigned(ce);

    // Check for unsigned addition wrap in COI facts
    for f in &rel {
        let add_ix = match f {
            Ip::Cmp(IxCmpOp::Lt | IxCmpOp::Le, lhs, _, false) => Some(lhs),
            Ip::Cmp(IxCmpOp::Gt | IxCmpOp::Ge, _, rhs, false) => Some(rhs),
            _ => None,
        };
        if let Some(Ix::BinOp(IxBinOp::Add, l, r, _)) = add_ix {
            if let (Ix::Var(x, w, false), Ix::Lit(k, _)) = (l.as_ref(), r.as_ref()) {
                if let Some(&xu) = ce_u.get(x) {
                    let ku = bv_unsigned(*k, *w);
                    if xu.saturating_add(ku) > bv_mask(*w) {
                        return Some(format!(
                            "unsigned addition `(+ {} {})` wraps modulo 2^{}; write `(and (>= n {}) (<= {} (- n {})))` instead of `(<= (+ {} {}) n)`",
                            x, k, w, k, x, k, x, k
                        ));
                    }
                }
            }
        }
    }

    // Check for ctz/clz zero-input guard
    for f in &rel {
        if let Ip::Or(ps) = f {
            if ps.len() == 2 {
                if let (
                    Ip::Cmp(IxCmpOp::Eq, Ix::Var(x, _, _), Ix::Lit(0, _), _),
                    Ip::Cmp(IxCmpOp::Lt, _, _, _),
                ) = (&ps[0], &ps[1])
                {
                    if ce_u.get(x) == Some(&0) {
                        return Some(format!(
                            "guard with `(if (!= {} 0) ...)` before indexing with `ctz`/`clz`",
                            x
                        ));
                    }
                }
            }
        }
    }

    // Check for unconstrained fresh `expr_N` variable in goal
    let mut goal_vars = HashSet::new();
    obl.goal.collect_vars(&mut goal_vars);
    let mut rel_vars = HashSet::new();
    for f in &rel {
        f.collect_vars(&mut rel_vars);
    }
    for v in &goal_vars {
        if v.strip_prefix("expr_")
            .map_or(false, |d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            && !rel_vars.contains(v)
        {
            return Some(
                "an index subexpression is opaque to the solver; bind it with `let` and guard it with `if`, or add `#:ensures` to the callee"
                    .to_string(),
            );
        }
    }

    if obl.reason.contains("loop invariant holds on entry") {
        return Some(
            "ensure the initial loop values satisfy `#:invariant` (check `#:requires` or an enclosing `if` guard)"
                .to_string(),
        );
    }
    if obl.reason.contains("loop invariant preserved by recur") {
        return Some(
            "strengthen `#:invariant` to carry the bounds needed after `recur`, or guard the `recur` branch"
                .to_string(),
        );
    }
    if obl.reason.contains("loop termination measure (#:decreases)") {
        return Some(
            "ensure the `#:decreases` measure strictly decreases on every `recur` (and stays non-negative for signed measures), or strengthen `#:invariant` / branch guards"
                .to_string(),
        );
    }
    if obl.reason.contains("struct invariant (#:invariant)") {
        return Some(
            "ensure all fields satisfy the struct's `#:invariant` on construction and before using the struct, crossing a branch/loop, or exiting the `Mut` borrow"
                .to_string(),
        );
    }
    if let Ip::NoOvf(op, _, _, _, signed) = &obl.goal {
        let msg = match op {
            NoOvfOp::Sub => {
                if *signed {
                    "guard signed subtraction bounds, or use wrapping `-` if wrap is intended"
                } else {
                    "prove `lhs >= rhs` before `-!`, or use wrapping `-` if wrap is intended"
                }
            }
            NoOvfOp::Add => {
                if *signed {
                    "bound both operands to prevent signed overflow, or use wrapping `+`"
                } else {
                    "prove `rhs <= (- n lhs)` (or an upper bound) before `+!`, or use wrapping `+`"
                }
            }
            NoOvfOp::Mul => "add upper bounds on operands before `*!`, or use wrapping `*`",
        };
        return Some(msg.to_string());
    }
    if obl.reason.contains("divisor must not be zero") || obl.reason.contains("MIN / -1") {
        return Some(
            "guard with `(if (!= divisor 0) ...)` (and check for `INT_MIN / -1` on signed division) or add to `#:requires`"
                .to_string(),
        );
    }
    if obl.reason.contains("shift amount") {
        return Some(
            "mask the shift amount with `(bitand k (- width 1))`, guard with `(if (< k width) ...)`, or add to `#:requires`"
                .to_string(),
        );
    }
    if obl.reason.contains("offset must satisfy")
        || obl.reason.contains("range must satisfy")
        || obl.reason.contains("requires buffer length")
        || obl.reason.contains("requires slice length")
    {
        return Some(
            "guard with `(if (and (<= off n) (>= (- n off) k)) ...)` (avoid `(<= (+ off k) n)`, which can wrap)"
                .to_string(),
        );
    }
    if obl.reason.contains("postcondition (#:ensures)") {
        return Some(
            "add the missing branch guard or intermediate `(assert ...)` before returning"
                .to_string(),
        );
    }
    Some(format!(
        "guard with `(if {} ...)`, strengthen `#:requires` / `#:invariant`, or add `#:ensures` to a callee",
        obl.goal
    ))
}

fn canonicalize_obligation(facts: &[Ip], goal: &Ip) -> (Vec<Ip>, Ip) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut next_id = 0usize;
    fn canon_ix(ix: &Ix, map: &mut HashMap<String, String>, next_id: &mut usize) -> Ix {
        match ix {
            Ix::Var(n, w, s) => {
                let cn = map.entry(ix_var_key(n)).or_insert_with(|| {
                    let id = *next_id;
                    *next_id += 1;
                    format!("v{}", id)
                });
                Ix::Var(cn.clone(), *w, *s)
            }
            Ix::Field(f) => {
                let key = ix_field_key(f);
                let cn = map.entry(key).or_insert_with(|| {
                    let id = *next_id;
                    *next_id += 1;
                    format!("v{}", id)
                });
                Ix::Var(cn.clone(), f.width, f.signed)
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(canon_ix(l, map, next_id)),
                Box::new(canon_ix(r, map, next_id)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(canon_ix(a, map, next_id)), *w),
            Ix::Cast(op, a, fw, tw) => {
                Ix::Cast(*op, Box::new(canon_ix(a, map, next_id)), *fw, *tw)
            }
            _ => ix.clone(),
        }
    }
    fn canon_ip(ip: &Ip, map: &mut HashMap<String, String>, next_id: &mut usize) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                canon_ix(l, map, next_id),
                canon_ix(r, map, next_id),
                *s,
            ),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| canon_ip(p, map, next_id)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| canon_ip(p, map, next_id)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(canon_ip(p, map, next_id))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                canon_ix(l, map, next_id),
                canon_ix(r, map, next_id),
                *w,
                *s,
            ),
        }
    }
    let cg = canon_ip(goal, &mut map, &mut next_id);
    let mut cfs: Vec<Ip> = facts.iter().map(|f| canon_ip(f, &mut map, &mut next_id)).collect();
    // Deduplicate canonical facts preserving order
    let mut seen = HashSet::new();
    cfs.retain(|f| seen.insert(f.clone()));
    (cfs, cg)
}

fn resolve_proof_cache_dir(cache_path: Option<&Path>) -> Option<PathBuf> {
    // Explicit `None` (e.g. `--no-cache` or tests) ALWAYS disables the disk proof cache.
    let p = cache_path?;
    if p.is_file() || p.extension().is_some_and(|e| e == "rkt") {
        let dir = p.parent().unwrap_or_else(|| Path::new("."));
        Some(dir.join(".bedrock-proof-cache"))
    } else {
        Some(p.to_path_buf())
    }
}

fn proof_cache_file(dir: &Path, key: &str) -> PathBuf {
    dir.join(&key[..2]).join(&key[2..])
}

fn proof_cache_hit(dir: Option<&Path>, key: &str) -> bool {
    dir.map_or(false, |d| proof_cache_file(d, key).is_file())
}

fn proof_cache_store(dir: Option<&Path>, key: &str) {
    let Some(d) = dir else { return };
    let dest = proof_cache_file(d, key);
    if let Some(sub) = dest.parent() {
        if std::fs::create_dir_all(sub).is_ok() {
            let seq = PROOF_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = sub.join(format!(".tmp-{}-{}-{}", std::process::id(), seq, &key[..8]));
            if std::fs::write(&tmp, b"proven\n").is_err() || std::fs::rename(&tmp, &dest).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
}

// ============================================================================
// Batch Discharge (Tier 1 -> Tier 2 -> Parallel In-Process libz3)
// ============================================================================

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ProvenRecord {
    pub canon_key: String,
    pub solver_ver: String,
    pub rlimit: u32,
    pub z3_ms: f64,
    pub fn_name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct ProofStore {
    pub known_keys: HashSet<String>,
    pub newly_proven: Vec<ProvenRecord>,
    pub record_all_canon_keys: bool,
}

/// Solver-independent alpha-canonicalized SHA-256 hash of `(facts, goal)`.
pub fn canonical_obligation_hash(facts: &[Ip], goal: &Ip) -> String {
    let flat = flatten_facts(facts);
    let sliced = slice_relevant_facts_flat(&flat, goal);
    let (cfacts, cgoal) = canonicalize_obligation(&sliced, goal);
    let key_str = format!("bedrockc-canon/v1|{:?}|{:?}", cfacts, cgoal);
    sha256_hex(key_str.as_bytes())
}

/// The solver to name in a report about obligations that were all proven: its version if one of
/// them needed it. Empty if there were none.
pub fn solver_used(proven: &SmtStats) -> Result<String, String> {
    if proven.total == 0 {
        Ok(String::new())
    } else if proven.total == proven.tier1_proven {
        Ok(unused_solver())
    } else {
        z3_version_string()
    }
}

fn unused_solver() -> String {
    format!("{} (in-process)", crate::z3_ffi::SOLVER_NAME)
}

/// True when `solver` is the placeholder reported when Tier 1 proved everything without invoking Z3.
pub fn is_unused_solver(solver: &str) -> bool {
    solver == unused_solver()
}

fn make_proof_key(solver_ver: &str, rlimit: u32, facts: &[Ip], goal: &Ip) -> String {
    let (cfacts, cgoal) = canonicalize_obligation(facts, goal);
    let key_str = format!(
        "bedrockc-proof/v3|{}|{}|{}|{:?}|{:?}",
        COMPILER_ID, solver_ver, rlimit, cfacts, cgoal
    );
    sha256_hex(key_str.as_bytes())
}

pub fn discharge_obligations(
    obls: &mut [Obligation],
    cache_path: Option<&Path>,
    unknown_trap: bool,
    rlimit: u32,
) -> Result<(Vec<AuditEntry>, SmtStats, String), String> {
    discharge_obligations_with_store(obls, cache_path, unknown_trap, rlimit, None)
}

/// The solver's resource limit and whether an unproven obligation becomes a trap.
/// Passing `rlimit == 0` falls back to `BEDROCK_RLIMIT` or the 5,000,000 default;
/// explicit CLI `--unknown=error` / `--rlimit` values are respected verbatim.
pub fn effective_settings(rlimit: u32, unknown_trap: bool) -> (u32, bool) {
    let rlimit = if rlimit == 0 {
        std::env::var("BEDROCK_RLIMIT")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(5_000_000)
    } else {
        rlimit
    };
    (rlimit, unknown_trap)
}

pub fn discharge_obligations_with_store(
    obls: &mut [Obligation],
    cache_path: Option<&Path>,
    unknown_trap: bool,
    rlimit: u32,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<(Vec<AuditEntry>, SmtStats, String), String> {
    let (effective_rlimit, effective_unknown_trap) = effective_settings(rlimit, unknown_trap);

    let mut stats = SmtStats {
        rlimit: effective_rlimit,
        ..Default::default()
    };
    let mut trapped_audits = Vec::new();
    let cache_dir = resolve_proof_cache_dir(cache_path);

    // Lazy solver version: only touch libz3 if at least one obligation escapes Tier 1!
    let mut solver_ver: Option<String> = None;

    enum Plan {
        Deferred,
        Tier1Proven,
        Tier1Refuted,
        CacheHit(String),
        Job(usize),
        DupJob(usize),
    }

    struct Z3Job {
        sliced_facts: Vec<Ip>,
        full_facts: Vec<Ip>,
        goal: Ip,
        full_key: String,
        sliced_key: Option<String>,
        fn_name: String,
        reason: String,
    }

    fn ix_has_nonlinear_mul(ix: &Ix) -> bool {
        match ix {
            Ix::BinOp(IxBinOp::Mul, l, r, _) => {
                (eval_const_ix(l).is_none() && eval_const_ix(r).is_none())
                    || ix_has_nonlinear_mul(l)
                    || ix_has_nonlinear_mul(r)
            }
            Ix::BinOp(_, l, r, _) => ix_has_nonlinear_mul(l) || ix_has_nonlinear_mul(r),
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => ix_has_nonlinear_mul(a),
            _ => false,
        }
    }

    fn ip_has_nonlinear_mul(ip: &Ip) -> bool {
        match ip {
            Ip::Bool(_) => false,
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                ix_has_nonlinear_mul(l) || ix_has_nonlinear_mul(r)
            }
            Ip::And(ps) | Ip::Or(ps) => ps.iter().any(ip_has_nonlinear_mul),
            Ip::Not(p) => ip_has_nonlinear_mul(p),
        }
    }

    fn run_z3_single_goal(
        worker: &mut Z3Worker,
        sliced: &[Ip],
        full_facts: &[Ip],
        goal: &Ip,
    ) -> Result<(Z3Verdict, bool), String> {
        if !ip_has_nonlinear_mul(goal) && sliced.iter().any(ip_has_nonlinear_mul) {
            let lin_facts: Vec<Ip> = sliced
                .iter()
                .filter(|f| !ip_has_nonlinear_mul(f))
                .cloned()
                .collect();
            if let Ok(Z3Verdict::Proven) = worker.check_obligation(&lin_facts, goal) {
                return Ok((Z3Verdict::Proven, true));
            }
        }
        let v = worker.check_obligation(sliced, goal)?;
        if matches!(v, Z3Verdict::Proven) {
            return Ok((v, true));
        }
        if full_facts.len() > sliced.len() {
            if !ip_has_nonlinear_mul(goal) && full_facts.iter().any(ip_has_nonlinear_mul) {
                let lin_full: Vec<Ip> = full_facts
                    .iter()
                    .filter(|f| !ip_has_nonlinear_mul(f))
                    .cloned()
                    .collect();
                if let Ok(Z3Verdict::Proven) = worker.check_obligation(&lin_full, goal) {
                    return Ok((Z3Verdict::Proven, false));
                }
            }
            let vf = worker.check_obligation(full_facts, goal)?;
            return Ok((vf, false));
        }
        Ok((v, false))
    }

    fn run_z3_job(worker: &mut Z3Worker, j: &Z3Job) -> Result<(Z3Verdict, bool), String> {
        // Decompose conjunctive goals (and g1 g2 ...) so each conjunct gets its own tight COI!
        let sub_goals = flatten_facts(std::slice::from_ref(&j.goal));
        if sub_goals.is_empty() {
            return Ok((Z3Verdict::Proven, true));
        }
        if sub_goals.len() == 1 {
            return run_z3_single_goal(worker, &j.sliced_facts, &j.full_facts, &sub_goals[0]);
        }
        let mut all_proved_by_sliced = true;
        for sg in &sub_goals {
            let sub_sliced = slice_relevant_facts_flat(&j.full_facts, sg);
            if matches!(tier1_check_flat(&sub_sliced, sg), Tier1Result::Proven) {
                continue;
            }
            if j.full_facts.len() > sub_sliced.len()
                && matches!(tier1_check_flat(&j.full_facts, sg), Tier1Result::Proven)
            {
                all_proved_by_sliced = false;
                continue;
            }
            let (v, sub_by_sliced) = run_z3_single_goal(worker, &sub_sliced, &j.full_facts, sg)?;
            match v {
                Z3Verdict::Proven => {
                    if !sub_by_sliced {
                        all_proved_by_sliced = false;
                    }
                }
                other => return Ok((other, false)),
            }
        }
        Ok((Z3Verdict::Proven, all_proved_by_sliced))
    }

    let mut plan = Vec::with_capacity(obls.len());
    let mut jobs: Vec<Z3Job> = Vec::new();
    let mut jobs_by_key: HashMap<String, usize> = HashMap::new();
    let mut hit_keys: HashSet<String> = HashSet::new();

    for obl in obls.iter() {
        if obl.deferred {
            plan.push(Plan::Deferred);
            continue;
        }
        match tier1_check(obl) {
            Tier1Result::Proven => plan.push(Plan::Tier1Proven),
            Tier1Result::Refuted => plan.push(Plan::Tier1Refuted),
            Tier1Result::Inconclusive => {
                if solver_ver.is_none() {
                    solver_ver = Some(z3_version_string()?);
                }
                let sv = solver_ver.as_deref().unwrap_or("");
                let full_facts = flatten_facts(&obl.facts);
                let sliced = slice_relevant_facts_flat(&full_facts, &obl.goal);
                let full_key = make_proof_key(sv, effective_rlimit, &full_facts, &obl.goal);
                let sliced_key = if sliced.len() < full_facts.len() {
                    Some(make_proof_key(sv, effective_rlimit, &sliced, &obl.goal))
                } else {
                    None
                };
                let store_hit = |k: &str, ps: &Option<&mut ProofStore>| -> bool {
                    ps.as_ref().map_or(false, |s| s.known_keys.contains(k))
                };
                if let Some(&ji) = jobs_by_key.get(&full_key) {
                    plan.push(Plan::DupJob(ji));
                } else if hit_keys.contains(&full_key)
                    || store_hit(&full_key, &proof_store)
                    || proof_cache_hit(cache_dir.as_deref(), &full_key)
                {
                    hit_keys.insert(full_key.clone());
                    plan.push(Plan::CacheHit(full_key));
                } else if let Some(sk) = sliced_key.as_ref().filter(|sk| {
                    hit_keys.contains(sk.as_str())
                        || store_hit(sk.as_str(), &proof_store)
                        || proof_cache_hit(cache_dir.as_deref(), sk.as_str())
                }) {
                    hit_keys.insert(sk.clone());
                    hit_keys.insert(full_key);
                    plan.push(Plan::CacheHit(sk.clone()));
                } else {
                    let ji = jobs.len();
                    jobs_by_key.insert(full_key.clone(), ji);
                    jobs.push(Z3Job {
                        sliced_facts: sliced,
                        full_facts,
                        goal: obl.goal.clone(),
                        full_key,
                        sliced_key,
                        fn_name: obl.fn_name.clone(),
                        reason: obl.reason.clone(),
                    });
                    plan.push(Plan::Job(ji));
                }
            }
        }
    }

    // Run Tier-3 jobs in parallel across in-process libz3 worker contexts!
    let mut job_results: Vec<Option<(Result<(Z3Verdict, bool), String>, f64)>> =
        (0..jobs.len()).map(|_| None).collect();
    if !jobs.is_empty() {
        let max_workers = std::env::var("BEDROCK_SMT_JOBS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 8))
                    .unwrap_or(4)
            });
        let worker_count = jobs.len().min(max_workers);
        let next = AtomicUsize::new(0);
        let results_mtx = Mutex::new(Vec::with_capacity(jobs.len()));
        let cache_dir_ref = cache_dir.as_deref();

        let run_worker = || {
            let mut worker = match Z3Worker::new(effective_rlimit) {
                Ok(w) => w,
                Err(e) => {
                    let mut r = results_mtx.lock().unwrap();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= jobs.len() {
                            break;
                        }
                        r.push((idx, Err(e.clone()), 0.0));
                    }
                    return;
                }
            };
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= jobs.len() {
                    break;
                }
                let j = &jobs[idx];
                let t0 = Instant::now();
                let verdict = run_z3_job(&mut worker, j);
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                if let Ok((Z3Verdict::Proven, proved_by_sliced)) = &verdict {
                    proof_cache_store(cache_dir_ref, &j.full_key);
                    if *proved_by_sliced {
                        if let Some(ref sk) = j.sliced_key {
                            proof_cache_store(cache_dir_ref, sk);
                        }
                    }
                }
                results_mtx.lock().unwrap().push((idx, verdict, ms));
            }
        };
        if cfg!(target_family = "wasm") {
            run_worker(); // no threads
        } else {
            std::thread::scope(|s| {
                for _ in 0..worker_count {
                    s.spawn(&run_worker);
                }
            });
        }
        for (idx, v, ms) in results_mtx.into_inner().unwrap() {
            if let Ok((Z3Verdict::Proven, proved_by_sliced)) = &v {
                if let Some(ps) = proof_store.as_deref_mut() {
                    let sv = solver_ver.as_deref().unwrap_or(crate::z3_ffi::SOLVER_NAME);
                    let j = &jobs[idx];
                    if ps.known_keys.insert(j.full_key.clone()) {
                        ps.newly_proven.push(ProvenRecord {
                            canon_key: j.full_key.clone(),
                            solver_ver: sv.to_string(),
                            rlimit: effective_rlimit,
                            z3_ms: ms,
                            fn_name: j.fn_name.clone(),
                            reason: j.reason.clone(),
                        });
                    }
                    if *proved_by_sliced {
                        if let Some(ref sk) = j.sliced_key {
                            if ps.known_keys.insert(sk.clone()) {
                                ps.newly_proven.push(ProvenRecord {
                                    canon_key: sk.clone(),
                                    solver_ver: sv.to_string(),
                                    rlimit: effective_rlimit,
                                    z3_ms: ms,
                                    fn_name: j.fn_name.clone(),
                                    reason: j.reason.clone(),
                                });
                            }
                        }
                    }
                }
            }
            job_results[idx] = Some((v, ms));
        }
    }

    let record_all_keys = proof_store
        .as_ref()
        .map_or(false, |ps| ps.record_all_canon_keys);

    // Report results in deterministic source order
    for (obl, p) in obls.iter_mut().zip(plan.into_iter()) {
        if matches!(p, Plan::Deferred) {
            continue;
        }
        stats.total += 1;
        let verdict = match p {
            Plan::Deferred => unreachable!(),
            Plan::Tier1Proven => {
                stats.tier1_proven += 1;
                obl.tier = ProofTier::Tier1;
                obl.z3_ms = 0.0;
                if record_all_keys {
                    obl.canon_key = format!("t1:{}", canonical_obligation_hash(&obl.facts, &obl.goal));
                }
                Z3Verdict::Proven
            }
            Plan::Tier1Refuted => {
                obl.tier = ProofTier::Tier1;
                Z3Verdict::Refuted("(constant false)".to_string())
            }
            Plan::CacheHit(ck) => {
                stats.tier2_cache_hits += 1;
                obl.tier = ProofTier::Cache;
                obl.canon_key = ck;
                obl.z3_ms = 0.0;
                Z3Verdict::Proven
            }
            Plan::DupJob(ji) => {
                let (res, _) = job_results[ji].as_ref().unwrap();
                obl.canon_key = jobs[ji].full_key.clone();
                match res {
                    Ok((Z3Verdict::Proven, _)) => {
                        stats.tier2_cache_hits += 1;
                        obl.tier = ProofTier::Cache;
                        obl.z3_ms = 0.0;
                        Z3Verdict::Proven
                    }
                    Ok((v, _)) => {
                        stats.tier3_z3_calls += 1;
                        obl.tier = ProofTier::Z3;
                        v.clone()
                    }
                    Err(e) => return Err(e.clone()),
                }
            }
            Plan::Job(ji) => {
                let (res, ms) = job_results[ji].as_ref().unwrap();
                stats.tier3_z3_calls += 1;
                stats.z3_total_ms += *ms;
                if *ms > stats.z3_max_ms {
                    stats.z3_max_ms = *ms;
                }
                obl.canon_key = jobs[ji].full_key.clone();
                obl.tier = ProofTier::Z3;
                obl.z3_ms = *ms;
                match res {
                    Ok((v, _)) => v.clone(),
                    Err(e) => return Err(e.clone()),
                }
            }
        };

        match verdict {
            Z3Verdict::Proven => obl.outcome = ObligationOutcome::Proven,
            Z3Verdict::Refuted(cex) => {
                obl.outcome = ObligationOutcome::Refuted;
                let facts_str = format_refutation_facts(obl);
                let hint_suffix = match format_refutation_hint(obl, &cex) {
                    Some(h) => format!("\n  hint: {}", h),
                    None => String::new(),
                };
                return Err(format!(
                    "bedrock [smt]: {}: obligation refuted in `{}`: {}\n  goal: {}\n  counterexample: {}\n  facts: {}{}",
                    obl.loc, obl.fn_name, obl.reason, obl.goal, cex, facts_str, hint_suffix
                ));
            }
            Z3Verdict::Unknown => {
                if effective_unknown_trap {
                    obl.outcome = ObligationOutcome::Trapped;
                    obl.tier = ProofTier::Trapped;
                    stats.trapped += 1;
                    let detail = format!(
                        "fn {}: {} (goal: {})",
                        obl.fn_name, obl.reason, obl.goal
                    );
                    eprintln!(
                        "bedrock warning [smt]: unknown obligation compiled as trap at {}: {}",
                        obl.loc, detail
                    );
                    trapped_audits.push(AuditEntry {
                        kind: "trapped-unknown".to_string(),
                        detail,
                        loc: obl.loc.clone(),
                    });
                } else {
                    obl.outcome = ObligationOutcome::Unknown;
                    return Err(format!(
                        "bedrock [smt]: {}: solver returned unknown for obligation in `{}`: {}\n  goal: {}\n  hint: add an intermediate (assert ...) or explicit runtime check (or build with --unknown=trap during development)",
                        obl.loc, obl.fn_name, obl.reason, obl.goal
                    ));
                }
            }
        }
    }

    Ok((
        trapped_audits,
        stats,
        solver_ver.unwrap_or_else(unused_solver),
    ))
}

#[cfg(test)]
mod tests;
