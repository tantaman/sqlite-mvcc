//! Minimal On-Demand C Runtime Emitter, C Header Generator (`--emit-h`),
//! and Safety Audit Report Generator (`--audit`) for `#lang bedrock`.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;

pub const ALL_RUNTIME_SYMBOLS: &[&str] = &[
    "bedrock_alloc",
    "bedrock_try_alloc",
    "bedrock_alloc_uninit",
    "bedrock_realloc",
    "bedrock_free",
    "bedrock_arena_create",
    "bedrock_arena_alloc",
    "bedrock_arena_alloc_uninit",
    "bedrock_arena_destroy",
    "bedrock_epoch_enter",
    "bedrock_epoch_exit",
    "bedrock_epoch_retire",
    "bedrock_epoch_stats",
    "bedrock_epoch_reclaim",
    "bedrock_suspend_yield",
    "bedrock_set_yield_hook",
    "bedrock_fiber_park",
    "bedrock_set_wait_hook",
    "bedrock_fiber_set_tls_hooks",
    "bedrock_fiber_create",
    "bedrock_fiber_reset",
    "bedrock_fiber_resume",
    "bedrock_fiber_destroy",
    "bedrock_fiber_in_fiber",
    "bedrock_mpsc_create",
    "bedrock_mpsc_destroy",
    "bedrock_mpsc_push",
    "bedrock_mpsc_pop",
    "bedrock_worker_create",
    "bedrock_worker_destroy",
    "bedrock_worker_enqueue",
    "bedrock_worker_tick",
    "bedrock_worker_run",
    "bedrock_actor_init",
    "bedrock_actor_retain",
    "bedrock_actor_release",
    "bedrock_actor_stop",
    "bedrock_actor_is_stopped",
    "bedrock_actor_msg_new",
    "bedrock_actor_post",
    "bedrock_actor_ask",
    "bedrock_actor_drain",
    "bedrock_actor_set_workers",
    "bedrock_actor_sim_begin",
    "bedrock_actor_sim_end",
    "bedrock_cpu_features",
    "bedrock_mutex_new",
    "bedrock_mutex_free",
    "bedrock_mutex_lock",
    "bedrock_mutex_trylock",
    "bedrock_mutex_unlock",
    "bedrock_cond_new",
    "bedrock_cond_free",
    "bedrock_cond_wait",
    "bedrock_cond_timedwait_ns",
    "bedrock_cond_signal",
    "bedrock_cond_broadcast",
    "bedrock_rmutex_new",
    "bedrock_rmutex_free",
    "bedrock_rmutex_lock",
    "bedrock_rmutex_trylock",
    "bedrock_rmutex_unlock",
    "bedrock_rwlock_new",
    "bedrock_rwlock_free",
    "bedrock_rwlock_rdlock",
    "bedrock_rwlock_tryrdlock",
    "bedrock_rwlock_wrlock",
    "bedrock_rwlock_trywrlock",
    "bedrock_rwlock_unlock",
    "bedrock_sync_trap",
    "bedrock_os_error_kind",
    "bedrock_os_strerror",
    "bedrock_os_clock_realtime_s",
    "bedrock_os_clock_monotonic_ns",
    "bedrock_os_sleep_ns",
    "bedrock_os_random_u64",
    "bedrock_os_time_split",
    "bedrock_os_open",
    "bedrock_os_close",
    "bedrock_os_read",
    "bedrock_os_pread",
    "bedrock_os_write",
    "bedrock_os_pwrite",
    "bedrock_os_fsync",
    "bedrock_os_fsize",
    "bedrock_os_ftruncate",
    "bedrock_os_stat",
    "bedrock_os_fstat",
    "bedrock_os_exists",
    "bedrock_os_mkdir",
    "bedrock_os_unlink",
    "bedrock_os_rename",
    "bedrock_os_dir_open",
    "bedrock_os_dir_next",
    "bedrock_os_dir_next_typed",
    "bedrock_os_dir_close",
    "bedrock_os_stdout_write",
    "bedrock_os_stderr_write",
    "bedrock_os_stdin_read",
    "bedrock_os_isatty",
    "bedrock_os_getenv",
    "bedrock_os_thread_spawn",
    "bedrock_os_thread_join",
    "bedrock_os_cpu_count",
    "bedrock_os_tcp_listen",
    "bedrock_os_tcp_local_port",
    "bedrock_os_tcp_accept",
    "bedrock_os_tcp_connect",
    "bedrock_os_unix_listen",
    "bedrock_os_unix_connect",
    "bedrock_os_sock_read",
    "bedrock_os_sock_write",
    "bedrock_os_sock_close",
    "bedrock_os_sock_set_nonblock",
    "bedrock_os_sock_set_nodelay",
    "bedrock_os_sendfile",
    "bedrock_os_ignore_sigpipe",
    "bedrock_os_pipe",
    "bedrock_os_poller_new",
    "bedrock_os_poller_close",
    "bedrock_os_poller_add",
    "bedrock_os_poller_del",
    "bedrock_os_poller_wait",
    "bedrock_os_proc_spawn",
    "bedrock_os_proc_wait",
    "bedrock_os_proc_try_wait",
    "bedrock_os_proc_kill",
    "bedrock_os_proc_read",
    "bedrock_os_proc_write",
    "bedrock_os_proc_close",
    "bedrock_os_proc_poll2",
    "bedrock_dst_state",
    "bedrock_dst_maximize",
    "bedrock_dst_minimize",
    "bedrock_dst_assert",
    "bedrock_dst_expect",
    "bedrock_dst_event",
    "bedrock_dst_swarm_mask",
];

pub fn is_runtime_symbol(name: &str) -> bool {
    ALL_RUNTIME_SYMBOLS.contains(&name)
}

// ============================================================================
// C Header Generation (--emit-h)
// ============================================================================

fn c_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

fn c_base_type(ty: &Type) -> String {
    match ty {
        Type::Int(8, false) => "uint8_t".into(),
        Type::Int(16, false) => "uint16_t".into(),
        Type::Int(32, false) => "uint32_t".into(),
        Type::Int(64, false) => "uint64_t".into(),
        Type::Int(8, true) => "int8_t".into(),
        Type::Int(16, true) => "int16_t".into(),
        Type::Int(32, true) => "int32_t".into(),
        Type::Int(64, true) => "int64_t".into(),
        Type::Bool => "bool".into(),
        Type::F64 => "double".into(),
        Type::Unit | Type::Never => "void".into(),
        // The header shares one declaration across generic instances.
        // A pointer to an erased element (e.g. Vec<T>.ptr) has one level
        // of indirection. Only T's pointee type is unknown.
        Type::Ptr(e) | Type::Box(e) | Type::In(_, e) | Type::Slice(e, _)
            if matches!(e.as_ref(), Type::Var(_)) =>
        {
            "void *".into()
        }
        Type::Ptr(e) | Type::Box(e) | Type::In(_, e) | Type::Slice(e, _) | Type::Array(e, _) => {
            format!("{} *", c_base_type(e))
        }
        Type::Shared(_) | Type::Arena(_) | Type::Actor(_) | Type::AtomicPtr(_) => "void *".into(),
        Type::AtomicU64 => "uint64_t".into(),
        Type::MaybeUninit(e) => c_base_type(e),
        Type::Struct(r, _) | Type::Union(r, _) => c_ident(&r.name),
        _ => "void *".into(),
    }
}

fn c_declarator(ty: &Type, decl: &str) -> String {
    match ty {
        Type::CFn(params, ret) => {
            let pstr = if params.is_empty() {
                "void".to_string()
            } else {
                params
                    .iter()
                    .map(|p| c_declarator(p, ""))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            c_declarator(ret, &format!("(*{})({})", decl, pstr))
        }
        Type::Array(elem, len) => c_declarator(elem, &format!("{}[{}]", decl, len)),
        _ => {
            let base = c_base_type(ty);
            if decl.is_empty() {
                base
            } else if base.ends_with('*') {
                format!("{}{}", base, decl)
            } else {
                format!("{} {}", base, decl)
            }
        }
    }
}

fn c_param_decl(p: &KParam) -> String {
    let pname = c_ident(&p.name);
    if matches!((p.mode, &p.ty), (Mode::Owned, Type::CFn(_, _))) {
        return c_declarator(&p.ty, &pname);
    }
    let type_str = match (p.mode, &p.ty) {
        (Mode::Ref, Type::Slice(elem, _)) => format!("const {} *", c_base_type(elem)),
        (Mode::Mut, Type::Slice(elem, _)) => format!("{} *", c_base_type(elem)),
        (Mode::Ref, t) => format!("const {} *", c_base_type(t)),
        (Mode::Mut, t) => format!("{} *", c_base_type(t)),
        (Mode::Owned, Type::Struct(r, _)) | (Mode::Owned, Type::Union(r, _)) => {
            format!("{} *", c_ident(&r.name))
        }
        (Mode::Owned, Type::Array(elem, _)) => format!("{} *", c_base_type(elem)),
        (Mode::Owned, t) => c_base_type(t),
    };
    if type_str.ends_with('*') {
        format!("{}{}", type_str, pname)
    } else {
        format!("{} {}", type_str, pname)
    }
}

fn c_field_decl(f: &KField, include_align: bool) -> String {
    let cname = c_ident(&f.name);
    let al_pfx = if include_align {
        f.align
            .map(|a| format!("__attribute__((aligned({}))) ", a))
            .unwrap_or_default()
    } else {
        String::new()
    };
    format!("    {}{};", al_pfx, c_declarator(&f.ty, &cname))
}

pub fn generate_c_header(exports_c: &[DExportC], structs: &HashMap<KRef, DStruct>) -> String {
    let mut visited: HashSet<String> = HashSet::new();
    let mut ordered_structs: Vec<&DStruct> = Vec::new();

    fn lookup_s<'a>(r: &KRef, structs: &'a HashMap<KRef, DStruct>) -> Option<&'a DStruct> {
        structs.get(r).or_else(|| {
            structs
                .iter()
                .filter(|(k, _)| k.name == r.name)
                .min_by(|(a, _), (b, _)| a.mod_path.cmp(&b.mod_path))
                .map(|(_, v)| v)
        })
    }

    fn ty_has_tagged_union(
        ty: &Type,
        structs: &HashMap<KRef, DStruct>,
        seen: &mut HashSet<String>,
    ) -> bool {
        match ty {
            Type::Union(_, _) => true,
            Type::Struct(r, _) => {
                if let Some(decl) = lookup_s(r, structs) {
                    if decl.layout == StructLayoutKind::Opaque {
                        return false;
                    }
                    if !seen.insert(decl.name.clone()) {
                        return false;
                    }
                    decl.fields
                        .iter()
                        .any(|f| ty_has_tagged_union(&f.ty, structs, seen))
                } else {
                    false
                }
            }
            Type::Array(e, _) | Type::MaybeUninit(e) => ty_has_tagged_union(e, structs, seen),
            _ => false,
        }
    }

    fn struct_is_c_opaque(decl: &DStruct, structs: &HashMap<KRef, DStruct>) -> bool {
        if decl.layout == StructLayoutKind::Opaque {
            return true;
        }
        let mut seen = HashSet::new();
        seen.insert(decl.name.clone());
        decl.fields
            .iter()
            .any(|f| ty_has_tagged_union(&f.ty, structs, &mut seen))
    }

    let mut opaque_unions: Vec<String> = Vec::new();
    let mut visited_unions: HashSet<String> = HashSet::new();

    fn collect_ty<'a>(
        ty: &Type,
        structs: &'a HashMap<KRef, DStruct>,
        visited: &mut HashSet<String>,
        ordered: &mut Vec<&'a DStruct>,
        visited_unions: &mut HashSet<String>,
        opaque_unions: &mut Vec<String>,
    ) {
        match ty {
            Type::Struct(r, targs) => {
                if let Some(decl) = lookup_s(r, structs) {
                    if visited.insert(decl.name.clone()) {
                        if !struct_is_c_opaque(decl, structs) {
                            for f in &decl.fields {
                                collect_ty(&f.ty, structs, visited, ordered, visited_unions, opaque_unions);
                            }
                        }
                        ordered.push(decl);
                    }
                }
                for a in targs {
                    collect_ty(a, structs, visited, ordered, visited_unions, opaque_unions);
                }
            }
            Type::Union(r, targs) => {
                let uname = c_ident(&r.name);
                if visited_unions.insert(uname.clone()) {
                    opaque_unions.push(uname);
                }
                for a in targs {
                    collect_ty(a, structs, visited, ordered, visited_unions, opaque_unions);
                }
            }
            Type::Slice(e, _)
            | Type::Array(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::MaybeUninit(e) => {
                collect_ty(e, structs, visited, ordered, visited_unions, opaque_unions)
            }
            Type::CFn(ps, ret) => {
                for p in ps {
                    collect_ty(p, structs, visited, ordered, visited_unions, opaque_unions);
                }
                collect_ty(ret, structs, visited, ordered, visited_unions, opaque_unions);
            }
            _ => {}
        }
    }

    for ex in exports_c {
        for p in &ex.params {
            collect_ty(
                &p.ty,
                structs,
                &mut visited,
                &mut ordered_structs,
                &mut visited_unions,
                &mut opaque_unions,
            );
        }
        collect_ty(
            &ex.ret_ty,
            structs,
            &mut visited,
            &mut ordered_structs,
            &mut visited_unions,
            &mut opaque_unions,
        );
    }

    let mut lines: Vec<String> = vec![
        "/* Auto-generated C header by bedrockc (lang-maker) */".into(),
        "#pragma once".into(),
        "".into(),
        "#include <stdint.h>".into(),
        "#include <stdbool.h>".into(),
        "#include <stddef.h>".into(),
        "".into(),
        "#ifdef __cplusplus".into(),
        "extern \"C\" {".into(),
        "#endif".into(),
        "".into(),
    ];

    for uname in opaque_unions {
        lines.push(format!("typedef struct {} {};", uname, uname));
        lines.push("".into());
    }

    for decl in ordered_structs {
        let sname = c_ident(&decl.name);
        if struct_is_c_opaque(decl, structs) {
            lines.push(format!("typedef struct {} {};", sname, sname));
            lines.push("".into());
            continue;
        }
        match decl.layout {
            StructLayoutKind::Opaque => {
                lines.push(format!("typedef struct {} {};", sname, sname));
            }
            StructLayoutKind::Packed => {
                lines.push(format!("typedef struct __attribute__((packed)) {} {{", sname));
                for f in &decl.fields {
                    lines.push(c_field_decl(f, false));
                }
                lines.push(format!("}} {};", sname));
            }
            StructLayoutKind::C => {
                if let Some(al) = decl.align {
                    lines.push(format!("typedef struct __attribute__((aligned({}))) {} {{", al, sname));
                } else {
                    lines.push(format!("typedef struct {} {{", sname));
                }
                for f in &decl.fields {
                    if f.inline {
                        if let Type::Struct(ref sr, _) = f.ty {
                            if let Some(sub) = lookup_s(sr, structs) {
                                if sub.layout == StructLayoutKind::Union {
                                    lines.push("    union {".into());
                                    for sf in &sub.fields {
                                        lines.push(format!("    {}", c_field_decl(sf, true)));
                                    }
                                    lines.push("    };".into());
                                    continue;
                                }
                            }
                        }
                    }
                    lines.push(c_field_decl(f, true));
                }
                lines.push(format!("}} {};", sname));
            }
            StructLayoutKind::Union => {
                if let Some(al) = decl.align {
                    lines.push(format!("typedef union __attribute__((aligned({}))) {} {{", al, sname));
                } else {
                    lines.push(format!("typedef union {} {{", sname));
                }
                for f in &decl.fields {
                    if f.inline {
                        if let Type::Struct(ref sr, _) = f.ty {
                            if let Some(sub) = lookup_s(sr, structs) {
                                if sub.layout == StructLayoutKind::Union {
                                    lines.push("    union {".into());
                                    for sf in &sub.fields {
                                        lines.push(format!("    {}", c_field_decl(sf, true)));
                                    }
                                    lines.push("    };".into());
                                    continue;
                                }
                            }
                        }
                    }
                    lines.push(c_field_decl(f, true));
                }
                lines.push(format!("}} {};", sname));
            }
        }
        lines.push("".into());
    }

    for ex in exports_c {
        let sret = ex.ret_ty.is_aggregate();
        let mut params: Vec<String> = ex.params.iter().map(c_param_decl).collect();
        if sret {
            params.push(format!("{} *__sret", c_base_type(&ex.ret_ty)));
        }
        let pstr = if params.is_empty() {
            "void".to_string()
        } else {
            params.join(", ")
        };
        if sret {
            lines.push(format!("void {}({});", ex.name, pstr));
        } else {
            lines.push(format!(
                "{};",
                c_declarator(&ex.ret_ty, &format!("{}({})", ex.name, pstr))
            ));
        }
    }

    lines.push("".into());
    lines.push("#ifdef __cplusplus".into());
    lines.push("}".into());
    lines.push("#endif".into());
    lines.push("".into());
    lines.join("\n")
}

// ============================================================================
// Safety Audit Report Generation (--audit)
// ============================================================================

pub fn generate_audit_report(audits: &[AuditEntry], solver_version: &str) -> String {
    let mut lines: Vec<String> = vec![
        "Lang-maker Safety Audit Report".into(),
        "==============================".into(),
        format!("SMT Solver: {}", if solver_version.is_empty() { "<none>" } else { solver_version }),
        format!("Total audit entries: {}", audits.len()),
        "".into(),
    ];
    if audits.is_empty() {
        lines.push("No unsafe blocks, C imports, export-c slice assumptions, or trapped unknowns.".into());
    } else {
        let kinds = [
            ("unsafe-module", "Unsafe Modules"),
            ("unsafe-send", "Trusted Sendable Structs (#:send)"),
            ("unsafe-block", "Unsafe Blocks"),
            ("import-c", "Trusted C Imports (import-c)"),
            ("export-c-slice", "C Export Slice Assumptions (export-c)"),
            ("trapped-unknown", "Trapped Unknown Obligations (--unknown=trap)"),
        ];
        for (k, label) in kinds {
            let matching: Vec<&AuditEntry> = audits.iter().filter(|a| a.kind == k).collect();
            if !matching.is_empty() {
                lines.push(format!("## {} ({})", label, matching.len()));
                for a in matching {
                    lines.push(format!("  - [{}] {}", a.loc, a.detail));
                }
                lines.push("".into());
            }
        }
        let other: Vec<&AuditEntry> = audits
            .iter()
            .filter(|a| !kinds.iter().any(|(k, _)| *k == a.kind))
            .collect();
        if !other.is_empty() {
            lines.push(format!("## Other ({})", other.len()));
            for a in other {
                lines.push(format!("  - [{}] ({}) {}", a.loc, a.kind, a.detail));
            }
            lines.push("".into());
        }
    }
    lines.join("\n")
}

// ============================================================================
// On-Demand Minimal C Runtime Source Emitter
// ============================================================================

pub fn emit_c_runtime_source(symbols: &HashSet<String>) -> Option<String> {
    let syms: HashSet<&str> = symbols
        .iter()
        .map(|s| s.as_str())
        .filter(|s| is_runtime_symbol(s))
        .collect();
    if syms.is_empty() {
        return None;
    }

    let need_alloc = syms.contains("bedrock_alloc")
        || syms.contains("bedrock_try_alloc")
        || syms.contains("bedrock_alloc_uninit")
        || syms.contains("bedrock_realloc");
    let need_realloc = syms.contains("bedrock_realloc");
    let need_free = need_alloc || syms.contains("bedrock_free");
    let need_arena = syms.contains("bedrock_arena_create")
        || syms.contains("bedrock_arena_alloc")
        || syms.contains("bedrock_arena_alloc_uninit")
        || syms.contains("bedrock_arena_destroy");
    let need_epoch = syms.contains("bedrock_epoch_enter")
        || syms.contains("bedrock_epoch_exit")
        || syms.contains("bedrock_epoch_retire")
        || syms.contains("bedrock_epoch_stats")
        || syms.contains("bedrock_epoch_reclaim");
    let need_worker = syms.contains("bedrock_worker_create")
        || syms.contains("bedrock_worker_destroy")
        || syms.contains("bedrock_worker_enqueue")
        || syms.contains("bedrock_worker_tick")
        || syms.contains("bedrock_worker_run")
        || syms.contains("bedrock_suspend_yield")
        || syms.contains("bedrock_set_yield_hook");
    let need_mpsc = need_worker
        || syms.contains("bedrock_mpsc_create")
        || syms.contains("bedrock_mpsc_destroy")
        || syms.contains("bedrock_mpsc_push")
        || syms.contains("bedrock_mpsc_pop");
    let need_fiber = need_worker
        || syms.contains("bedrock_fiber_park")
        || syms.contains("bedrock_set_wait_hook")
        || syms.contains("bedrock_fiber_set_tls_hooks")
        || syms.contains("bedrock_fiber_create")
        || syms.contains("bedrock_fiber_reset")
        || syms.contains("bedrock_fiber_resume")
        || syms.contains("bedrock_fiber_destroy")
        || syms.contains("bedrock_fiber_in_fiber");
    let need_suspend = need_worker
        || need_fiber
        || syms.contains("bedrock_suspend_yield")
        || syms.contains("bedrock_set_yield_hook");
    let need_actor = syms.contains("bedrock_actor_init")
        || syms.contains("bedrock_actor_retain")
        || syms.contains("bedrock_actor_release")
        || syms.contains("bedrock_actor_stop")
        || syms.contains("bedrock_actor_is_stopped")
        || syms.contains("bedrock_actor_msg_new")
        || syms.contains("bedrock_actor_post")
        || syms.contains("bedrock_actor_ask")
        || syms.contains("bedrock_actor_drain")
        || syms.contains("bedrock_actor_set_workers")
        || syms.contains("bedrock_actor_sim_begin")
        || syms.contains("bedrock_actor_sim_end");
    let need_sync = syms.contains("bedrock_mutex_new")
        || syms.contains("bedrock_mutex_free")
        || syms.contains("bedrock_mutex_lock")
        || syms.contains("bedrock_mutex_trylock")
        || syms.contains("bedrock_mutex_unlock")
        || syms.contains("bedrock_cond_new")
        || syms.contains("bedrock_cond_free")
        || syms.contains("bedrock_cond_wait")
        || syms.contains("bedrock_cond_timedwait_ns")
        || syms.contains("bedrock_cond_signal")
        || syms.contains("bedrock_cond_broadcast")
        || syms.contains("bedrock_rmutex_new")
        || syms.contains("bedrock_rmutex_free")
        || syms.contains("bedrock_rmutex_lock")
        || syms.contains("bedrock_rmutex_trylock")
        || syms.contains("bedrock_rmutex_unlock")
        || syms.contains("bedrock_rwlock_new")
        || syms.contains("bedrock_rwlock_free")
        || syms.contains("bedrock_rwlock_rdlock")
        || syms.contains("bedrock_rwlock_tryrdlock")
        || syms.contains("bedrock_rwlock_wrlock")
        || syms.contains("bedrock_rwlock_trywrlock")
        || syms.contains("bedrock_rwlock_unlock")
        || syms.contains("bedrock_sync_trap");

    let need_os_err = syms.contains("bedrock_os_error_kind")
        || syms.contains("bedrock_os_strerror");
    let need_os_clock = syms.contains("bedrock_os_clock_realtime_s")
        || syms.contains("bedrock_os_clock_monotonic_ns")
        || syms.contains("bedrock_os_sleep_ns")
        || syms.contains("bedrock_os_random_u64")
        || syms.contains("bedrock_os_time_split");
    let need_os_fs = syms.contains("bedrock_os_open")
        || syms.contains("bedrock_os_close")
        || syms.contains("bedrock_os_read")
        || syms.contains("bedrock_os_pread")
        || syms.contains("bedrock_os_write")
        || syms.contains("bedrock_os_pwrite")
        || syms.contains("bedrock_os_fsync")
        || syms.contains("bedrock_os_fsize")
        || syms.contains("bedrock_os_ftruncate")
        || syms.contains("bedrock_os_stat")
        || syms.contains("bedrock_os_fstat")
        || syms.contains("bedrock_os_exists")
        || syms.contains("bedrock_os_mkdir")
        || syms.contains("bedrock_os_unlink")
        || syms.contains("bedrock_os_rename");
    let need_os_dir = syms.contains("bedrock_os_dir_open")
        || syms.contains("bedrock_os_dir_next")
        || syms.contains("bedrock_os_dir_next_typed")
        || syms.contains("bedrock_os_dir_close");
    let need_os_stdio = syms.contains("bedrock_os_stdout_write")
        || syms.contains("bedrock_os_stderr_write")
        || syms.contains("bedrock_os_stdin_read")
        || syms.contains("bedrock_os_isatty");
    let need_os_env = syms.contains("bedrock_os_getenv");
    let need_os_thread = syms.contains("bedrock_os_thread_spawn")
        || syms.contains("bedrock_os_thread_join")
        || syms.contains("bedrock_os_cpu_count");
    let need_os_net = syms.contains("bedrock_os_tcp_listen")
        || syms.contains("bedrock_os_tcp_local_port")
        || syms.contains("bedrock_os_tcp_accept")
        || syms.contains("bedrock_os_tcp_connect")
        || syms.contains("bedrock_os_unix_listen")
        || syms.contains("bedrock_os_unix_connect")
        || syms.contains("bedrock_os_sock_read")
        || syms.contains("bedrock_os_sock_write")
        || syms.contains("bedrock_os_sock_close")
        || syms.contains("bedrock_os_sock_set_nonblock")
        || syms.contains("bedrock_os_sock_set_nodelay")
        || syms.contains("bedrock_os_sendfile")
        || syms.contains("bedrock_os_ignore_sigpipe")
        || syms.contains("bedrock_os_pipe");
    let need_os_poll = syms.contains("bedrock_os_poller_new")
        || syms.contains("bedrock_os_poller_close")
        || syms.contains("bedrock_os_poller_add")
        || syms.contains("bedrock_os_poller_del")
        || syms.contains("bedrock_os_poller_wait");
    let need_os_proc = syms.contains("bedrock_os_proc_spawn")
        || syms.contains("bedrock_os_proc_wait")
        || syms.contains("bedrock_os_proc_try_wait")
        || syms.contains("bedrock_os_proc_kill")
        || syms.contains("bedrock_os_proc_read")
        || syms.contains("bedrock_os_proc_write")
        || syms.contains("bedrock_os_proc_close")
        || syms.contains("bedrock_os_proc_poll2");
    let need_os_cstr = need_os_fs || need_os_dir || need_os_env || need_os_net || need_os_proc;
    let need_dst = syms.contains("bedrock_dst_state")
        || syms.contains("bedrock_dst_maximize")
        || syms.contains("bedrock_dst_minimize")
        || syms.contains("bedrock_dst_assert")
        || syms.contains("bedrock_dst_expect")
        || syms.contains("bedrock_dst_event")
        || syms.contains("bedrock_dst_swarm_mask");

    let mut out = String::new();
    out.push_str("/* Auto-generated minimal Bedrock runtime (linked only on use) */\n");
    // `_POSIX_C_SOURCE` alone hides `DT_REG` and the other entry types that
    // `bedrock_os_dir_next_typed` needs on Linux, so ask for the defaults too.
    out.push_str("#if !defined(__wasm__) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE) && !defined(_DARWIN_C_SOURCE)\n");
    out.push_str("#if defined(__APPLE__)\n#define _DARWIN_C_SOURCE\n#else\n#define _POSIX_C_SOURCE 200809L\n#ifndef _DEFAULT_SOURCE\n#define _DEFAULT_SOURCE\n#endif\n#endif\n#endif\n");
    out.push_str("#include <stdint.h>\n#include <stddef.h>\n");
    out.push_str("#if defined(__wasm__) && !__has_include(<stdlib.h>)\n");
    out.push_str(WASM_FREESTANDING_PRELUDE);
    if need_epoch {
        out.push_str(WASM_PTHREAD_STUBS);
    }
    out.push_str("#else\n#include <stdlib.h>\n#include <string.h>\n");
    if need_epoch || need_sync || need_os_thread || need_actor {
        out.push_str("#include <pthread.h>\n");
    }
    if need_sync || need_actor || need_os_err || need_os_clock || need_os_fs || need_os_dir || need_os_stdio || need_os_thread || need_os_net || need_os_poll || need_os_proc {
        out.push_str("#include <errno.h>\n");
    }
    if need_sync || need_actor || need_os_clock {
        out.push_str("#include <time.h>\n");
    }
    if need_actor || need_os_fs || need_dst {
        out.push_str("#include <stdio.h>\n");
    }
    if need_actor || need_os_clock || need_os_fs || need_os_stdio || need_os_thread || need_os_net || need_os_poll || need_os_proc {
        out.push_str("#include <unistd.h>\n");
    }
    if need_os_clock || need_os_fs || need_os_net || need_os_proc {
        out.push_str("#include <fcntl.h>\n");
    }
    if need_os_fs {
        out.push_str("#include <sys/stat.h>\n");
    }
    if need_os_dir {
        out.push_str("#include <dirent.h>\n");
    }
    if need_os_net {
        out.push_str("#include <signal.h>\n#include <sys/types.h>\n#include <sys/socket.h>\n#include <sys/un.h>\n#include <netinet/in.h>\n#include <netinet/tcp.h>\n#include <arpa/inet.h>\n#include <netdb.h>\n#if defined(__linux__)\n#include <sys/sendfile.h>\n#elif defined(__APPLE__)\n#include <sys/uio.h>\n#endif\n");
    }
    if need_os_poll {
        out.push_str("#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)\n#include <sys/types.h>\n#include <sys/event.h>\n#include <sys/time.h>\n#elif defined(__linux__)\n#include <sys/epoll.h>\n#else\n#include <poll.h>\n#endif\n");
    }
    if need_os_proc {
        out.push_str("#include <signal.h>\n#include <spawn.h>\n#include <sys/wait.h>\n#include <poll.h>\nextern char **environ;\n");
    }
    out.push_str("#endif\n");
    if need_epoch || need_mpsc || need_worker || need_fiber || need_actor {
        out.push_str("#include <stdatomic.h>\n");
    }
    out.push('\n');
    out.push_str(BEDROCK_ALLOC_TRACKING_C);
    out.push('\n');

    if syms.contains("bedrock_cpu_features") {
        out.push_str(&cpu_features_c_source());
        out.push('\n');
    }
    if need_alloc || need_arena {
        out.push_str(BEDROCK_POW2_ALIGN_C);
        out.push('\n');
    }
    if need_alloc {
        out.push_str(BEDROCK_ALLOC_C);
        out.push('\n');
    }
    if need_realloc {
        out.push_str(BEDROCK_REALLOC_C);
        out.push('\n');
    }
    if need_free {
        out.push_str("void bedrock_free(void *ptr) { if (ptr) { BEDROCK_TRACK_FREE(); free(ptr); } }\n\n");
    }
    if need_arena {
        out.push_str(ARENA_C);
        out.push('\n');
    }
    if need_epoch {
        out.push_str(EPOCH_C);
        out.push('\n');
    }
    if need_mpsc {
        out.push_str(MPSC_C);
        out.push('\n');
    }
    if need_suspend {
        out.push_str(SUSPEND_C);
        out.push('\n');
    }
    if need_worker {
        out.push_str(WORKER_C);
        out.push('\n');
    }
    if need_fiber {
        out.push_str(FIBER_C);
        out.push('\n');
    }
    if need_actor {
        out.push_str(ACTOR_C);
        out.push('\n');
    }
    if need_sync {
        out.push_str(SYNC_C);
        out.push('\n');
    }
    if need_os_cstr {
        out.push_str(OS_CSTR_HELPER_C);
        out.push('\n');
    }
    if need_os_err {
        out.push_str(OS_ERR_C);
        out.push('\n');
    }
    if need_os_clock {
        out.push_str(OS_CLOCK_C);
        out.push('\n');
    }
    if need_os_fs {
        out.push_str(OS_FS_C);
        out.push('\n');
    }
    if need_os_dir {
        out.push_str(OS_DIR_C);
        out.push('\n');
    }
    if need_os_stdio {
        out.push_str(OS_STDIO_C);
        out.push('\n');
    }
    if need_os_env {
        out.push_str(OS_ENV_C);
        out.push('\n');
    }
    if need_os_thread {
        out.push_str(OS_THREAD_C);
        out.push('\n');
    }
    if need_os_net {
        out.push_str(OS_NET_C);
        out.push('\n');
    }
    if need_os_poll {
        out.push_str(OS_POLL_C);
        out.push('\n');
    }
    if need_os_proc {
        out.push_str(OS_PROC_C);
        out.push('\n');
    }
    if need_dst {
        out.push_str(DST_C);
        out.push('\n');
    }

    Some(out)
}

pub fn emit_all_c_runtime_source() -> String {
    let all: HashSet<String> = ALL_RUNTIME_SYMBOLS.iter().map(|s| (*s).to_string()).collect();
    emit_c_runtime_source(&all).expect("ALL_RUNTIME_SYMBOLS is non-empty")
}

fn cpu_features_c_source() -> String {
    let mut checks = String::new();
    for row in CPU_FEATURE_TABLE {
        if let Some(cname) = row.cpu_supports_name {
            checks.push_str(&format!(
                "    if (__builtin_cpu_supports(\"{}\")) m |= (uint64_t)1 << {};\n",
                cname, row.id
            ));
        }
    }
    format!(
        r#"uint64_t bedrock_cpu_features(void) {{
#if defined(__x86_64__) || defined(__i386__)
    static uint64_t cached = 0;
    uint64_t c = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (c) return c & ~((uint64_t)1 << 63);
    uint64_t m = 0;
    __builtin_cpu_init();
{}    __atomic_store_n(&cached, m | ((uint64_t)1 << 63), __ATOMIC_RELAXED);
    return m;
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
    uint64_t m = 0;
#ifdef __ARM_FEATURE_CRC32
    m |= (uint64_t)1 << {};
#endif
#if defined(__ARM_FEATURE_AES) && defined(__ARM_NEON)
    m |= (uint64_t)1 << {};
#endif
    return m;
#else
    return 0;
#endif
}}
"#,
        checks,
        cpu_feature_id("arm-crc32").unwrap(),
        cpu_feature_id("arm-pmull").unwrap(),
    )
}

const WASM_FREESTANDING_PRELUDE: &str = r#"#define BEDROCK_FREESTANDING_WASM 1
extern unsigned char __heap_base;
#define abort() __builtin_trap()
#define memset(d, c, n) __builtin_memset((d), (c), (n))
#define memcpy(d, s, n) __builtin_memcpy((d), (s), (n))
/* Segregated-fit boundary-tag coalescing allocator for freestanding wasm32/wasm64.
 *
 * Every user pointer is 16-byte aligned; its chunk size is a multiple of 16 bytes.
 * Header layout (W = sizeof(size_t): 4 on wasm32, 8 on wasm64):
 *   allocated: [user - W] = chunk_size | INUSE | (PREV_INUSE if prev allocated)
 *              usable payload = chunk_size - W bytes (overlaps next's prev_footer)
 *   free:      [user - W] = chunk_size | (PREV_INUSE if prev allocated)
 *              [user + 0] = next free pointer
 *              [user + W] = prev free pointer
 *              [user + chunk_size - 2*W] = chunk_size (boundary-tag footer)
 *
 * Bins 0..15 hold exact 16-byte multiples (16..256 B); bins 16..63 hold
 * two-subdivision logarithmic classes up to >= 2 GiB, indexed by a 64-bit bitmap.
 * Supports O(1) small-bin alloc, coalescing, splitting, wilderness delta growth,
 * and zero-copy in-place realloc. Memory is never returned to the host. */
#define BEDROCK_WASM_W          sizeof(size_t)
#define BEDROCK_WASM_MIN_CHUNK  ((sizeof(size_t) == 4u) ? (size_t)16u : (size_t)32u)
#define BEDROCK_WASM_INUSE      ((size_t)1u)
#define BEDROCK_WASM_PREV_INUSE ((size_t)2u)
#define BEDROCK_WASM_SIZE_MASK  (~(size_t)15u)

typedef struct BedrockWasmFreeNode {
    struct BedrockWasmFreeNode *next;
    struct BedrockWasmFreeNode *prev;
} BedrockWasmFreeNode;

static BedrockWasmFreeNode *bedrock_wasm_bins[64];
static uint64_t bedrock_wasm_binmap = 0;
static uintptr_t bedrock_wasm_heap_top = 0;

static inline size_t *bedrock_wasm_hdr(void *u) {
    return (size_t *)((uintptr_t)u - BEDROCK_WASM_W);
}
static inline size_t *bedrock_wasm_prev_ftr(void *u) {
    return (size_t *)((uintptr_t)u - 2u * BEDROCK_WASM_W);
}
static inline size_t *bedrock_wasm_ftr(void *u, size_t sz) {
    return (size_t *)((uintptr_t)u + sz - 2u * BEDROCK_WASM_W);
}

static unsigned bedrock_wasm_bin_of(size_t sz) {
    if (sz <= 256u) return (unsigned)((sz >> 4) - 1u);
    unsigned fl = (unsigned)(63 - __builtin_clzll((unsigned long long)sz));
    unsigned sl = (unsigned)((sz >> (fl - 1u)) & 1u);
    unsigned b = 16u + (fl - 8u) * 2u + sl;
    return (b < 64u) ? b : 63u;
}

static void bedrock_wasm_bin_insert(void *u, size_t sz) {
    unsigned b = bedrock_wasm_bin_of(sz);
    BedrockWasmFreeNode *n = (BedrockWasmFreeNode *)u;
    BedrockWasmFreeNode *head = bedrock_wasm_bins[b];
    n->prev = NULL;
    n->next = head;
    if (head) head->prev = n;
    bedrock_wasm_bins[b] = n;
    bedrock_wasm_binmap |= ((uint64_t)1u << b);
}

static void bedrock_wasm_bin_remove(void *u) {
    size_t sz = *bedrock_wasm_hdr(u) & BEDROCK_WASM_SIZE_MASK;
    unsigned b = bedrock_wasm_bin_of(sz);
    BedrockWasmFreeNode *n = (BedrockWasmFreeNode *)u;
    if (n->prev) n->prev->next = n->next;
    else bedrock_wasm_bins[b] = n->next;
    if (n->next) n->next->prev = n->prev;
    if (!bedrock_wasm_bins[b]) bedrock_wasm_binmap &= ~((uint64_t)1u << b);
}

static int bedrock_wasm_ensure(uintptr_t end) {
    uintptr_t have = (uintptr_t)__builtin_wasm_memory_size(0) * (uintptr_t)65536u;
    if (end > have) {
        size_t diff = (size_t)(end - have);
        if (diff > (size_t)-1 - 65535u) return 0;
        size_t pages = (diff + 65535u) / 65536u;
        if (__builtin_wasm_memory_grow(0, pages) == (size_t)-1) return 0;
    }
    return 1;
}

static int bedrock_wasm_init_heap(void) {
    if (bedrock_wasm_heap_top != 0) return 1;
    uintptr_t base = ((uintptr_t)&__heap_base + 15u) & ~(uintptr_t)15u;
    uintptr_t first = base + 16u;
    if (first < base || !bedrock_wasm_ensure(first)) return 0;
    bedrock_wasm_heap_top = first;
    *bedrock_wasm_hdr((void *)first) = BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
    return 1;
}

static size_t bedrock_wasm_round_chunk(size_t size) {
    if (size > (size_t)-1 - (BEDROCK_WASM_W + 15u)) return 0;
    size_t need = (size + BEDROCK_WASM_W + 15u) & ~(size_t)15u;
    return (need < BEDROCK_WASM_MIN_CHUNK) ? BEDROCK_WASM_MIN_CHUNK : need;
}

static void free(void *p) {
    if (!p) return;
    size_t h = *bedrock_wasm_hdr(p);
    size_t sz = h & BEDROCK_WASM_SIZE_MASK;
    size_t prev_inuse = h & BEDROCK_WASM_PREV_INUSE;
    if (!prev_inuse) {
        size_t psz = *bedrock_wasm_prev_ftr(p);
        void *prev = (void *)((uintptr_t)p - psz);
        bedrock_wasm_bin_remove(prev);
        prev_inuse = *bedrock_wasm_hdr(prev) & BEDROCK_WASM_PREV_INUSE;
        p = prev;
        sz += psz;
    }
    void *nxt = (void *)((uintptr_t)p + sz);
    size_t nh = *bedrock_wasm_hdr(nxt);
    if (!(nh & BEDROCK_WASM_INUSE)) {
        size_t nsz = nh & BEDROCK_WASM_SIZE_MASK;
        bedrock_wasm_bin_remove(nxt);
        sz += nsz;
        nxt = (void *)((uintptr_t)p + sz);
        nh = *bedrock_wasm_hdr(nxt);
    }
    *bedrock_wasm_hdr(p) = sz | prev_inuse;
    *bedrock_wasm_ftr(p, sz) = sz;
    *bedrock_wasm_hdr(nxt) = nh & ~BEDROCK_WASM_PREV_INUSE;
    bedrock_wasm_bin_insert(p, sz);
}

static void *bedrock_wasm_take_chunk(void *p, size_t csz, size_t need) {
    size_t prev_inuse = *bedrock_wasm_hdr(p) & BEDROCK_WASM_PREV_INUSE;
    void *after = (void *)((uintptr_t)p + csz);
    *bedrock_wasm_hdr(after) |= BEDROCK_WASM_PREV_INUSE;
    if (csz - need >= BEDROCK_WASM_MIN_CHUNK) {
        *bedrock_wasm_hdr(p) = need | BEDROCK_WASM_INUSE | prev_inuse;
        void *rem = (void *)((uintptr_t)p + need);
        size_t rsz = csz - need;
        *bedrock_wasm_hdr(rem) = rsz | BEDROCK_WASM_PREV_INUSE;
        *bedrock_wasm_ftr(rem, rsz) = rsz;
        *bedrock_wasm_hdr(after) &= ~BEDROCK_WASM_PREV_INUSE;
        bedrock_wasm_bin_insert(rem, rsz);
    } else {
        *bedrock_wasm_hdr(p) = csz | BEDROCK_WASM_INUSE | prev_inuse;
    }
    return p;
}

static void *bedrock_wasm_alloc_raw(size_t need) {
    if (!bedrock_wasm_init_heap()) return NULL;
    unsigned b = bedrock_wasm_bin_of(need);
    /* Check matching bin: exact O(1) hit for small bins 0..15, bounded scan for large bins */
    BedrockWasmFreeNode *cur = bedrock_wasm_bins[b];
    if (b < 16u) {
        if (cur) {
            size_t csz = *bedrock_wasm_hdr(cur) & BEDROCK_WASM_SIZE_MASK;
            bedrock_wasm_bin_remove(cur);
            return bedrock_wasm_take_chunk(cur, csz, need);
        }
    } else {
        unsigned limit = (b == 63u) ? 4096u : 16u;
        for (unsigned i = 0; cur && i < limit; i++, cur = cur->next) {
            size_t csz = *bedrock_wasm_hdr(cur) & BEDROCK_WASM_SIZE_MASK;
            if (csz >= need) {
                bedrock_wasm_bin_remove(cur);
                return bedrock_wasm_take_chunk(cur, csz, need);
            }
        }
    }
    /* Check next non-empty strictly larger bin: guaranteed csz >= need in O(1) */
    if (b < 63u) {
        uint64_t avail = bedrock_wasm_binmap & (~(uint64_t)0u << (b + 1u));
        if (avail) {
            unsigned b2 = (unsigned)__builtin_ctzll(avail);
            BedrockWasmFreeNode *hit = bedrock_wasm_bins[b2];
            size_t csz = *bedrock_wasm_hdr(hit) & BEDROCK_WASM_SIZE_MASK;
            if (csz >= need) {
                bedrock_wasm_bin_remove(hit);
                return bedrock_wasm_take_chunk(hit, csz, need);
            }
        }
    }
    /* Grow from wilderness (extend topmost free chunk if present, else bump heap_top) */
    size_t top_hdr = *bedrock_wasm_hdr((void *)bedrock_wasm_heap_top);
    if (!(top_hdr & BEDROCK_WASM_PREV_INUSE)) {
        size_t wsz = *bedrock_wasm_prev_ftr((void *)bedrock_wasm_heap_top);
        void *w = (void *)(bedrock_wasm_heap_top - wsz);
        if (wsz >= need) {
            bedrock_wasm_bin_remove(w);
            return bedrock_wasm_take_chunk(w, wsz, need);
        }
        size_t extra = need - wsz;
        uintptr_t new_top = bedrock_wasm_heap_top + extra;
        if (new_top < bedrock_wasm_heap_top || !bedrock_wasm_ensure(new_top)) return NULL;
        bedrock_wasm_bin_remove(w);
        size_t w_prev_inuse = *bedrock_wasm_hdr(w) & BEDROCK_WASM_PREV_INUSE;
        bedrock_wasm_heap_top = new_top;
        *bedrock_wasm_hdr(w) = need | BEDROCK_WASM_INUSE | w_prev_inuse;
        *bedrock_wasm_hdr((void *)new_top) = BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
        return w;
    }
    uintptr_t p = bedrock_wasm_heap_top;
    uintptr_t new_top = p + need;
    if (new_top < p || !bedrock_wasm_ensure(new_top)) return NULL;
    bedrock_wasm_heap_top = new_top;
    *bedrock_wasm_hdr((void *)p) = need | BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
    *bedrock_wasm_hdr((void *)new_top) = BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
    return (void *)p;
}

static int posix_memalign(void **out, size_t align, size_t size) {
    if (align < 16u) align = 16u;
    size_t need = bedrock_wasm_round_chunk(size);
    if (need == 0) return 12;
    if (align <= 16u) {
        void *p = bedrock_wasm_alloc_raw(need);
        if (!p) return 12;
        *out = p;
        return 0;
    }
    /* Over-aligned request: allocate slack, split & free leading/trailing remainders
       so the returned pointer is a standard chunk with zero extra alignment header. */
    size_t slack = align + BEDROCK_WASM_MIN_CHUNK;
    if (need > (size_t)-1 - slack) return 12;
    void *raw = bedrock_wasm_alloc_raw(need + slack);
    if (!raw) return 12;
    size_t raw_hdr = *bedrock_wasm_hdr(raw);
    size_t raw_sz = raw_hdr & BEDROCK_WASM_SIZE_MASK;
    size_t raw_prev_inuse = raw_hdr & BEDROCK_WASM_PREV_INUSE;
    uintptr_t addr = (uintptr_t)raw;
    uintptr_t aligned = (addr + align - 1u) & ~(uintptr_t)(align - 1u);
    size_t prefix = (size_t)(aligned - addr);
    if (prefix > 0 && prefix < BEDROCK_WASM_MIN_CHUNK) {
        aligned += align;
        prefix = (size_t)(aligned - addr);
    }
    void *u = (void *)aligned;
    size_t usz = raw_sz - prefix;
    if (prefix > 0) {
        *bedrock_wasm_hdr(raw) = prefix | BEDROCK_WASM_INUSE | raw_prev_inuse;
        *bedrock_wasm_hdr(u) = usz | BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
        free(raw);
    }
    if (usz - need >= BEDROCK_WASM_MIN_CHUNK) {
        size_t u_prev = *bedrock_wasm_hdr(u) & BEDROCK_WASM_PREV_INUSE;
        *bedrock_wasm_hdr(u) = need | BEDROCK_WASM_INUSE | u_prev;
        void *tail = (void *)((uintptr_t)u + need);
        *bedrock_wasm_hdr(tail) = (usz - need) | BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
        free(tail);
    }
    *out = u;
    return 0;
}

static void *malloc(size_t size) {
    size_t need = bedrock_wasm_round_chunk(size);
    return need ? bedrock_wasm_alloc_raw(need) : NULL;
}
"#;

const WASM_PTHREAD_STUBS: &str = r#"typedef int pthread_once_t;
typedef int pthread_key_t;
#define PTHREAD_ONCE_INIT 0
static int pthread_once(pthread_once_t *once, void (*fn)(void)) { if (!*once) { *once = 1; fn(); } return 0; }
static int pthread_key_create(pthread_key_t *key, void (*dtor)(void *)) { (void)dtor; *key = 0; return 0; }
static int pthread_setspecific(pthread_key_t key, const void *v) { (void)key; (void)v; return 0; }
"#;

const BEDROCK_ALLOC_TRACKING_C: &str = r#"#ifdef BEDROCK_ALLOC_TRACKING
#include <stdatomic.h>
static _Atomic uint64_t bedrock_alloc_count = 0;
static _Atomic uint64_t bedrock_free_count = 0;
static _Atomic uint64_t bedrock_alloc_bytes = 0;
static _Atomic uint64_t bedrock_live_allocs = 0;
static inline void bedrock_track_alloc(size_t n) {
    atomic_fetch_add_explicit(&bedrock_alloc_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&bedrock_alloc_bytes, (uint64_t)n, memory_order_relaxed);
    atomic_fetch_add_explicit(&bedrock_live_allocs, 1, memory_order_relaxed);
}
static inline void bedrock_track_free(void) {
    atomic_fetch_add_explicit(&bedrock_free_count, 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&bedrock_live_allocs, 1, memory_order_relaxed);
}
static inline void bedrock_track_realloc(size_t n) {
    atomic_fetch_add_explicit(&bedrock_alloc_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&bedrock_free_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&bedrock_alloc_bytes, (uint64_t)n, memory_order_relaxed);
}
void bedrock_alloc_stats_reset(void) {
    atomic_store_explicit(&bedrock_alloc_count, 0, memory_order_seq_cst);
    atomic_store_explicit(&bedrock_free_count, 0, memory_order_seq_cst);
    atomic_store_explicit(&bedrock_alloc_bytes, 0, memory_order_seq_cst);
    atomic_store_explicit(&bedrock_live_allocs, 0, memory_order_seq_cst);
}
uint64_t bedrock_alloc_stats_count(void) {
    return atomic_load_explicit(&bedrock_alloc_count, memory_order_seq_cst);
}
uint64_t bedrock_alloc_stats_bytes(void) {
    return atomic_load_explicit(&bedrock_alloc_bytes, memory_order_seq_cst);
}
uint64_t bedrock_alloc_stats_live(void) {
    return atomic_load_explicit(&bedrock_live_allocs, memory_order_seq_cst);
}
#define BEDROCK_TRACK_ALLOC(n) bedrock_track_alloc((size_t)(n))
#define BEDROCK_TRACK_FREE() bedrock_track_free()
#define BEDROCK_TRACK_REALLOC(n) bedrock_track_realloc((size_t)(n))
#else
#define BEDROCK_TRACK_ALLOC(n) ((void)0)
#define BEDROCK_TRACK_FREE() ((void)0)
#define BEDROCK_TRACK_REALLOC(n) ((void)0)
#endif
"#;

const BEDROCK_POW2_ALIGN_C: &str = r#"static inline size_t bedrock_pow2_align(size_t al, size_t min_al) {
    if (al < min_al) al = min_al;
    if ((al & (al - 1)) != 0) {
        size_t p = min_al;
        while (p < al) {
            if (p > ((size_t)-1 >> 1)) abort();
            p <<= 1;
        }
        al = p;
    }
    return al;
}
"#;

const BEDROCK_ALLOC_C: &str = r#"static void *bedrock_alloc_uninit_raw(size_t n, size_t align) {
    size_t sz = (n == 0) ? 1 : n;
#ifdef BEDROCK_FREESTANDING_WASM
    size_t al = bedrock_pow2_align(align, sizeof(void *));
    void *ptr = NULL;
    if (posix_memalign(&ptr, al, sz) != 0) abort();
    return ptr;
#else
    size_t al = (align == 0) ? 1 : align;
    if (al <= _Alignof(max_align_t) && sz >= al) {
        void *ptr = malloc(sz);
        if (!ptr) abort();
        return ptr;
    }
    al = bedrock_pow2_align(al, sizeof(void *));
    void *ptr = NULL;
    if (posix_memalign(&ptr, al, sz) != 0) abort();
    return ptr;
#endif
}

void *bedrock_alloc_uninit(uint64_t size, uint64_t align) {
    if (size > (uint64_t)SIZE_MAX || align > (uint64_t)SIZE_MAX) abort();
    size_t sz = (size == 0) ? 1 : (size_t)size;
    void *ptr = bedrock_alloc_uninit_raw(sz, (size_t)align);
    BEDROCK_TRACK_ALLOC(sz);
    return ptr;
}

void *bedrock_try_alloc(uint64_t count, uint64_t stride, uint64_t align) {
    if (!stride || count > (uint64_t)PTRDIFF_MAX / stride || align > (uint64_t)SIZE_MAX) return NULL;
    size_t sz = count ? (size_t)(count * stride) : 1;
    size_t al = align ? (size_t)align : 1;
#ifndef BEDROCK_FREESTANDING_WASM
    if (al <= _Alignof(max_align_t) && sz >= al) {
        void *ptr = calloc(1, sz);
        if (ptr) BEDROCK_TRACK_ALLOC(sz);
        return ptr;
    }
#endif
    al = bedrock_pow2_align(al, sizeof(void *));
    void *ptr = NULL;
    if (posix_memalign(&ptr, al, sz) != 0) return NULL;
    memset(ptr, 0, sz);
    BEDROCK_TRACK_ALLOC(sz);
    return ptr;
}

void *bedrock_alloc(uint64_t size, uint64_t align) {
    void *ptr = bedrock_try_alloc(size, 1, align);
    if (!ptr) abort();
    return ptr;
}
"#;

const BEDROCK_REALLOC_C: &str = r#"void *bedrock_realloc(void *ptr, uint64_t old_size, uint64_t new_size, uint64_t align) {
    if (!ptr) {
        return bedrock_alloc_uninit(new_size, align);
    }
    if (new_size > (uint64_t)SIZE_MAX || align > (uint64_t)SIZE_MAX) abort();
#ifdef BEDROCK_FREESTANDING_WASM
    size_t sz = (new_size == 0) ? 1 : (size_t)new_size;
    size_t al = bedrock_pow2_align((size_t)align, 16u);
    size_t need = bedrock_wasm_round_chunk(sz);
    if (need == 0) abort();
    size_t h = *bedrock_wasm_hdr(ptr);
    size_t csz = h & BEDROCK_WASM_SIZE_MASK;
    size_t prev_inuse = h & BEDROCK_WASM_PREV_INUSE;
    size_t old_cap = csz - BEDROCK_WASM_W;
    if (((uintptr_t)ptr & (al - 1u)) == 0) {
        if (csz >= need) {
            if (csz - need >= BEDROCK_WASM_MIN_CHUNK) {
                *bedrock_wasm_hdr(ptr) = need | BEDROCK_WASM_INUSE | prev_inuse;
                void *tail = (void *)((uintptr_t)ptr + need);
                *bedrock_wasm_hdr(tail) = (csz - need) | BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
                free(tail);
            }
            BEDROCK_TRACK_REALLOC(sz);
            return ptr;
        }
        void *nxt = (void *)((uintptr_t)ptr + csz);
        size_t nh = *bedrock_wasm_hdr(nxt);
        if (!(nh & BEDROCK_WASM_INUSE)) {
            size_t nsz = nh & BEDROCK_WASM_SIZE_MASK;
            if (csz + nsz >= need) {
                bedrock_wasm_bin_remove(nxt);
                size_t tot = csz + nsz;
                void *after = (void *)((uintptr_t)ptr + tot);
                *bedrock_wasm_hdr(after) |= BEDROCK_WASM_PREV_INUSE;
                *bedrock_wasm_hdr(ptr) = tot | BEDROCK_WASM_INUSE | prev_inuse;
                if (tot - need >= BEDROCK_WASM_MIN_CHUNK) {
                    *bedrock_wasm_hdr(ptr) = need | BEDROCK_WASM_INUSE | prev_inuse;
                    void *tail = (void *)((uintptr_t)ptr + need);
                    *bedrock_wasm_hdr(tail) = (tot - need) | BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
                    free(tail);
                }
                BEDROCK_TRACK_REALLOC(sz);
                return ptr;
            }
            if ((uintptr_t)nxt + nsz == bedrock_wasm_heap_top) {
                size_t extra = need - (csz + nsz);
                uintptr_t new_top = bedrock_wasm_heap_top + extra;
                if (new_top >= bedrock_wasm_heap_top && bedrock_wasm_ensure(new_top)) {
                    bedrock_wasm_bin_remove(nxt);
                    bedrock_wasm_heap_top = new_top;
                    *bedrock_wasm_hdr(ptr) = need | BEDROCK_WASM_INUSE | prev_inuse;
                    *bedrock_wasm_hdr((void *)new_top) = BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
                    BEDROCK_TRACK_REALLOC(sz);
                    return ptr;
                }
            }
        } else if ((uintptr_t)ptr + csz == bedrock_wasm_heap_top) {
            size_t extra = need - csz;
            uintptr_t new_top = bedrock_wasm_heap_top + extra;
            if (new_top >= bedrock_wasm_heap_top && bedrock_wasm_ensure(new_top)) {
                bedrock_wasm_heap_top = new_top;
                *bedrock_wasm_hdr(ptr) = need | BEDROCK_WASM_INUSE | prev_inuse;
                *bedrock_wasm_hdr((void *)new_top) = BEDROCK_WASM_INUSE | BEDROCK_WASM_PREV_INUSE;
                BEDROCK_TRACK_REALLOC(sz);
                return ptr;
            }
        }
    }
    void *np = bedrock_alloc_uninit_raw(sz, (size_t)align);
    size_t copy_n = old_cap;
    if (old_size < (uint64_t)copy_n) copy_n = (size_t)old_size;
    if (sz < copy_n) copy_n = sz;
    if (copy_n > 0) {
        memcpy(np, ptr, copy_n);
    }
    free(ptr);
    BEDROCK_TRACK_REALLOC(sz);
    return np;
#else
    size_t sz = (new_size == 0) ? 1 : (size_t)new_size;
    size_t al = (align == 0) ? 1 : (size_t)align;
    if (al <= _Alignof(max_align_t) && sz >= al) {
        void *np = realloc(ptr, sz);
        if (!np) abort();
        BEDROCK_TRACK_REALLOC(sz);
        return np;
    }
    void *np = bedrock_alloc_uninit_raw(sz, (size_t)align);
    uint64_t copy_n = (old_size < new_size) ? old_size : new_size;
    if (copy_n > 0) {
        memcpy(np, ptr, (size_t)copy_n);
    }
    free(ptr);
    BEDROCK_TRACK_REALLOC(sz);
    return np;
#endif
}
"#;

const ARENA_C: &str = r#"typedef struct BedrockArenaChunk {
    struct BedrockArenaChunk *next;
    size_t cap;
    size_t used;
    uint8_t data[];
} BedrockArenaChunk;
typedef struct BedrockArena {
    BedrockArenaChunk *head;
    size_t next_cap;
} BedrockArena;
static BedrockArenaChunk *bedrock_arena_new_chunk(size_t min_cap) {
    size_t cap = (min_cap < 4096u) ? 4096u : min_cap;
    if (cap > SIZE_MAX - sizeof(BedrockArenaChunk)) abort();
    size_t total = sizeof(BedrockArenaChunk) + cap;
    BedrockArenaChunk *c = (BedrockArenaChunk *)malloc(total);
    if (!c) abort();
    BEDROCK_TRACK_ALLOC(total);
    c->next = NULL; c->cap = cap; c->used = 0;
    return c;
}
void *bedrock_arena_create(void) {
    BedrockArena *a = (BedrockArena *)malloc(sizeof(BedrockArena));
    if (!a) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockArena));
    a->next_cap = 4096u;
    a->head = bedrock_arena_new_chunk(a->next_cap);
    a->next_cap = 8192u;
    return (void *)a;
}
void *bedrock_arena_alloc_uninit(void *arena_ptr, uint64_t size, uint64_t align) {
    BedrockArena *a = (BedrockArena *)arena_ptr;
    if (size > (uint64_t)SIZE_MAX || align > (uint64_t)SIZE_MAX) abort();
    size_t sz = (size == 0) ? 1 : (size_t)size;
    size_t al = bedrock_pow2_align((size_t)align, 1);
    uintptr_t mask = (uintptr_t)(al - 1);
    BedrockArenaChunk *c = a->head;
    uintptr_t base = (uintptr_t)(c->data + c->used);
    uintptr_t aligned = (base + mask) & ~mask;
    size_t pad = (size_t)(aligned - base);
    size_t avail = c->cap - c->used;
    if (pad > avail || sz > avail - pad) {
        size_t need = sz + (al - 1);
        if (need < sz) abort();
        int oversized = (need > a->next_cap);
        size_t cap = oversized ? need : a->next_cap;
        BedrockArenaChunk *nc = bedrock_arena_new_chunk(cap);
        if (a->next_cap < 1048576u) {
            size_t doubled = a->next_cap << 1;
            a->next_cap = (doubled > 1048576u) ? 1048576u : doubled;
        }
        if (oversized) {
            nc->next = c->next;
            c->next = nc;
        } else {
            nc->next = c;
            a->head = nc;
        }
        c = nc;
        base = (uintptr_t)(c->data);
        aligned = (base + mask) & ~mask;
        pad = (size_t)(aligned - base);
        if (pad > c->cap || sz > c->cap - pad) abort();
    }
    void *res = (void *)aligned;
    c->used += pad + sz;
    return res;
}
void *bedrock_arena_alloc(void *arena_ptr, uint64_t size, uint64_t align) {
    size_t sz = (size == 0) ? 1 : (size_t)size;
    void *res = bedrock_arena_alloc_uninit(arena_ptr, size, align);
    memset(res, 0, sz);
    return res;
}
void bedrock_arena_destroy(void *arena_ptr) {
    BedrockArena *a = (BedrockArena *)arena_ptr;
    if (!a) return;
    BedrockArenaChunk *c = a->head;
    while (c) { BedrockArenaChunk *next = c->next; BEDROCK_TRACK_FREE(); free(c); c = next; }
    BEDROCK_TRACK_FREE();
    free(a);
}
"#;

const EPOCH_C: &str = r#"#define BEDROCK_MAX_EPOCH_THREADS 256
#define BEDROCK_EPOCH_SCAN_EVERY 64
#define BEDROCK_EPOCH_NODE_POOL 512
typedef struct {
    _Atomic uint64_t epoch;
    _Atomic uint32_t active;
    uint32_t depth;
    uint8_t _pad[112];
} __attribute__((aligned(128))) BedrockEpochSlot;
typedef struct BedrockRetiredNode {
    void *ptr;
    void (*drop_fn)(void *);
    uint64_t retire_epoch;
    struct BedrockRetiredNode *next;
} BedrockRetiredNode;
typedef struct {
    BedrockRetiredNode *head;
    BedrockRetiredNode *tail;
    BedrockRetiredNode *pool;
    uint32_t pool_len;
    uint32_t in_reclaim;
    uint64_t since_scan;
    uint8_t _pad[88];
} __attribute__((aligned(128))) BedrockEpochLimbo;
typedef struct BedrockOrphanChain {
    BedrockRetiredNode *head;
    struct BedrockOrphanChain *next;
} BedrockOrphanChain;
static BedrockEpochSlot bedrock_epoch_slots[BEDROCK_MAX_EPOCH_THREADS];
static BedrockEpochLimbo bedrock_epoch_limbos[BEDROCK_MAX_EPOCH_THREADS];
static _Atomic uint32_t bedrock_slot_hwm __attribute__((aligned(128))) = 0;
static _Atomic uint64_t bedrock_global_epoch __attribute__((aligned(128))) = 1;
static _Atomic(BedrockOrphanChain *) bedrock_epoch_orphans __attribute__((aligned(128))) = NULL;
static _Atomic uint64_t bedrock_epoch_retired_count __attribute__((aligned(128))) = 0;
static _Atomic uint64_t bedrock_epoch_reclaimed_count = 0;
static pthread_once_t bedrock_epoch_once = PTHREAD_ONCE_INIT;
static pthread_key_t bedrock_epoch_tls_key;
static _Thread_local BedrockEpochSlot *bedrock_tls_slot = NULL;
static inline BedrockEpochLimbo *bedrock_epoch_limbo_of(BedrockEpochSlot *slot) {
    return &bedrock_epoch_limbos[slot - bedrock_epoch_slots];
}
static uint64_t bedrock_epoch_min_pin(void) {
    uint64_t min_pin = UINT64_MAX;
    uint32_t nslots = atomic_load_explicit(&bedrock_slot_hwm, memory_order_acquire);
    for (uint32_t i = 0; i < nslots; i++) {
        uint64_t e = atomic_load_explicit(&bedrock_epoch_slots[i].epoch, memory_order_seq_cst);
        if (e < min_pin) min_pin = e;
    }
    return min_pin;
}
static uint64_t bedrock_epoch_free_chain(BedrockRetiredNode *n, BedrockEpochLimbo *lb) {
    uint64_t freed = 0;
    while (n) {
        BedrockRetiredNode *next = n->next;
        if (n->drop_fn) n->drop_fn(n->ptr); else free(n->ptr);
        if (lb && lb->pool_len < BEDROCK_EPOCH_NODE_POOL) {
            n->next = lb->pool; lb->pool = n; lb->pool_len++;
        } else { free(n); }
        freed++;
        n = next;
    }
    if (freed > 0) atomic_fetch_add_explicit(&bedrock_epoch_reclaimed_count, freed, memory_order_release);
    return freed;
}
static BedrockRetiredNode *bedrock_epoch_split_old(BedrockRetiredNode *head, uint64_t min_pin, BedrockRetiredNode **rest) {
    if (!head || head->retire_epoch >= min_pin) { *rest = head; return NULL; }
    BedrockRetiredNode *last = head;
    while (last->next && last->next->retire_epoch < min_pin) last = last->next;
    *rest = last->next; last->next = NULL;
    return head;
}
static void bedrock_epoch_push_orphan(BedrockOrphanChain *c) {
    BedrockOrphanChain *old_head = atomic_load_explicit(&bedrock_epoch_orphans, memory_order_relaxed);
    do { c->next = old_head; } while (!atomic_compare_exchange_weak_explicit(
        &bedrock_epoch_orphans, &old_head, c, memory_order_release, memory_order_relaxed));
}
static uint64_t bedrock_epoch_reclaim_orphans(BedrockEpochLimbo *lb, uint64_t min_pin) {
    if (!atomic_load_explicit(&bedrock_epoch_orphans, memory_order_relaxed)) return 0;
    BedrockOrphanChain *chains = atomic_exchange_explicit(&bedrock_epoch_orphans, NULL, memory_order_acq_rel);
    uint64_t freed = 0;
    while (chains) {
        BedrockOrphanChain *next = chains->next;
        BedrockRetiredNode *rest = NULL;
        BedrockRetiredNode *old = bedrock_epoch_split_old(chains->head, min_pin, &rest);
        chains->head = rest;
        if (rest) bedrock_epoch_push_orphan(chains); else free(chains);
        freed += bedrock_epoch_free_chain(old, lb);
        chains = next;
    }
    return freed;
}
static uint64_t bedrock_epoch_reclaim_limbo(BedrockEpochLimbo *lb) {
    if (lb->in_reclaim) return 0;
    lb->since_scan = 0;
    int have_orphans = atomic_load_explicit(&bedrock_epoch_orphans, memory_order_relaxed) != NULL;
    if (!lb->head && !have_orphans) return 0;
    uint64_t min_pin = bedrock_epoch_min_pin();
    uint64_t freed = 0;
    lb->in_reclaim = 1;
    if (lb->head && lb->head->retire_epoch < min_pin) {
        BedrockRetiredNode *rest = NULL;
        BedrockRetiredNode *old = bedrock_epoch_split_old(lb->head, min_pin, &rest);
        lb->head = rest;
        if (!rest) lb->tail = NULL;
        freed += bedrock_epoch_free_chain(old, lb);
    }
    if (have_orphans) freed += bedrock_epoch_reclaim_orphans(lb, min_pin);
    lb->in_reclaim = 0;
    return freed;
}
static void bedrock_epoch_release_pool(BedrockEpochLimbo *lb) {
    while (lb->pool) {
        BedrockRetiredNode *n = lb->pool;
        lb->pool = n->next;
        free(n);
    }
    lb->pool_len = 0;
}

#ifndef BEDROCK_FREESTANDING_WASM
/* dlclose can precede the host thread's exit. Unregister our destructor
   before its code disappears and release the unloading thread's cache.
   Workers using the library must finish before unload. Do not run pending
   user drops or touch another thread's limbo during process teardown. */
__attribute__((destructor)) static void bedrock_epoch_unload(void) {
    if (atomic_load_explicit(&bedrock_slot_hwm, memory_order_acquire) == 0) return;
    pthread_key_delete(bedrock_epoch_tls_key);
    if (bedrock_tls_slot) bedrock_epoch_release_pool(bedrock_epoch_limbo_of(bedrock_tls_slot));
}
#endif

static void bedrock_epoch_thread_cleanup(void *arg) {
    BedrockEpochSlot *slot = (BedrockEpochSlot *)arg;
    if (!slot) return;
    BedrockEpochLimbo *lb = bedrock_epoch_limbo_of(slot);
    slot->depth = 0;
    atomic_store_explicit(&slot->epoch, UINT64_MAX, memory_order_release);
    bedrock_tls_slot = NULL;
    lb->in_reclaim = 0;
    (void)bedrock_epoch_reclaim_limbo(lb);
    if (lb->head) {
        BedrockOrphanChain *c = (BedrockOrphanChain *)malloc(sizeof(BedrockOrphanChain));
        if (!c) abort();
        c->head = lb->head; c->next = NULL;
        bedrock_epoch_push_orphan(c);
    }
    lb->head = NULL; lb->tail = NULL;
    bedrock_epoch_release_pool(lb);
    lb->since_scan = 0;
    atomic_store_explicit(&slot->active, 0, memory_order_release);
}
static void bedrock_epoch_init_once(void) {
    for (uint32_t i = 0; i < BEDROCK_MAX_EPOCH_THREADS; i++) {
        atomic_init(&bedrock_epoch_slots[i].epoch, UINT64_MAX);
        atomic_init(&bedrock_epoch_slots[i].active, 0);
        bedrock_epoch_slots[i].depth = 0;
    }
    if (pthread_key_create(&bedrock_epoch_tls_key, bedrock_epoch_thread_cleanup) != 0) abort();
}
static BedrockEpochSlot *bedrock_epoch_get_slot(void) {
    BedrockEpochSlot *slot = bedrock_tls_slot;
    if (slot) return slot;
    pthread_once(&bedrock_epoch_once, bedrock_epoch_init_once);
    for (uint32_t i = 0; i < BEDROCK_MAX_EPOCH_THREADS; i++) {
        uint32_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &bedrock_epoch_slots[i].active, &expected, 1,
                memory_order_acq_rel, memory_order_relaxed)) {
            slot = &bedrock_epoch_slots[i];
            slot->depth = 0;
            atomic_store_explicit(&slot->epoch, UINT64_MAX, memory_order_release);
            uint32_t hwm = atomic_load_explicit(&bedrock_slot_hwm, memory_order_relaxed);
            while (i + 1 > hwm) {
                if (atomic_compare_exchange_weak_explicit(
                        &bedrock_slot_hwm, &hwm, i + 1,
                        memory_order_release, memory_order_relaxed)) break;
            }
            bedrock_tls_slot = slot;
            if (pthread_setspecific(bedrock_epoch_tls_key, slot) != 0) abort();
            return slot;
        }
    }
    abort();
}
void bedrock_epoch_enter(void) {
    BedrockEpochSlot *slot = bedrock_epoch_get_slot();
    if (slot->depth == 0) {
        uint64_t g = atomic_load_explicit(&bedrock_global_epoch, memory_order_seq_cst);
        atomic_exchange_explicit(&slot->epoch, g, memory_order_seq_cst);
    }
    slot->depth++;
}
void bedrock_epoch_exit(void) {
    BedrockEpochSlot *slot = bedrock_tls_slot;
    if (!slot || slot->depth == 0) return;
    slot->depth--;
    if (slot->depth == 0) {
        atomic_store_explicit(&slot->epoch, UINT64_MAX, memory_order_release);
        BedrockEpochLimbo *lb = bedrock_epoch_limbo_of(slot);
        if (lb->head || atomic_load_explicit(&bedrock_epoch_orphans, memory_order_relaxed))
            (void)bedrock_epoch_reclaim_limbo(lb);
    }
}
void bedrock_epoch_retire(void *ptr, void (*drop_fn)(void *)) {
    if (!ptr) return;
    atomic_fetch_add_explicit(&bedrock_epoch_retired_count, 1, memory_order_relaxed);
    BedrockEpochSlot *slot = bedrock_epoch_get_slot();
    BedrockEpochLimbo *lb = bedrock_epoch_limbo_of(slot);
    BedrockRetiredNode *node = lb->pool;
    if (node) { lb->pool = node->next; lb->pool_len--; }
    else { node = (BedrockRetiredNode *)malloc(sizeof(BedrockRetiredNode)); if (!node) abort(); }
    node->ptr = ptr; node->drop_fn = drop_fn; node->next = NULL;
    node->retire_epoch = atomic_fetch_add_explicit(&bedrock_global_epoch, 1, memory_order_seq_cst);
    if (lb->tail) lb->tail->next = node; else lb->head = node;
    lb->tail = node;
    if (++lb->since_scan >= BEDROCK_EPOCH_SCAN_EVERY) (void)bedrock_epoch_reclaim_limbo(lb);
}
void bedrock_epoch_reclaim(void) {
    BedrockEpochSlot *slot = bedrock_tls_slot;
    if (slot) {
        BedrockEpochLimbo *lb = bedrock_epoch_limbo_of(slot);
        for (int pass = 0; pass < 64; pass++) if (bedrock_epoch_reclaim_limbo(lb) == 0) break;
    } else {
        for (int pass = 0; pass < 64; pass++) if (bedrock_epoch_reclaim_orphans(NULL, bedrock_epoch_min_pin()) == 0) break;
    }
}
void bedrock_epoch_stats(uint64_t *out_retired, uint64_t *out_reclaimed) {
    if (out_retired) *out_retired = atomic_load_explicit(&bedrock_epoch_retired_count, memory_order_acquire);
    if (out_reclaimed) *out_reclaimed = atomic_load_explicit(&bedrock_epoch_reclaimed_count, memory_order_acquire);
}
"#;

const MPSC_C: &str = r#"typedef struct BedrockMpscNode { _Atomic(struct BedrockMpscNode *) next; void *payload; } BedrockMpscNode;
typedef struct BedrockMpscQueue { _Atomic(BedrockMpscNode *) head; BedrockMpscNode *tail; BedrockMpscNode stub; } BedrockMpscQueue;
void *bedrock_mpsc_create(void) {
    BedrockMpscQueue *q = (BedrockMpscQueue *)malloc(sizeof(BedrockMpscQueue));
    if (!q) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockMpscQueue));
    atomic_init(&q->stub.next, NULL); q->stub.payload = NULL;
    atomic_init(&q->head, &q->stub); q->tail = &q->stub;
    return (void *)q;
}
void bedrock_mpsc_push(void *queue_ptr, void *payload) {
    BedrockMpscQueue *q = (BedrockMpscQueue *)queue_ptr;
    BedrockMpscNode *node = (BedrockMpscNode *)malloc(sizeof(BedrockMpscNode));
    if (!node) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockMpscNode));
    atomic_init(&node->next, NULL); node->payload = payload;
    BedrockMpscNode *prev = atomic_exchange_explicit(&q->head, node, memory_order_acq_rel);
    atomic_store_explicit(&prev->next, node, memory_order_release);
}
void *bedrock_mpsc_pop(void *queue_ptr) {
    BedrockMpscQueue *q = (BedrockMpscQueue *)queue_ptr;
    BedrockMpscNode *tail = q->tail;
    BedrockMpscNode *next = atomic_load_explicit(&tail->next, memory_order_acquire);
    if (!next) {
        if (atomic_load_explicit(&q->head, memory_order_acquire) == tail) return NULL;
        do { next = atomic_load_explicit(&tail->next, memory_order_acquire); } while (!next);
    }
    void *payload = next->payload;
    q->tail = next;
    if (tail != &q->stub) { BEDROCK_TRACK_FREE(); free(tail); }
    return payload;
}
void bedrock_mpsc_destroy(void *queue_ptr) {
    BedrockMpscQueue *q = (BedrockMpscQueue *)queue_ptr;
    if (!q) return;
    BedrockMpscNode *cur = q->tail;
    while (cur) {
        BedrockMpscNode *next = atomic_load_explicit(&cur->next, memory_order_acquire);
        if (cur != &q->stub) { BEDROCK_TRACK_FREE(); free(cur); }
        cur = next;
    }
    BEDROCK_TRACK_FREE();
    free(q);
}
"#;

const SUSPEND_C: &str = r#"typedef void (*BedrockYieldHookFn)(void *ctx);
static _Thread_local BedrockYieldHookFn bedrock_tls_yield_fn = NULL;
static _Thread_local void *bedrock_tls_yield_ctx = NULL;
static _Thread_local uint64_t bedrock_tls_yield_count = 0;
void bedrock_set_yield_hook(BedrockYieldHookFn fn, void *ctx) { bedrock_tls_yield_fn = fn; bedrock_tls_yield_ctx = ctx; }
void bedrock_suspend_yield(void) { bedrock_tls_yield_count++; if (bedrock_tls_yield_fn) bedrock_tls_yield_fn(bedrock_tls_yield_ctx); }
"#;

const WORKER_C: &str = r#"typedef int (*BedrockTaskFn)(void *frame);
typedef struct BedrockWorkerTask { BedrockTaskFn fn; void *frame; struct BedrockWorkerTask *next; } BedrockWorkerTask;
typedef struct BedrockWorker { void *inbox; BedrockWorkerTask *run_head; BedrockWorkerTask *run_tail; uint64_t ticks_executed; uint64_t yields_observed; } BedrockWorker;
static void bedrock_worker_yield_cb(void *ctx) { BedrockWorker *w = (BedrockWorker *)ctx; if (w) w->yields_observed++; }
static void bedrock_worker_push_local(BedrockWorker *w, BedrockWorkerTask *t) {
    t->next = NULL;
    if (w->run_tail) { w->run_tail->next = t; w->run_tail = t; }
    else { w->run_head = t; w->run_tail = t; }
}
static void bedrock_worker_drain_inbox(BedrockWorker *w) {
    for (;;) { BedrockWorkerTask *t = (BedrockWorkerTask *)bedrock_mpsc_pop(w->inbox); if (!t) break; bedrock_worker_push_local(w, t); }
}
void *bedrock_worker_create(void) {
    BedrockWorker *w = (BedrockWorker *)malloc(sizeof(BedrockWorker));
    if (!w) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockWorker));
    w->inbox = bedrock_mpsc_create(); w->run_head = NULL; w->run_tail = NULL;
    w->ticks_executed = 0; w->yields_observed = 0;
    return (void *)w;
}
void bedrock_worker_destroy(void *worker_ptr) {
    BedrockWorker *w = (BedrockWorker *)worker_ptr;
    if (!w) return;
    bedrock_worker_drain_inbox(w);
    BedrockWorkerTask *t = w->run_head;
    while (t) { BedrockWorkerTask *next = t->next; BEDROCK_TRACK_FREE(); free(t); t = next; }
    bedrock_mpsc_destroy(w->inbox);
    BEDROCK_TRACK_FREE();
    free(w);
}
void bedrock_worker_enqueue(void *worker_ptr, BedrockTaskFn fn, void *frame) {
    BedrockWorker *w = (BedrockWorker *)worker_ptr;
    if (!w || !fn) return;
    BedrockWorkerTask *t = (BedrockWorkerTask *)malloc(sizeof(BedrockWorkerTask));
    if (!t) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockWorkerTask));
    t->fn = fn; t->frame = frame; t->next = NULL;
    bedrock_mpsc_push(w->inbox, (void *)t);
}
int bedrock_worker_tick(void *worker_ptr) {
    BedrockWorker *w = (BedrockWorker *)worker_ptr;
    if (!w) return 0;
    bedrock_worker_drain_inbox(w);
    BedrockWorkerTask *t = w->run_head;
    if (!t) return 0;
    w->run_head = t->next; if (!w->run_head) w->run_tail = NULL; t->next = NULL;
    BedrockYieldHookFn prev_fn = bedrock_tls_yield_fn; void *prev_ctx = bedrock_tls_yield_ctx;
    bedrock_tls_yield_fn = bedrock_worker_yield_cb; bedrock_tls_yield_ctx = (void *)w;
    int rc = t->fn(t->frame);
    bedrock_tls_yield_fn = prev_fn; bedrock_tls_yield_ctx = prev_ctx;
    w->ticks_executed++;
    if (rc == 1) bedrock_worker_push_local(w, t); else { BEDROCK_TRACK_FREE(); free(t); }
    return 1;
}
uint64_t bedrock_worker_run(void *worker_ptr, uint64_t max_ticks) {
    uint64_t ran = 0;
    while (max_ticks == 0 || ran < max_ticks) { if (!bedrock_worker_tick(worker_ptr)) break; ran++; }
    return ran;
}
"#;

const FIBER_C: &str = r#"typedef int64_t (*BedrockWaitHookFn)(uint64_t wait_token, void *ctx);
typedef void (*BedrockFiberFn)(void *arg);
typedef void (*BedrockFiberTlsHookFn)(uint64_t *slots4);
static _Atomic(BedrockWaitHookFn) bedrock_global_wait_fn = NULL;
static _Atomic(void *) bedrock_global_wait_ctx = NULL;
static _Atomic(BedrockFiberTlsHookFn) bedrock_fiber_tls_save_fn = NULL;
static _Atomic(BedrockFiberTlsHookFn) bedrock_fiber_tls_restore_fn = NULL;
void bedrock_set_wait_hook(BedrockWaitHookFn fn, void *ctx) {
    atomic_store_explicit(&bedrock_global_wait_ctx, ctx, memory_order_release);
    atomic_store_explicit(&bedrock_global_wait_fn, fn, memory_order_release);
}
void bedrock_fiber_set_tls_hooks(BedrockFiberTlsHookFn save_fn, BedrockFiberTlsHookFn restore_fn) {
    atomic_store_explicit(&bedrock_fiber_tls_save_fn, save_fn, memory_order_release);
    atomic_store_explicit(&bedrock_fiber_tls_restore_fn, restore_fn, memory_order_release);
}
#if !defined(__wasm__) && (defined(__aarch64__) || defined(__x86_64__))
#if defined(__SANITIZE_ADDRESS__) || (defined(__has_feature) && __has_feature(address_sanitizer))
#define BEDROCK_FIBER_ASAN 1
extern void __sanitizer_start_switch_fiber(void **fake_stack_save, const void *bottom, size_t size);
extern void __sanitizer_finish_switch_fiber(void *fake_stack_save, const void **bottom_old, size_t *size_old);
#endif
#if defined(__SANITIZE_THREAD__) || (defined(__has_feature) && __has_feature(thread_sanitizer))
#define BEDROCK_FIBER_TSAN 1
extern void *__tsan_get_current_fiber(void);
extern void *__tsan_create_fiber(unsigned flags);
extern void  __tsan_destroy_fiber(void *fiber);
extern void  __tsan_switch_to_fiber(void *fiber, unsigned flags);
#endif
typedef struct BedrockFiberCtx { uint64_t regs[22]; } __attribute__((aligned(16))) BedrockFiberCtx;
typedef struct BedrockFiber {
    BedrockFiberCtx ctx; BedrockFiberCtx caller_ctx;
    uint8_t *stack_base; size_t stack_size;
    BedrockFiberFn fn; void *arg;
    uint64_t wait_token; int64_t resume_val; int32_t done; int32_t started;
    uint64_t tls_slots[4];
#ifdef BEDROCK_FIBER_ASAN
    const void *caller_stack_bottom; size_t caller_stack_size;
#endif
#ifdef BEDROCK_FIBER_TSAN
    void *tsan_fiber; void *caller_tsan;
#endif
} BedrockFiber;
static _Thread_local BedrockFiber *bedrock_tls_cur_fiber = NULL;
extern void bedrock_fiber_swap(BedrockFiberCtx *from, BedrockFiberCtx *to);
extern void bedrock_fiber_trampoline(void);
#if defined(__APPLE__)
#define BEDROCK_ASM_SYM(name) "_" #name
#else
#define BEDROCK_ASM_SYM(name) #name
#endif
#if defined(__aarch64__)
__asm__(
    ".text\n.p2align 2\n.globl " BEDROCK_ASM_SYM(bedrock_fiber_swap) "\n"
    BEDROCK_ASM_SYM(bedrock_fiber_swap) ":\n"
    "    stp x19, x20, [x0, #0]\n    stp x21, x22, [x0, #16]\n    stp x23, x24, [x0, #32]\n"
    "    stp x25, x26, [x0, #48]\n    stp x27, x28, [x0, #64]\n    stp x29, x30, [x0, #80]\n"
    "    mov x9, sp\n    str x9, [x0, #96]\n    stp d8,  d9,  [x0, #104]\n"
    "    stp d10, d11, [x0, #120]\n    stp d12, d13, [x0, #136]\n    stp d14, d15, [x0, #152]\n"
    "    ldp x19, x20, [x1, #0]\n    ldp x21, x22, [x1, #16]\n    ldp x23, x24, [x1, #32]\n"
    "    ldp x25, x26, [x1, #48]\n    ldp x27, x28, [x1, #64]\n    ldp x29, x30, [x1, #80]\n"
    "    ldr x9, [x1, #96]\n    mov sp, x9\n    ldp d8,  d9,  [x1, #104]\n"
    "    ldp d10, d11, [x1, #120]\n    ldp d12, d13, [x1, #136]\n    ldp d14, d15, [x1, #152]\n"
    "    ret\n.p2align 2\n.globl " BEDROCK_ASM_SYM(bedrock_fiber_trampoline) "\n"
    BEDROCK_ASM_SYM(bedrock_fiber_trampoline) ":\n"
    "    mov x0, x19\n    mov x29, #0\n    mov x30, #0\n    b " BEDROCK_ASM_SYM(bedrock_fiber_entry) "\n"
);
#elif defined(__x86_64__)
__asm__(
    ".text\n.p2align 4\n.globl " BEDROCK_ASM_SYM(bedrock_fiber_swap) "\n"
    BEDROCK_ASM_SYM(bedrock_fiber_swap) ":\n"
    "    movq %rbx, 0(%rdi)\n    movq %rbp, 8(%rdi)\n    movq %r12, 16(%rdi)\n"
    "    movq %r13, 24(%rdi)\n    movq %r14, 32(%rdi)\n    movq %r15, 40(%rdi)\n"
    "    movq (%rsp), %rcx\n    movq %rcx, 48(%rdi)\n    leaq 8(%rsp), %rcx\n    movq %rcx, 56(%rdi)\n"
    "    movq 0(%rsi), %rbx\n    movq 8(%rsi), %rbp\n    movq 16(%rsi), %r12\n"
    "    movq 24(%rsi), %r13\n    movq 32(%rsi), %r14\n    movq 40(%rsi), %r15\n"
    "    movq 56(%rsi), %rsp\n    movq 48(%rsi), %rcx\n    jmp *%rcx\n"
    ".p2align 4\n.globl " BEDROCK_ASM_SYM(bedrock_fiber_trampoline) "\n"
    BEDROCK_ASM_SYM(bedrock_fiber_trampoline) ":\n"
    "    movq %r12, %rdi\n    xorl %ebp, %ebp\n    call " BEDROCK_ASM_SYM(bedrock_fiber_entry) "\n    ud2\n"
);
#endif
__attribute__((used, noinline))
void bedrock_fiber_entry(BedrockFiber *f) {
#ifdef BEDROCK_FIBER_ASAN
    __sanitizer_finish_switch_fiber(NULL, &f->caller_stack_bottom, &f->caller_stack_size);
#endif
    f->fn(f->arg);
    f->done = 1; f->wait_token = 0;
#ifdef BEDROCK_FIBER_TSAN
    __tsan_switch_to_fiber(f->caller_tsan, 0);
#endif
#ifdef BEDROCK_FIBER_ASAN
    __sanitizer_start_switch_fiber(NULL, f->caller_stack_bottom, f->caller_stack_size);
#endif
    bedrock_fiber_swap(&f->ctx, &f->caller_ctx);
    abort();
}
static void bedrock_fiber_init_ctx(BedrockFiber *f) {
    memset(&f->ctx, 0, sizeof(f->ctx));
    uintptr_t top = ((uintptr_t)(f->stack_base + f->stack_size)) & ~(uintptr_t)15;
#if defined(__aarch64__)
    f->ctx.regs[0] = (uint64_t)(uintptr_t)f;
    f->ctx.regs[11] = (uint64_t)(uintptr_t)&bedrock_fiber_trampoline;
    f->ctx.regs[12] = (uint64_t)top;
#elif defined(__x86_64__)
    f->ctx.regs[2] = (uint64_t)(uintptr_t)f;
    f->ctx.regs[6] = (uint64_t)(uintptr_t)&bedrock_fiber_trampoline;
    f->ctx.regs[7] = (uint64_t)top;
#endif
    f->wait_token = 0; f->resume_val = 0; f->done = 0; f->started = 0;
    memset(f->tls_slots, 0, sizeof(f->tls_slots));
}
void *bedrock_fiber_create(BedrockFiberFn fn, void *arg, uint64_t stack_bytes) {
    size_t sz = (stack_bytes < 65536) ? 65536 : (size_t)stack_bytes;
    sz = (sz + 4095) & ~(size_t)4095;
    BedrockFiber *f = (BedrockFiber *)calloc(1, sizeof(BedrockFiber));
    if (!f) abort();
    BEDROCK_TRACK_ALLOC(sizeof(BedrockFiber));
    void *stk = NULL;
    if (posix_memalign(&stk, 4096, sz) != 0) abort();
    BEDROCK_TRACK_ALLOC(sz);
    f->stack_base = (uint8_t *)stk; f->stack_size = sz; f->fn = fn; f->arg = arg;
#ifdef BEDROCK_FIBER_TSAN
    f->tsan_fiber = __tsan_create_fiber(0);
#endif
    bedrock_fiber_init_ctx(f);
    return (void *)f;
}
void bedrock_fiber_reset(void *fiber_ptr, BedrockFiberFn fn, void *arg) {
    BedrockFiber *f = (BedrockFiber *)fiber_ptr;
    if (!f) return;
    f->fn = fn; f->arg = arg;
#ifdef BEDROCK_FIBER_TSAN
    if (f->tsan_fiber) __tsan_destroy_fiber(f->tsan_fiber);
    f->tsan_fiber = __tsan_create_fiber(0);
#endif
    bedrock_fiber_init_ctx(f);
}
void bedrock_fiber_destroy(void *fiber_ptr) {
    BedrockFiber *f = (BedrockFiber *)fiber_ptr;
    if (!f) return;
#ifdef BEDROCK_FIBER_TSAN
    if (f->tsan_fiber) __tsan_destroy_fiber(f->tsan_fiber);
#endif
    BEDROCK_TRACK_FREE(); free(f->stack_base);
    BEDROCK_TRACK_FREE(); free(f);
}
int32_t bedrock_fiber_in_fiber(void) { return bedrock_tls_cur_fiber != NULL ? 1 : 0; }
int32_t bedrock_fiber_resume(void *fiber_ptr, int64_t resume_val, uint64_t *out_wait_token) {
    BedrockFiber *f = (BedrockFiber *)fiber_ptr;
    if (!f || f->done) { if (out_wait_token) *out_wait_token = 0; return 0; }
    f->resume_val = resume_val; f->wait_token = 0; f->started = 1;
    uint64_t saved_caller_tls[4] = {0, 0, 0, 0};
    BedrockFiberTlsHookFn save_fn = atomic_load_explicit(&bedrock_fiber_tls_save_fn, memory_order_acquire);
    BedrockFiberTlsHookFn restore_fn = atomic_load_explicit(&bedrock_fiber_tls_restore_fn, memory_order_acquire);
    if (save_fn) save_fn(saved_caller_tls);
    if (restore_fn) restore_fn(f->tls_slots);
    BedrockFiber *prev = bedrock_tls_cur_fiber; bedrock_tls_cur_fiber = f;
#ifdef BEDROCK_FIBER_TSAN
    f->caller_tsan = __tsan_get_current_fiber();
    __tsan_switch_to_fiber(f->tsan_fiber, 0);
#endif
#ifdef BEDROCK_FIBER_ASAN
    void *fake_stack = NULL;
    __sanitizer_start_switch_fiber(&fake_stack, f->stack_base, f->stack_size);
#endif
    bedrock_fiber_swap(&f->caller_ctx, &f->ctx);
#ifdef BEDROCK_FIBER_ASAN
    __sanitizer_finish_switch_fiber(fake_stack, NULL, NULL);
#endif
    bedrock_tls_cur_fiber = prev;
    if (save_fn) save_fn(f->tls_slots);
    if (restore_fn) restore_fn(saved_caller_tls);
    if (out_wait_token) *out_wait_token = f->wait_token;
    return f->done ? 0 : 1;
}
int64_t bedrock_fiber_park(uint64_t wait_token) {
    BedrockFiber *f = bedrock_tls_cur_fiber;
    if (!f) {
        BedrockWaitHookFn wfn = atomic_load_explicit(&bedrock_global_wait_fn, memory_order_acquire);
        if (wfn) return wfn(wait_token, atomic_load_explicit(&bedrock_global_wait_ctx, memory_order_acquire));
        return 0;
    }
    f->wait_token = wait_token;
#ifdef BEDROCK_FIBER_TSAN
    __tsan_switch_to_fiber(f->caller_tsan, 0);
#endif
#ifdef BEDROCK_FIBER_ASAN
    void *fake_stack = NULL;
    __sanitizer_start_switch_fiber(&fake_stack, f->caller_stack_bottom, f->caller_stack_size);
#endif
    bedrock_fiber_swap(&f->ctx, &f->caller_ctx);
#ifdef BEDROCK_FIBER_ASAN
    __sanitizer_finish_switch_fiber(fake_stack, &f->caller_stack_bottom, &f->caller_stack_size);
#endif
    return f->resume_val;
}
#else
void *bedrock_fiber_create(BedrockFiberFn fn, void *arg, uint64_t stack_bytes) { (void)fn; (void)arg; (void)stack_bytes; return NULL; }
void  bedrock_fiber_reset(void *fiber_ptr, BedrockFiberFn fn, void *arg) { (void)fiber_ptr; (void)fn; (void)arg; }
void  bedrock_fiber_destroy(void *fiber_ptr) { (void)fiber_ptr; }
int32_t bedrock_fiber_in_fiber(void) { return 0; }
int32_t bedrock_fiber_resume(void *fiber_ptr, int64_t resume_val, uint64_t *out_wait_token) { (void)fiber_ptr; (void)resume_val; if (out_wait_token) *out_wait_token = 0; return 0; }
int64_t bedrock_fiber_park(uint64_t wait_token) {
    BedrockWaitHookFn wfn = atomic_load_explicit(&bedrock_global_wait_fn, memory_order_acquire);
    if (wfn) return wfn(wait_token, atomic_load_explicit(&bedrock_global_wait_ctx, memory_order_acquire));
    return 0;
}
#endif
"#;

const ACTOR_C: &str = r#"typedef void (*BedrockActorDeliverFn)(void *actor, void *env, void *reply_out, int32_t run);
typedef void (*BedrockActorDropFn)(void *ptr);

static void bedrock_actor_fail(const char *msg) {
#if !defined(BEDROCK_FREESTANDING_WASM)
    fprintf(stderr, "bedrock: %s\n", msg);
#else
    (void)msg;
#endif
    abort();
}

#if defined(BEDROCK_FREESTANDING_WASM)

typedef struct BedrockActorMsg {
    struct BedrockActorMsg *next;
    BedrockActorDeliverFn   deliver;
    void                   *env;
    void                   *reply_buf;
    int32_t                *done_flag;
} BedrockActorMsg;

typedef struct BedrockActorHdr {
    void            *self;
    BedrockActorDropFn drop_fn;
    BedrockActorMsg *head;
    BedrockActorMsg *tail;
    struct BedrockActorHdr *next_ready;
    uint64_t         refcount;
    uint32_t         busy;
    uint32_t         ready;
    uint32_t         stopped;
    uint32_t         _pad;
} BedrockActorHdr;
_Static_assert(sizeof(BedrockActorHdr) <= 128, "BedrockActorHdr must fit 128 bytes");

static uint64_t bedrock_actor_depth = 0;
static BedrockActorHdr *bedrock_actor_ready_head = NULL;
static BedrockActorHdr *bedrock_actor_ready_tail = NULL;

static void bedrock_actor_mark_ready_wasm(BedrockActorHdr *h) {
    if (h->ready) return;
    h->ready = 1;
    h->refcount++;
    h->next_ready = NULL;
    if (bedrock_actor_ready_tail) bedrock_actor_ready_tail->next_ready = h;
    else bedrock_actor_ready_head = h;
    bedrock_actor_ready_tail = h;
}

void bedrock_actor_release(void *hdr);

static void bedrock_actor_run_one_wasm(BedrockActorHdr *h) {
    BedrockActorMsg *m = h->head;
    h->head = m->next;
    if (!h->head) h->tail = NULL;
    h->busy = 1;
    bedrock_actor_depth++;
    if (h->stopped) {
        m->deliver(h->self, m->env, NULL, 0);
        if (m->done_flag) *m->done_flag = 2;
    } else {
        m->deliver(h->self, m->env, m->reply_buf, 1);
        if (m->done_flag) *m->done_flag = 1;
    }
    bedrock_actor_depth--;
    h->busy = 0;
    BEDROCK_TRACK_FREE();
    free(m);
}

static void bedrock_actor_run_ready_wasm(void) {
    while (bedrock_actor_depth == 0 && bedrock_actor_ready_head) {
        BedrockActorHdr *h = bedrock_actor_ready_head;
        bedrock_actor_ready_head = h->next_ready;
        if (!bedrock_actor_ready_head) bedrock_actor_ready_tail = NULL;
        h->ready = 0;
        h->next_ready = NULL;
        if (h->head) {
            bedrock_actor_run_one_wasm(h);
            if (h->head) bedrock_actor_mark_ready_wasm(h);
        }
        bedrock_actor_release(h);
    }
}

void bedrock_actor_init(void *hdr, void *self, void *drop_fn) {
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    h->self = self;
    h->drop_fn = (BedrockActorDropFn)drop_fn;
    h->head = NULL; h->tail = NULL; h->next_ready = NULL;
    h->refcount = 1; h->busy = 0; h->ready = 0; h->stopped = 0; h->_pad = 0;
}

void bedrock_actor_retain(void *hdr) {
    if (!hdr) return;
    ((BedrockActorHdr *)hdr)->refcount++;
}

void bedrock_actor_release(void *hdr) {
    if (!hdr) return;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    if (--h->refcount == 0) {
        while (h->head) {
            BedrockActorMsg *m = h->head;
            h->head = m->next;
            m->deliver(h->self, m->env, NULL, 0);
            BEDROCK_TRACK_FREE();
            free(m);
        }
        h->tail = NULL;
        if (h->drop_fn) h->drop_fn(h->self);
        else bedrock_free(h->self);
    }
}

void bedrock_actor_stop(void *hdr) {
    if (!hdr) return;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    h->stopped = 1;
    if (h->head) {
        bedrock_actor_mark_ready_wasm(h);
        bedrock_actor_run_ready_wasm();
    }
}

int32_t bedrock_actor_is_stopped(void *hdr) {
    if (!hdr) return 1;
    return ((BedrockActorHdr *)hdr)->stopped ? 1 : 0;
}

void *bedrock_actor_msg_new(uint64_t env_size, uint64_t env_align) {
    if (env_size > (uint64_t)SIZE_MAX || env_align > (uint64_t)SIZE_MAX) abort();
    size_t al = (env_align < 16) ? 16 : (size_t)env_align;
    if ((al & (al - 1)) != 0) bedrock_actor_fail("message alignment is not a power of two");
    size_t off = (sizeof(BedrockActorMsg) + sizeof(void *) + al - 1) & ~(al - 1);
    size_t sz = env_size ? (size_t)env_size : 1;
    if (sz > SIZE_MAX - off) abort();
    void *p = NULL;
    if (posix_memalign(&p, al, off + sz) != 0) abort();
    BEDROCK_TRACK_ALLOC(off + sz);
    BedrockActorMsg *m = (BedrockActorMsg *)p;
    m->next = NULL; m->deliver = NULL; m->env = (char *)p + off;
    m->reply_buf = NULL; m->done_flag = NULL;
    ((BedrockActorMsg **)m->env)[-1] = m;
    return m->env;
}

void bedrock_actor_post(void *hdr, void *deliver, void *env) {
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    BedrockActorMsg *m = ((BedrockActorMsg **)env)[-1];
    m->deliver = (BedrockActorDeliverFn)deliver;
    m->next = NULL; m->reply_buf = NULL; m->done_flag = NULL;
    if (h->stopped) {
        m->deliver(h->self, m->env, NULL, 0);
        BEDROCK_TRACK_FREE();
        free(m);
        return;
    }
    if (h->tail) h->tail->next = m; else h->head = m;
    h->tail = m;
    bedrock_actor_mark_ready_wasm(h);
    bedrock_actor_run_ready_wasm();
}

int32_t bedrock_actor_ask(void *hdr, void *deliver, void *env,
                          void *reply_buf, uint64_t reply_sz, uint64_t reply_al,
                          void *reply_drop, uint64_t timeout_ns, int32_t raw_flags) {
    (void)reply_sz; (void)reply_al; (void)reply_drop; (void)timeout_ns;
    int allow_fail = (raw_flags & 1) != 0;
    int env_on_stack = (raw_flags & 2) != 0;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    BedrockActorDeliverFn dfn = (BedrockActorDeliverFn)deliver;
    if (h->stopped) {
        dfn(h->self, env, NULL, 0);
        if (!env_on_stack) { BEDROCK_TRACK_FREE(); free(((BedrockActorMsg **)env)[-1]); }
        if (allow_fail) return 1;
        bedrock_actor_fail("actor stopped: ask! to a stopped actor");
    }
    if (h->busy) {
        dfn(h->self, env, NULL, 0);
        if (!env_on_stack) { BEDROCK_TRACK_FREE(); free(((BedrockActorMsg **)env)[-1]); }
        bedrock_actor_fail("actor deadlock: ask! to an actor whose handler is still running "
                           "(it is waiting, directly or through other asks, on this one)");
    }
    h->refcount++;
    while (h->head) bedrock_actor_run_one_wasm(h);
    int32_t rc = 0;
    if (h->stopped) {
        dfn(h->self, env, NULL, 0);
        rc = 1;
    } else {
        h->busy = 1;
        bedrock_actor_depth++;
        dfn(h->self, env, reply_buf, 1);
        bedrock_actor_depth--;
        h->busy = 0;
    }
    if (!env_on_stack) { BEDROCK_TRACK_FREE(); free(((BedrockActorMsg **)env)[-1]); }
    if (h->head) bedrock_actor_mark_ready_wasm(h);
    bedrock_actor_release(h);
    bedrock_actor_run_ready_wasm();
    if (rc == 1) {
        if (allow_fail) return 1;
        bedrock_actor_fail("actor stopped: ask! to a stopped actor");
    }
    return 0;
}

void bedrock_actor_drain(void) { bedrock_actor_run_ready_wasm(); }
void bedrock_actor_set_workers(uint64_t n) { (void)n; }
void bedrock_actor_sim_begin(uint64_t seed) { (void)seed; }
void bedrock_actor_sim_end(void) { bedrock_actor_run_ready_wasm(); }

#else

/* ============================================================================
 * Native Multi-Core Lock-Free MPSC + Work-Stealing Actor Runtime
 * (plus deterministic single-threaded simulation mode for `define-dst`)
 * ============================================================================ */

#define BEDROCK_ACT_IDLE         0U
#define BEDROCK_ACT_SCHEDULED    1U
#define BEDROCK_ACT_RUNNING      2U
#define BEDROCK_ACT_RUNNING_MORE 3U

#define BEDROCK_ASK_PENDING      0U
#define BEDROCK_ASK_DONE_OK      1U
#define BEDROCK_ASK_DONE_STOPPED 2U
#define BEDROCK_ASK_CALLER_GONE  3U

#define BEDROCK_MSG_HEAP         0U
#define BEDROCK_MSG_POOLED       1U
#define BEDROCK_MSG_STACK        2U

#define BEDROCK_ACT_MAX_WORKERS  64U
#define BEDROCK_ACT_TURN_BUDGET  256U
#define BEDROCK_MSG_POOL_PAYLOAD 80U
#define BEDROCK_MSG_BATCH_SIZE   512U

#if defined(__GNUC__) || defined(__clang__)
#define BEDROCK_ACT_NOINLINE __attribute__((noinline))
#else
#define BEDROCK_ACT_NOINLINE
#endif

#if defined(__SANITIZE_ADDRESS__)
#define BEDROCK_ACTOR_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define BEDROCK_ACTOR_ASAN 1
#endif
#endif

static inline void bedrock_actor_cpu_relax(void) {
#if defined(__aarch64__)
    __asm__ __volatile__("isb" ::: "memory");
#elif defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#else
    sched_yield();
#endif
}

typedef struct BedrockActorAskWait {
    pthread_mutex_t    mu;
    pthread_cond_t     cv;
    uint32_t           state;
    uint32_t           use_sync;     /* 0 on inline fast-path, 1 when mu/cv initialized */
    uint32_t           heap_owned;   /* 1 for timed asks (self-freed if caller timed out) */
    uint32_t           _pad;
    void              *reply_buf;
    BedrockActorDropFn reply_drop;
} BedrockActorAskWait;

typedef struct BedrockActorMsg {
    _Atomic(struct BedrockActorMsg *) next;
    BedrockActorDeliverFn             deliver;
    uintptr_t                         ask_wait_flags; /* low 2 bits = BEDROCK_MSG_*, upper = BedrockActorAskWait* */
    void                             *env;
} BedrockActorMsg;
_Static_assert(sizeof(BedrockActorMsg) == 32, "BedrockActorMsg must be 32 bytes");

static inline uint32_t bedrock_msg_get_flags(const BedrockActorMsg *m) {
    return (uint32_t)(m->ask_wait_flags & (uintptr_t)3U);
}
static inline BedrockActorAskWait *bedrock_msg_get_wait(const BedrockActorMsg *m) {
    return (BedrockActorAskWait *)(m->ask_wait_flags & ~(uintptr_t)3U);
}
static inline void bedrock_msg_set_wait_flags(BedrockActorMsg *m, BedrockActorAskWait *w, uint32_t flags) {
    m->ask_wait_flags = ((uintptr_t)w) | ((uintptr_t)(flags & 3U));
}

typedef struct BedrockActorPoolMsgSlot {
    BedrockActorMsg  msg;                               /* 32 bytes (offset 0..32) */
    uint64_t         _align_pad;                        /*  8 bytes (offset 32..40) */
    BedrockActorMsg *backptr;                           /*  8 bytes (offset 40..48) */
    uint8_t          payload[BEDROCK_MSG_POOL_PAYLOAD]; /* 80 bytes (offset 48..128) */
} BedrockActorPoolMsgSlot;
_Static_assert(sizeof(BedrockActorPoolMsgSlot) == 128, "BedrockActorPoolMsgSlot must be 128 bytes (full Apple Silicon cache line)");
_Static_assert(offsetof(BedrockActorPoolMsgSlot, backptr) == 40, "backptr must sit immediately before payload");
_Static_assert(offsetof(BedrockActorPoolMsgSlot, payload) == 48, "payload must be 16-byte aligned at offset 48");

typedef struct BedrockActorPoolSlab {
    struct BedrockActorPoolSlab *next_slab;
    uint8_t                      _pad[128 - sizeof(void *)];
    BedrockActorPoolMsgSlot      slots[BEDROCK_MSG_BATCH_SIZE];
} BedrockActorPoolSlab;
_Static_assert(offsetof(BedrockActorPoolSlab, slots) == 128, "slab slots must start on a 128-byte boundary");

typedef struct BedrockActorMsgBatch {
    BedrockActorPoolMsgSlot     *head;
    struct BedrockActorMsgBatch *next;
} BedrockActorMsgBatch;

typedef struct BedrockActorMsgTls {
    BedrockActorPoolMsgSlot *cur;
    BedrockActorPoolMsgSlot *spare;
    uint32_t                 cur_len;
    uint32_t                 _pad;
} BedrockActorMsgTls;

typedef struct BedrockActorMsgPool {
    pthread_once_t           key_once;
    pthread_key_t            tls_key;
    pthread_mutex_t          mu;
    BedrockActorPoolSlab    *all_slabs;
    BedrockActorMsgBatch    *batch_head;
    BedrockActorMsgBatch    *batch_tail;
    BedrockActorPoolMsgSlot *loose_head;
    uint32_t                 loose_count;
} BedrockActorMsgPool;

static BedrockActorMsgPool bedrock_actor_msg_pool = {
    .key_once = PTHREAD_ONCE_INIT,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .all_slabs = NULL,
    .batch_head = NULL,
    .batch_tail = NULL,
    .loose_head = NULL,
    .loose_count = 0,
};

static _Thread_local BedrockActorMsgTls *bedrock_tls_msg_ptr = NULL;

typedef struct BedrockActorHdr {
    /* Zone 1 — Consumer-hot fields (offset 0..64): co-located with actor fields, never written by producers */
    BedrockActorMsg                  *mb_tail;     /* offset 0: owned by active runner only */
    BedrockActorMsg                   mb_stub;     /* offset 8..40 */
    struct BedrockActorHdr           *inline_prev; /* offset 40: thread-local inline ask stack */
    struct BedrockActorHdr           *sched_next;  /* offset 48 */
    uint32_t                          sim_ready;   /* offset 56 */
    uint32_t                          _pad0;       /* offset 60 */
    uint8_t                           _pad1[128];  /* offset 64..192: >=128B clear of ALL consumer fields on 128B Apple Silicon lines */
    /* Zone 2 — Producer-hot field (offset 192..200): exclusive to producers in steady-state streaming */
    _Atomic(BedrockActorMsg *)        mb_head;     /* offset 192 */
    uint8_t                           _pad2[128];  /* offset 200..328: >=128B clear of mb_head */
    /* Zone 3 — Read-mostly / control fields (offset 328..368): stay MESI-Shared in L1 on BOTH cores */
    _Atomic uint32_t                  stopped;     /* offset 328 */
    _Atomic uint32_t                  state;       /* offset 332 */
    _Atomic uint64_t                  refcount;    /* offset 336 */
    void                             *self;        /* offset 344 */
    BedrockActorDropFn                drop_fn;     /* offset 352 */
    struct BedrockActorHdr           *waiting_on;  /* offset 360: guarded by bedrock_actor_wait_mu */
    uint8_t                           _pad3[144];  /* offset 368..512: >=128B clear of next heap-allocated actor */
} BedrockActorHdr;
_Static_assert(offsetof(BedrockActorHdr, mb_head) == 192, "mb_head must be >=128B from consumer zone");
_Static_assert(offsetof(BedrockActorHdr, stopped) == 328, "stopped/state must be >=128B from mb_head");
_Static_assert(sizeof(BedrockActorHdr) == 512, "BedrockActorHdr must be 512 bytes");

typedef struct BedrockActorWorkerQ {
    pthread_mutex_t   mu;
    BedrockActorHdr  *head;
    BedrockActorHdr  *tail;
    _Atomic uint32_t  len;
    uint32_t          _pad;
    uint8_t           _cache_pad[64];
} BedrockActorWorkerQ;

typedef struct BedrockActorPool {
    pthread_once_t      init_once;
    pthread_mutex_t     mu;
    pthread_cond_t      wake_cv;
    pthread_cond_t      drain_cv;
    BedrockActorHdr    *g_head;
    BedrockActorHdr    *g_tail;
    _Atomic uint32_t    g_len;
    uint32_t            _pad0;
    uint8_t             _pad1[64];
    _Atomic uint32_t    sleeping;
    _Atomic uint32_t    searching;
    _Atomic uint32_t    blocked_in_ask;
    _Atomic uint32_t    total_workers;
    _Atomic uint32_t    drain_waiters;
    uint32_t            _pad2;
    _Atomic uint64_t    wake_epoch;
    uint8_t             _pad3[64];
    _Atomic uint64_t    inflight;
    _Atomic uint64_t    desired_workers;
    uint8_t             _pad4[64];
    BedrockActorWorkerQ queues[BEDROCK_ACT_MAX_WORKERS];
} BedrockActorPool;

static BedrockActorPool bedrock_actor_pool = {
    .init_once = PTHREAD_ONCE_INIT,
    .mu = PTHREAD_MUTEX_INITIALIZER,
    .wake_cv = PTHREAD_COND_INITIALIZER,
    .drain_cv = PTHREAD_COND_INITIALIZER,
    .g_head = NULL,
    .g_tail = NULL,
};

static pthread_mutex_t bedrock_actor_wait_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local BedrockActorHdr *bedrock_tls_cur_actor = NULL;
static _Thread_local BedrockActorHdr *bedrock_tls_runnext = NULL;
static _Thread_local int32_t bedrock_tls_worker_id = -1;

/* Deterministic DST simulation state (zero OS threads launched when active) */
static _Atomic uint32_t bedrock_actor_sim_mode = 0;
static uint64_t bedrock_actor_sim_rng = 0x9e3779b97f4a7c15ULL;
static uint64_t bedrock_actor_sim_depth = 0;
static BedrockActorHdr **bedrock_actor_sim_ready = NULL;
static size_t bedrock_actor_sim_len = 0;
static size_t bedrock_actor_sim_cap = 0;

/* --- Two-Magazine FIFO Batch Slab Pool for Small Message Envelopes (<= 80B, align <= 16B) --- */

static inline void bedrock_actor_msg_pool_enqueue_batch_locked(BedrockActorPoolMsgSlot *bhead) {
    /* Store batch link header inside bhead's unused payload bytes (16B) while pooled */
    BedrockActorMsgBatch *b = (BedrockActorMsgBatch *)&bhead->payload[0];
    b->head = bhead;
    b->next = NULL;
    if (bedrock_actor_msg_pool.batch_tail) {
        bedrock_actor_msg_pool.batch_tail->next = b;
    } else {
        bedrock_actor_msg_pool.batch_head = b;
    }
    bedrock_actor_msg_pool.batch_tail = b;
}

static void bedrock_actor_msg_tls_dtor(void *arg) {
    BedrockActorMsgTls *tls = (BedrockActorMsgTls *)arg;
    if (!tls) return;
    BedrockActorPoolMsgSlot *cur = tls->cur;
    BedrockActorPoolMsgSlot *spare = tls->spare;
    tls->cur = NULL;
    tls->spare = NULL;
    tls->cur_len = 0;
    if (cur || spare) {
        pthread_mutex_lock(&bedrock_actor_msg_pool.mu);
        if (spare) {
            bedrock_actor_msg_pool_enqueue_batch_locked(spare);
        }
        while (cur) {
            BedrockActorPoolMsgSlot *nxt = (BedrockActorPoolMsgSlot *)cur->msg.env;
            cur->msg.env = bedrock_actor_msg_pool.loose_head;
            bedrock_actor_msg_pool.loose_head = cur;
            bedrock_actor_msg_pool.loose_count++;
            cur = nxt;
        }
        while (bedrock_actor_msg_pool.loose_count >= BEDROCK_MSG_BATCH_SIZE) {
            BedrockActorPoolMsgSlot *bhead = bedrock_actor_msg_pool.loose_head;
            BedrockActorPoolMsgSlot *it = bhead;
            for (uint32_t i = 1; i < BEDROCK_MSG_BATCH_SIZE; i++) {
                it = (BedrockActorPoolMsgSlot *)it->msg.env;
            }
            bedrock_actor_msg_pool.loose_head = (BedrockActorPoolMsgSlot *)it->msg.env;
            it->msg.env = NULL;
            bedrock_actor_msg_pool.loose_count -= BEDROCK_MSG_BATCH_SIZE;
            bedrock_actor_msg_pool_enqueue_batch_locked(bhead);
        }
        pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
    }
    free(tls);
}

static void bedrock_actor_msg_key_init(void) {
    pthread_key_create(&bedrock_actor_msg_pool.tls_key, bedrock_actor_msg_tls_dtor);
}

static BedrockActorMsgTls *bedrock_actor_msg_tls_init(void) {
    pthread_once(&bedrock_actor_msg_pool.key_once, bedrock_actor_msg_key_init);
    BedrockActorMsgTls *tls = (BedrockActorMsgTls *)calloc(1, sizeof(BedrockActorMsgTls));
    if (!tls) abort();
    bedrock_tls_msg_ptr = tls;
    pthread_setspecific(bedrock_actor_msg_pool.tls_key, tls);
    return tls;
}

#if !defined(BEDROCK_ACTOR_ASAN)
static BedrockActorPoolMsgSlot *bedrock_actor_msg_pool_refill(BedrockActorMsgTls *tls) {
    if (!tls) tls = bedrock_actor_msg_tls_init();
    if (tls->spare) {
        BedrockActorPoolMsgSlot *ret = tls->spare;
        tls->spare = NULL;
        tls->cur = (BedrockActorPoolMsgSlot *)ret->msg.env;
        tls->cur_len = BEDROCK_MSG_BATCH_SIZE - 1;
        return ret;
    }
    BedrockActorPoolMsgSlot *chain = NULL;
    pthread_mutex_lock(&bedrock_actor_msg_pool.mu);
    if (bedrock_actor_msg_pool.batch_head) {
        BedrockActorMsgBatch *b = bedrock_actor_msg_pool.batch_head;
        bedrock_actor_msg_pool.batch_head = b->next;
        if (!bedrock_actor_msg_pool.batch_head) bedrock_actor_msg_pool.batch_tail = NULL;
        chain = b->head;
        pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
    } else if (bedrock_actor_msg_pool.loose_count >= BEDROCK_MSG_BATCH_SIZE) {
        chain = bedrock_actor_msg_pool.loose_head;
        BedrockActorPoolMsgSlot *cur = chain;
        for (uint32_t i = 1; i < BEDROCK_MSG_BATCH_SIZE; i++) {
            cur = (BedrockActorPoolMsgSlot *)cur->msg.env;
        }
        bedrock_actor_msg_pool.loose_head = (BedrockActorPoolMsgSlot *)cur->msg.env;
        cur->msg.env = NULL;
        bedrock_actor_msg_pool.loose_count -= BEDROCK_MSG_BATCH_SIZE;
        pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
    } else {
        pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
        void *mem = NULL;
        if (posix_memalign(&mem, 128, sizeof(BedrockActorPoolSlab)) != 0) abort();
        BedrockActorPoolSlab *slab = (BedrockActorPoolSlab *)mem;
        for (uint32_t i = 0; i < BEDROCK_MSG_BATCH_SIZE; i++) {
            atomic_init(&slab->slots[i].msg.next, NULL);
            slab->slots[i].msg.env = (i + 1 < BEDROCK_MSG_BATCH_SIZE) ? (void *)&slab->slots[i + 1] : NULL;
        }
        pthread_mutex_lock(&bedrock_actor_msg_pool.mu);
        slab->next_slab = bedrock_actor_msg_pool.all_slabs;
        bedrock_actor_msg_pool.all_slabs = slab;
        pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
        chain = &slab->slots[0];
    }
    BedrockActorPoolMsgSlot *ret = chain;
    tls->cur = (BedrockActorPoolMsgSlot *)ret->msg.env;
    tls->cur_len = BEDROCK_MSG_BATCH_SIZE - 1;
    return ret;
}
#endif

static void bedrock_actor_msg_pool_flush_batch(BedrockActorPoolMsgSlot *bhead) {
    pthread_mutex_lock(&bedrock_actor_msg_pool.mu);
    bedrock_actor_msg_pool_enqueue_batch_locked(bhead);
    pthread_mutex_unlock(&bedrock_actor_msg_pool.mu);
}

static inline void bedrock_actor_msg_free_with_flags(BedrockActorMsg *m, uint32_t flags) {
    if (flags == BEDROCK_MSG_STACK) return;
    BEDROCK_TRACK_FREE();
    if (flags == BEDROCK_MSG_POOLED) {
        BedrockActorMsgTls *tls = bedrock_tls_msg_ptr;
        if (__builtin_expect(!tls, 0)) tls = bedrock_actor_msg_tls_init();
        BedrockActorPoolMsgSlot *slot = (BedrockActorPoolMsgSlot *)m;
        slot->msg.env = (void *)tls->cur;
        tls->cur = slot;
        uint32_t n = ++tls->cur_len;
        if (__builtin_expect(n >= BEDROCK_MSG_BATCH_SIZE, 0)) {
            BedrockActorPoolMsgSlot *full = tls->cur;
            tls->cur = NULL;
            tls->cur_len = 0;
            BedrockActorPoolMsgSlot *old_spare = tls->spare;
            tls->spare = full;
            if (old_spare) {
                bedrock_actor_msg_pool_flush_batch(old_spare);
            }
        }
        return;
    }
    free(m);
}

static inline uint64_t bedrock_actor_splitmix64(uint64_t *st) {
    uint64_t z = (*st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void bedrock_actor_cond_init_mono(pthread_cond_t *cv) {
#if defined(__APPLE__)
    if (pthread_cond_init(cv, NULL) != 0) abort();
#else
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) abort();
    int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(cv, &attr);
    pthread_condattr_destroy(&attr);
    if (rc != 0) abort();
#endif
}

static int bedrock_actor_cond_timedwait_ns(pthread_cond_t *cv, pthread_mutex_t *mu, uint64_t timeout_ns) {
#if defined(__APPLE__)
    struct timespec rel;
    rel.tv_sec = (time_t)(timeout_ns / 1000000000ULL);
    rel.tv_nsec = (long)(timeout_ns % 1000000000ULL);
    return pthread_cond_timedwait_relative_np(cv, mu, &rel);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t total_ns = (uint64_t)ts.tv_nsec + (timeout_ns % 1000000000ULL);
    ts.tv_sec += (time_t)(timeout_ns / 1000000000ULL) + (time_t)(total_ns / 1000000000ULL);
    ts.tv_nsec = (long)(total_ns % 1000000000ULL);
    return pthread_cond_timedwait(cv, mu, &ts);
#endif
}

static inline void bedrock_actor_mb_push(BedrockActorHdr *h, BedrockActorMsg *m) {
    atomic_store_explicit(&m->next, NULL, memory_order_relaxed);
    BedrockActorMsg *prev = atomic_exchange_explicit(&h->mb_head, m, memory_order_seq_cst);
    atomic_store_explicit(&prev->next, m, memory_order_release);
}

static inline BedrockActorMsg *bedrock_actor_mb_pop_ex(BedrockActorHdr *h, int allow_watch) {
    BedrockActorMsg *tail = h->mb_tail;
    BedrockActorMsg *next = atomic_load_explicit(&tail->next, memory_order_acquire);
    if (tail == &h->mb_stub) {
        if (!next) {
            if (atomic_load_explicit(&h->mb_head, memory_order_seq_cst) == tail) return NULL;
            do { next = atomic_load_explicit(&tail->next, memory_order_acquire); } while (!next);
        }
        h->mb_tail = next;
        tail = next;
        next = atomic_load_explicit(&tail->next, memory_order_acquire);
    }
    if (next) {
        h->mb_tail = next;
        return tail;
    }
    if (allow_watch) {
        /* When streaming a burst, briefly watch tail->next before swapping mb_stub into mb_head
         * so a fast consumer does not steal exclusive MESI ownership of mb_head from the producer. */
        for (int s = 0; s < 8; s++) {
            bedrock_actor_cpu_relax();
            next = atomic_load_explicit(&tail->next, memory_order_acquire);
            if (next) {
                h->mb_tail = next;
                return tail;
            }
        }
    }
    BedrockActorMsg *head = atomic_load_explicit(&h->mb_head, memory_order_seq_cst);
    if (tail != head) {
        do { next = atomic_load_explicit(&tail->next, memory_order_acquire); } while (!next);
        h->mb_tail = next;
        return tail;
    }
    atomic_store_explicit(&h->mb_stub.next, NULL, memory_order_relaxed);
    BedrockActorMsg *prev = atomic_exchange_explicit(&h->mb_head, &h->mb_stub, memory_order_seq_cst);
    atomic_store_explicit(&prev->next, &h->mb_stub, memory_order_release);
    next = atomic_load_explicit(&tail->next, memory_order_acquire);
    while (!next) { next = atomic_load_explicit(&tail->next, memory_order_acquire); }
    h->mb_tail = next;
    return tail;
}

static inline BedrockActorMsg *bedrock_actor_mb_pop(BedrockActorHdr *h) {
    return bedrock_actor_mb_pop_ex(h, 0);
}

static inline int bedrock_actor_mb_has_any(BedrockActorHdr *h) {
    BedrockActorMsg *tail = h->mb_tail;
    if (tail != &h->mb_stub) return 1;
    if (atomic_load_explicit(&tail->next, memory_order_acquire) != NULL) return 1;
    return atomic_load_explicit(&h->mb_head, memory_order_seq_cst) != tail;
}

static BEDROCK_ACT_NOINLINE void bedrock_actor_exec_ask_slow(
        BedrockActorHdr *h, BedrockActorMsg *m, BedrockActorAskWait *w, int is_stopped) {
    if (!w->use_sync) {
        if (is_stopped) {
            m->deliver(h->self, m->env, NULL, 0);
            w->state = BEDROCK_ASK_DONE_STOPPED;
        } else {
            m->deliver(h->self, m->env, w->reply_buf, 1);
            w->state = BEDROCK_ASK_DONE_OK;
        }
    } else if (!w->heap_owned) {
        if (is_stopped) {
            m->deliver(h->self, m->env, NULL, 0);
            pthread_mutex_lock(&w->mu);
            w->state = BEDROCK_ASK_DONE_STOPPED;
            pthread_cond_signal(&w->cv);
            pthread_mutex_unlock(&w->mu);
        } else {
            m->deliver(h->self, m->env, w->reply_buf, 1);
            pthread_mutex_lock(&w->mu);
            w->state = BEDROCK_ASK_DONE_OK;
            pthread_cond_signal(&w->cv);
            pthread_mutex_unlock(&w->mu);
        }
    } else {
        pthread_mutex_lock(&w->mu);
        uint32_t cur = w->state;
        pthread_mutex_unlock(&w->mu);
        if (cur == BEDROCK_ASK_CALLER_GONE) {
            m->deliver(h->self, m->env, NULL, 0);
            pthread_cond_destroy(&w->cv);
            pthread_mutex_destroy(&w->mu);
            free(w);
        } else if (is_stopped) {
            m->deliver(h->self, m->env, NULL, 0);
            pthread_mutex_lock(&w->mu);
            int gone = (w->state == BEDROCK_ASK_CALLER_GONE);
            if (!gone) {
                w->state = BEDROCK_ASK_DONE_STOPPED;
                pthread_cond_signal(&w->cv);
            }
            pthread_mutex_unlock(&w->mu);
            if (gone) {
                pthread_cond_destroy(&w->cv);
                pthread_mutex_destroy(&w->mu);
                free(w);
            }
        } else {
            m->deliver(h->self, m->env, w->reply_buf, 1);
            pthread_mutex_lock(&w->mu);
            int gone = (w->state == BEDROCK_ASK_CALLER_GONE);
            if (!gone) {
                w->state = BEDROCK_ASK_DONE_OK;
                pthread_cond_signal(&w->cv);
            }
            pthread_mutex_unlock(&w->mu);
            if (gone) {
                if (w->reply_drop) w->reply_drop(w->reply_buf);
                pthread_cond_destroy(&w->cv);
                pthread_mutex_destroy(&w->mu);
                free(w);
            }
        }
    }
}

static inline void bedrock_actor_exec_msg(BedrockActorHdr *h, BedrockActorMsg *m) {
    /* Capture flags BEFORE signaling any waiting ask caller (stack msg may unwind immediately on signal!) */
    uint32_t mflags = bedrock_msg_get_flags(m);
    BedrockActorAskWait *w = bedrock_msg_get_wait(m);
    int is_stopped = atomic_load_explicit(&h->stopped, memory_order_acquire) != 0;
    if (__builtin_expect(!w, 1)) {
        m->deliver(h->self, m->env, NULL, is_stopped ? 0 : 1);
    } else {
        bedrock_actor_exec_ask_slow(h, m, w, is_stopped);
    }
    bedrock_actor_msg_free_with_flags(m, mflags);
}

void bedrock_actor_release(void *hdr);
static void bedrock_actor_pool_push(BedrockActorHdr *h);
static void bedrock_actor_pool_ensure(void);
static void bedrock_actor_pool_spawn_one(uint32_t id);

static inline void bedrock_actor_wake_one(void) {
    if (atomic_load_explicit(&bedrock_actor_pool.searching, memory_order_seq_cst) == 0 &&
        atomic_load_explicit(&bedrock_actor_pool.sleeping, memory_order_seq_cst) > 0) {
        pthread_mutex_lock(&bedrock_actor_pool.mu);
        atomic_fetch_add_explicit(&bedrock_actor_pool.wake_epoch, 1, memory_order_relaxed);
        pthread_cond_signal(&bedrock_actor_pool.wake_cv);
        pthread_mutex_unlock(&bedrock_actor_pool.mu);
    }
}

static inline void bedrock_actor_flush_runnext(void) {
    BedrockActorHdr *rn = bedrock_tls_runnext;
    if (!rn) return;
    bedrock_tls_runnext = NULL;
    int32_t wid = bedrock_tls_worker_id;
    if (wid >= 0 && (uint32_t)wid < BEDROCK_ACT_MAX_WORKERS) {
        BedrockActorWorkerQ *q = &bedrock_actor_pool.queues[wid];
        rn->sched_next = NULL;
        pthread_mutex_lock(&q->mu);
        if (q->tail) q->tail->sched_next = rn; else q->head = rn;
        q->tail = rn;
        atomic_fetch_add_explicit(&q->len, 1, memory_order_release);
        pthread_mutex_unlock(&q->mu);
        atomic_thread_fence(memory_order_seq_cst);
        bedrock_actor_wake_one();
    }
}

static inline void bedrock_actor_inflight_dec(void) {
    if (atomic_fetch_sub_explicit(&bedrock_actor_pool.inflight, 1, memory_order_seq_cst) == 1) {
        if (atomic_load_explicit(&bedrock_actor_pool.drain_waiters, memory_order_seq_cst) > 0) {
            pthread_mutex_lock(&bedrock_actor_pool.mu);
            pthread_cond_broadcast(&bedrock_actor_pool.drain_cv);
            pthread_mutex_unlock(&bedrock_actor_pool.mu);
        }
    }
}

static void bedrock_actor_run_turn(BedrockActorHdr *h) {
    BedrockActorHdr *prev = bedrock_tls_cur_actor;
    h->inline_prev = prev;
    bedrock_tls_cur_actor = h;
    atomic_store_explicit(&h->state, BEDROCK_ACT_RUNNING, memory_order_seq_cst);
    int32_t wid = bedrock_tls_worker_id;
    BedrockActorWorkerQ *myq = (wid >= 0 && (uint32_t)wid < BEDROCK_ACT_MAX_WORKERS)
        ? &bedrock_actor_pool.queues[wid] : NULL;
    for (;;) {
        uint32_t ran = 0;
        for (;;) {
            BedrockActorMsg *m = bedrock_actor_mb_pop_ex(h, ran >= 4 && !bedrock_tls_runnext);
            if (!m) break;
            bedrock_actor_exec_msg(h, m);
            ran++;
            if (ran >= BEDROCK_ACT_TURN_BUDGET) {
                /* Yield only when other actors are actually queued; avoid pointless self-reschedule
                 * and h->state cache-line ping-pong when this actor is the sole work on this worker. */
                int other_ready = (bedrock_tls_runnext != NULL) ||
                    (myq && atomic_load_explicit(&myq->len, memory_order_relaxed) > 0) ||
                    (atomic_load_explicit(&bedrock_actor_pool.g_len, memory_order_relaxed) > 0);
                if (other_ready && bedrock_actor_mb_has_any(h)) {
                    h->inline_prev = NULL;
                    bedrock_tls_cur_actor = prev;
                    atomic_store_explicit(&h->state, BEDROCK_ACT_SCHEDULED, memory_order_seq_cst);
                    bedrock_actor_pool_push(h);
                    return;
                }
                ran = 4; /* preserve burst state without overflowing */
            }
        }
        h->inline_prev = NULL;
        uint32_t exp = BEDROCK_ACT_RUNNING;
        if (atomic_compare_exchange_strong_explicit(
                &h->state, &exp, BEDROCK_ACT_IDLE,
                memory_order_seq_cst, memory_order_seq_cst)) {
            bedrock_tls_cur_actor = prev;
            bedrock_actor_release(h);
            bedrock_actor_inflight_dec();
            return;
        }
        h->inline_prev = prev;
        atomic_store_explicit(&h->state, BEDROCK_ACT_RUNNING, memory_order_seq_cst);
    }
}

static BedrockActorHdr *bedrock_actor_worker_pop(uint32_t id, uint64_t *rng, int *got_more) {
    BedrockActorWorkerQ *myq = &bedrock_actor_pool.queues[id];
    /* 1. Own local queue first (skip lock when empty) */
    if (atomic_load_explicit(&myq->len, memory_order_acquire) > 0) {
        pthread_mutex_lock(&myq->mu);
        BedrockActorHdr *h = myq->head;
        if (h) {
            myq->head = h->sched_next;
            if (!myq->head) myq->tail = NULL;
            h->sched_next = NULL;
            uint32_t rem = atomic_fetch_sub_explicit(&myq->len, 1, memory_order_relaxed) - 1;
            if (rem > 0 && got_more) *got_more = 1;
        }
        pthread_mutex_unlock(&myq->mu);
        if (h) return h;
    }

    /* 2. Global external submission queue (skip lock when empty) */
    if (atomic_load_explicit(&bedrock_actor_pool.g_len, memory_order_acquire) > 0) {
        pthread_mutex_lock(&bedrock_actor_pool.mu);
        BedrockActorHdr *h = bedrock_actor_pool.g_head;
        if (h) {
            bedrock_actor_pool.g_head = h->sched_next;
            if (!bedrock_actor_pool.g_head) bedrock_actor_pool.g_tail = NULL;
            h->sched_next = NULL;
            uint32_t rem = atomic_fetch_sub_explicit(&bedrock_actor_pool.g_len, 1, memory_order_relaxed) - 1;
            if (rem > 0 && got_more) *got_more = 1;
        }
        pthread_mutex_unlock(&bedrock_actor_pool.mu);
        if (h) return h;
    }

    /* 3. Batch work-stealing from a random non-empty peer queue */
    uint32_t n = atomic_load_explicit(&bedrock_actor_pool.total_workers, memory_order_acquire);
    if (n > 1) {
        uint32_t start = (uint32_t)(bedrock_actor_splitmix64(rng) % n);
        for (uint32_t k = 0; k < n; k++) {
            uint32_t v = (start + k) % n;
            if (v == id) continue;
            BedrockActorWorkerQ *vq = &bedrock_actor_pool.queues[v];
            if (atomic_load_explicit(&vq->len, memory_order_acquire) == 0) continue;
            if (pthread_mutex_trylock(&vq->mu) == 0) {
                BedrockActorHdr *first = vq->head;
                BedrockActorHdr *extra_head = NULL;
                BedrockActorHdr *extra_tail = NULL;
                uint32_t extra_cnt = 0;
                if (first) {
                    uint32_t vlen = atomic_load_explicit(&vq->len, memory_order_relaxed);
                    uint32_t steal_n = (vlen >= 2) ? (vlen / 2) : 1;
                    if (steal_n > 16) steal_n = 16;
                    vq->head = first->sched_next;
                    first->sched_next = NULL;
                    for (uint32_t s = 1; s < steal_n && vq->head; s++) {
                        BedrockActorHdr *node = vq->head;
                        vq->head = node->sched_next;
                        node->sched_next = NULL;
                        if (extra_tail) extra_tail->sched_next = node; else extra_head = node;
                        extra_tail = node;
                        extra_cnt++;
                    }
                    if (!vq->head) vq->tail = NULL;
                    atomic_fetch_sub_explicit(&vq->len, 1 + extra_cnt, memory_order_relaxed);
                    if (vq->head && got_more) *got_more = 1;
                }
                pthread_mutex_unlock(&vq->mu);
                if (extra_cnt > 0) {
                    pthread_mutex_lock(&myq->mu);
                    if (myq->tail) myq->tail->sched_next = extra_head; else myq->head = extra_head;
                    myq->tail = extra_tail;
                    atomic_fetch_add_explicit(&myq->len, extra_cnt, memory_order_release);
                    pthread_mutex_unlock(&myq->mu);
                    if (got_more) *got_more = 1;
                }
                if (first) return first;
            }
        }
    }
    return NULL;
}

static void *bedrock_actor_worker_main(void *arg) {
    uint32_t id = (uint32_t)(uintptr_t)arg;
    bedrock_tls_worker_id = (int32_t)id;
    uint64_t rng = 0x517cc1b727220a95ULL ^ ((uint64_t)(id + 1) * 0x9e3779b97f4a7c15ULL);
    for (;;) {
        /* 0. Lock-free thread-local runnext slot (0 locks, 0 atomics, L1 hot!) */
        BedrockActorHdr *h = bedrock_tls_runnext;
        if (h) {
            bedrock_tls_runnext = NULL;
            bedrock_actor_run_turn(h);
            continue;
        }

        h = bedrock_actor_worker_pop(id, &rng, NULL);
        if (h) {
            bedrock_actor_run_turn(h);
            continue;
        }

        /* Active searching/spinning phase (suppresses redundant wake_cv signals) */
        atomic_fetch_add_explicit(&bedrock_actor_pool.searching, 1, memory_order_seq_cst);
        int found = 0;
        int got_more = 0;
        for (int spin = 0; spin < 48; spin++) {
            if (spin < 40) bedrock_actor_cpu_relax();
            else sched_yield();
            h = bedrock_actor_worker_pop(id, &rng, &got_more);
            if (h) {
                found = 1;
                break;
            }
        }
        if (found) {
            atomic_fetch_sub_explicit(&bedrock_actor_pool.searching, 1, memory_order_seq_cst);
            if (got_more) bedrock_actor_wake_one();
            bedrock_actor_run_turn(h);
            continue;
        }

        /* Dekker transition searching -> sleeping with wake_epoch guard */
        atomic_fetch_add_explicit(&bedrock_actor_pool.sleeping, 1, memory_order_seq_cst);
        atomic_fetch_sub_explicit(&bedrock_actor_pool.searching, 1, memory_order_seq_cst);
        uint64_t ep = atomic_load_explicit(&bedrock_actor_pool.wake_epoch, memory_order_seq_cst);
        got_more = 0;
        h = bedrock_actor_worker_pop(id, &rng, &got_more);
        if (h) {
            atomic_fetch_sub_explicit(&bedrock_actor_pool.sleeping, 1, memory_order_seq_cst);
            if (got_more) bedrock_actor_wake_one();
            bedrock_actor_run_turn(h);
            continue;
        }
        pthread_mutex_lock(&bedrock_actor_pool.mu);
        if (!bedrock_actor_pool.g_head &&
            atomic_load_explicit(&bedrock_actor_pool.wake_epoch, memory_order_relaxed) == ep) {
            (void)bedrock_actor_cond_timedwait_ns(&bedrock_actor_pool.wake_cv, &bedrock_actor_pool.mu, 2000000ULL);
        }
        pthread_mutex_unlock(&bedrock_actor_pool.mu);
        atomic_fetch_sub_explicit(&bedrock_actor_pool.sleeping, 1, memory_order_seq_cst);
    }
    return NULL;
}

static void bedrock_actor_pool_spawn_one(uint32_t id) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) abort();
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    if (pthread_create(&th, &attr, bedrock_actor_worker_main, (void *)(uintptr_t)id) != 0) {
        pthread_attr_destroy(&attr);
        abort();
    }
    pthread_attr_destroy(&attr);
}

static void bedrock_actor_pool_init_fn(void) {
    for (uint32_t i = 0; i < BEDROCK_ACT_MAX_WORKERS; i++) {
        pthread_mutex_init(&bedrock_actor_pool.queues[i].mu, NULL);
        bedrock_actor_pool.queues[i].head = NULL;
        bedrock_actor_pool.queues[i].tail = NULL;
        atomic_init(&bedrock_actor_pool.queues[i].len, 0);
    }
    uint64_t n = atomic_load_explicit(&bedrock_actor_pool.desired_workers, memory_order_acquire);
    if (n == 0) {
        const char *env = getenv("BEDROCK_ACTOR_WORKERS");
        if (env && env[0] != '\0') {
            long v = strtol(env, NULL, 10);
            if (v > 0) n = (uint64_t)v;
        }
    }
    if (n == 0) {
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        if (cpus < 1) cpus = 1;
        n = (uint64_t)cpus;
        if (n > 8) n = 8;
    }
    if (n > BEDROCK_ACT_MAX_WORKERS) n = BEDROCK_ACT_MAX_WORKERS;
    atomic_store_explicit(&bedrock_actor_pool.total_workers, (uint32_t)n, memory_order_release);
    for (uint32_t i = 0; i < (uint32_t)n; i++) {
        bedrock_actor_pool_spawn_one(i);
    }
}

static void bedrock_actor_pool_ensure(void) {
    pthread_once(&bedrock_actor_pool.init_once, bedrock_actor_pool_init_fn);
}

static void bedrock_actor_pool_push(BedrockActorHdr *h) {
    int32_t wid = bedrock_tls_worker_id;
    if (wid >= 0 && (uint32_t)wid < BEDROCK_ACT_MAX_WORKERS) {
        BedrockActorHdr *prev_rn = bedrock_tls_runnext;
        bedrock_tls_runnext = h;
        if (!prev_rn) {
            /* Single ready actor: stay L1-hot on this worker with ZERO locks and ZERO syscalls! */
            return;
        }
        /* Overflowed runnext: publish evicted actor to our stealable queue & wake a peer if needed */
        prev_rn->sched_next = NULL;
        BedrockActorWorkerQ *q = &bedrock_actor_pool.queues[wid];
        pthread_mutex_lock(&q->mu);
        if (q->tail) q->tail->sched_next = prev_rn; else q->head = prev_rn;
        q->tail = prev_rn;
        atomic_fetch_add_explicit(&q->len, 1, memory_order_release);
        pthread_mutex_unlock(&q->mu);
        atomic_thread_fence(memory_order_seq_cst);
        bedrock_actor_wake_one();
        return;
    }

    bedrock_actor_pool_ensure();
    h->sched_next = NULL;
    pthread_mutex_lock(&bedrock_actor_pool.mu);
    if (bedrock_actor_pool.g_tail) bedrock_actor_pool.g_tail->sched_next = h;
    else bedrock_actor_pool.g_head = h;
    bedrock_actor_pool.g_tail = h;
    atomic_fetch_add_explicit(&bedrock_actor_pool.g_len, 1, memory_order_release);
    if (atomic_load_explicit(&bedrock_actor_pool.searching, memory_order_seq_cst) == 0 &&
        atomic_load_explicit(&bedrock_actor_pool.sleeping, memory_order_seq_cst) > 0) {
        atomic_fetch_add_explicit(&bedrock_actor_pool.wake_epoch, 1, memory_order_relaxed);
        pthread_cond_signal(&bedrock_actor_pool.wake_cv);
    }
    pthread_mutex_unlock(&bedrock_actor_pool.mu);
}

static BEDROCK_ACT_NOINLINE void bedrock_actor_schedule_slow(BedrockActorHdr *h, uint32_t st) {
    for (;;) {
        if (st == BEDROCK_ACT_IDLE) {
            atomic_fetch_add_explicit(&h->refcount, 1, memory_order_relaxed);
            atomic_fetch_add_explicit(&bedrock_actor_pool.inflight, 1, memory_order_seq_cst);
            if (atomic_compare_exchange_weak_explicit(
                    &h->state, &st, BEDROCK_ACT_SCHEDULED,
                    memory_order_seq_cst, memory_order_seq_cst)) {
                bedrock_actor_pool_push(h);
                return;
            }
            atomic_fetch_sub_explicit(&h->refcount, 1, memory_order_relaxed);
            bedrock_actor_inflight_dec();
        } else if (st == BEDROCK_ACT_RUNNING) {
            if (atomic_compare_exchange_weak_explicit(
                    &h->state, &st, BEDROCK_ACT_RUNNING_MORE,
                    memory_order_seq_cst, memory_order_seq_cst)) {
                return;
            }
        } else {
            return;
        }
    }
}

static inline void bedrock_actor_schedule(BedrockActorHdr *h) {
    uint32_t st = atomic_load_explicit(&h->state, memory_order_seq_cst);
    if (__builtin_expect(st == BEDROCK_ACT_IDLE || st == BEDROCK_ACT_RUNNING, 0)) {
        bedrock_actor_schedule_slow(h, st);
    }
}

/* --- Deterministic DST actor simulation helpers --- */
static void bedrock_actor_sim_mark_ready(BedrockActorHdr *h) {
    if (h->sim_ready) return;
    h->sim_ready = 1;
    atomic_fetch_add_explicit(&h->refcount, 1, memory_order_relaxed);
    if (bedrock_actor_sim_len == bedrock_actor_sim_cap) {
        size_t nc = bedrock_actor_sim_cap ? bedrock_actor_sim_cap * 2 : 32;
        BedrockActorHdr **nb = (BedrockActorHdr **)realloc(bedrock_actor_sim_ready, nc * sizeof(BedrockActorHdr *));
        if (!nb) abort();
        bedrock_actor_sim_ready = nb;
        bedrock_actor_sim_cap = nc;
    }
    bedrock_actor_sim_ready[bedrock_actor_sim_len++] = h;
}

static void bedrock_actor_sim_run_ready(void) {
    while (bedrock_actor_sim_depth == 0 && bedrock_actor_sim_len > 0) {
        size_t idx = (size_t)(bedrock_actor_splitmix64(&bedrock_actor_sim_rng) % bedrock_actor_sim_len);
        BedrockActorHdr *h = bedrock_actor_sim_ready[idx];
        bedrock_actor_sim_ready[idx] = bedrock_actor_sim_ready[--bedrock_actor_sim_len];
        h->sim_ready = 0;
        BedrockActorMsg *m = bedrock_actor_mb_pop(h);
        if (m) {
            BedrockActorHdr *prev = bedrock_tls_cur_actor;
            h->inline_prev = prev;
            bedrock_tls_cur_actor = h;
            atomic_store_explicit(&h->state, BEDROCK_ACT_RUNNING, memory_order_relaxed);
            bedrock_actor_sim_depth++;
            bedrock_actor_exec_msg(h, m);
            bedrock_actor_sim_depth--;
            atomic_store_explicit(&h->state, BEDROCK_ACT_IDLE, memory_order_relaxed);
            h->inline_prev = NULL;
            bedrock_tls_cur_actor = prev;
            if (bedrock_actor_mb_has_any(h)) {
                bedrock_actor_sim_mark_ready(h);
            }
        }
        bedrock_actor_release(h);
    }
}

/* --- Public Actor Runtime C ABI --- */

void bedrock_actor_init(void *hdr, void *self, void *drop_fn) {
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    atomic_init(&h->mb_stub.next, NULL);
    h->mb_stub.deliver = NULL;
    h->mb_stub.env = NULL;
    bedrock_msg_set_wait_flags(&h->mb_stub, NULL, BEDROCK_MSG_STACK);
    h->mb_tail = &h->mb_stub;
    h->inline_prev = NULL;
    h->self = self;
    h->drop_fn = (BedrockActorDropFn)drop_fn;
    h->sched_next = NULL;
    h->sim_ready = 0;
    h->_pad0 = 0;
    atomic_init(&h->mb_head, &h->mb_stub);
    atomic_init(&h->refcount, 1);
    atomic_init(&h->state, BEDROCK_ACT_IDLE);
    atomic_init(&h->stopped, 0);
    h->waiting_on = NULL;
}

void bedrock_actor_retain(void *hdr) {
    if (!hdr) return;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    atomic_fetch_add_explicit(&h->refcount, 1, memory_order_relaxed);
}

void bedrock_actor_release(void *hdr) {
    if (!hdr) return;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    if (atomic_fetch_sub_explicit(&h->refcount, 1, memory_order_acq_rel) == 1) {
        BedrockActorMsg *m;
        while ((m = bedrock_actor_mb_pop(h)) != NULL) {
            atomic_store_explicit(&h->stopped, 1, memory_order_relaxed);
            bedrock_actor_exec_msg(h, m);
        }
        if (h->drop_fn) h->drop_fn(h->self);
        else bedrock_free(h->self);
    }
}

void bedrock_actor_stop(void *hdr) {
    if (!hdr) return;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    atomic_store_explicit(&h->stopped, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&bedrock_actor_sim_mode, memory_order_acquire) != 0) {
        bedrock_actor_sim_mark_ready(h);
        bedrock_actor_sim_run_ready();
        return;
    }
    bedrock_actor_schedule(h);
}

int32_t bedrock_actor_is_stopped(void *hdr) {
    if (!hdr) return 1;
    return atomic_load_explicit(&((BedrockActorHdr *)hdr)->stopped, memory_order_acquire) ? 1 : 0;
}

static BEDROCK_ACT_NOINLINE void *bedrock_actor_msg_new_heap(uint64_t env_size, uint64_t env_align) {
    if (env_size > (uint64_t)SIZE_MAX || env_align > (uint64_t)SIZE_MAX) abort();
    size_t al = (env_align < 16) ? 16 : (size_t)env_align;
    if ((al & (al - 1)) != 0) bedrock_actor_fail("message alignment is not a power of two");
    size_t off = (sizeof(BedrockActorMsg) + sizeof(void *) + al - 1) & ~(al - 1);
    size_t sz = env_size ? (size_t)env_size : 1;
    if (sz > SIZE_MAX - off) abort();
    void *p = NULL;
    if (posix_memalign(&p, al, off + sz) != 0) abort();
    BEDROCK_TRACK_ALLOC(off + sz);
    BedrockActorMsg *m = (BedrockActorMsg *)p;
    atomic_init(&m->next, NULL);
    m->deliver = NULL;
    m->env = (char *)p + off;
    bedrock_msg_set_wait_flags(m, NULL, BEDROCK_MSG_HEAP);
    ((BedrockActorMsg **)m->env)[-1] = m;
    return m->env;
}

void *bedrock_actor_msg_new(uint64_t env_size, uint64_t env_align) {
#if !defined(BEDROCK_ACTOR_ASAN)
    if (__builtin_expect(env_size <= BEDROCK_MSG_POOL_PAYLOAD && env_align <= 16, 1)) {
        BedrockActorMsgTls *tls = bedrock_tls_msg_ptr;
        BedrockActorPoolMsgSlot *slot;
        if (__builtin_expect(tls != NULL && tls->cur != NULL, 1)) {
            slot = tls->cur;
            tls->cur = (BedrockActorPoolMsgSlot *)slot->msg.env;
            tls->cur_len--;
        } else {
            slot = bedrock_actor_msg_pool_refill(tls);
        }
        BEDROCK_TRACK_ALLOC(sizeof(BedrockActorPoolMsgSlot));
        atomic_store_explicit(&slot->msg.next, NULL, memory_order_relaxed);
        slot->msg.deliver = NULL;
        slot->msg.env = (void *)&slot->payload[0];
        bedrock_msg_set_wait_flags(&slot->msg, NULL, BEDROCK_MSG_POOLED);
        slot->backptr = &slot->msg;
        return slot->msg.env;
    }
#endif
    return bedrock_actor_msg_new_heap(env_size, env_align);
}

static BEDROCK_ACT_NOINLINE void bedrock_actor_post_stopped_slow(BedrockActorHdr *h, BedrockActorMsg *m) {
    uint32_t mflags = bedrock_msg_get_flags(m);
    m->deliver(h->self, m->env, NULL, 0);
    bedrock_actor_msg_free_with_flags(m, mflags);
}

static BEDROCK_ACT_NOINLINE void bedrock_actor_sim_post_slow(BedrockActorHdr *h) {
    bedrock_actor_sim_mark_ready(h);
    bedrock_actor_sim_run_ready();
}

void bedrock_actor_post(void *hdr, void *deliver, void *env) {
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    BedrockActorMsg *m = ((BedrockActorMsg **)env)[-1];
    m->deliver = (BedrockActorDeliverFn)deliver;
    if (__builtin_expect(atomic_load_explicit(&h->stopped, memory_order_relaxed) != 0, 0)) {
        bedrock_actor_post_stopped_slow(h, m);
        return;
    }
    bedrock_actor_mb_push(h, m);
    if (__builtin_expect(atomic_load_explicit(&bedrock_actor_sim_mode, memory_order_relaxed) != 0, 0)) {
        bedrock_actor_sim_post_slow(h);
        return;
    }
    bedrock_actor_schedule(h);
}

static inline void bedrock_actor_drop_ask_env(BedrockActorHdr *h, BedrockActorDeliverFn dfn,
                                              void *env, int env_on_stack) {
    dfn(h->self, env, NULL, 0);
    if (!env_on_stack) {
        BedrockActorMsg *m = ((BedrockActorMsg **)env)[-1];
        bedrock_actor_msg_free_with_flags(m, bedrock_msg_get_flags(m));
    }
}

static void bedrock_actor_wait_chain_clear(BedrockActorHdr *cur) {
    if (!cur) return;
    pthread_mutex_lock(&bedrock_actor_wait_mu);
    for (BedrockActorHdr *x = cur; x != NULL; x = x->inline_prev) {
        x->waiting_on = NULL;
    }
    pthread_mutex_unlock(&bedrock_actor_wait_mu);
}

int32_t bedrock_actor_ask(void *hdr, void *deliver, void *env,
                          void *reply_buf, uint64_t reply_sz, uint64_t reply_al,
                          void *reply_drop, uint64_t timeout_ns, int32_t raw_flags) {
    int allow_fail = (raw_flags & 1) != 0;
    int env_on_stack = (raw_flags & 2) != 0;
    BedrockActorHdr *h = (BedrockActorHdr *)hdr;
    BedrockActorDeliverFn dfn = (BedrockActorDeliverFn)deliver;

    if (__builtin_expect(atomic_load_explicit(&h->stopped, memory_order_acquire) != 0, 0)) {
        bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
        if (allow_fail) return 1;
        bedrock_actor_fail("actor stopped: ask! to a stopped actor");
    }

    /* Fast lock-free same-thread deadlock check (catches self-ask AND inline cycles A -> B -> A) */
    BedrockActorHdr *cur = bedrock_tls_cur_actor;
    for (BedrockActorHdr *p = cur; p != NULL; p = p->inline_prev) {
        if (__builtin_expect(p == h, 0)) {
            bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
            bedrock_actor_fail("actor deadlock: ask! to an actor whose handler is still running "
                               "(it is waiting, directly or through other asks, on this one)");
        }
    }

    /* Deterministic DST mode */
    if (__builtin_expect(atomic_load_explicit(&bedrock_actor_sim_mode, memory_order_acquire) != 0, 0)) {
        if (atomic_load_explicit(&h->state, memory_order_relaxed) != BEDROCK_ACT_IDLE) {
            bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
            bedrock_actor_fail("actor deadlock: ask! to an actor whose handler is still running "
                               "(it is waiting, directly or through other asks, on this one)");
        }
        atomic_fetch_add_explicit(&h->refcount, 1, memory_order_relaxed);
        h->inline_prev = cur;
        bedrock_tls_cur_actor = h;
        atomic_store_explicit(&h->state, BEDROCK_ACT_RUNNING, memory_order_relaxed);
        bedrock_actor_sim_depth++;
        BedrockActorMsg *qm;
        while ((qm = bedrock_actor_mb_pop(h)) != NULL) {
            bedrock_actor_exec_msg(h, qm);
        }
        int32_t sim_stopped = 0;
        if (atomic_load_explicit(&h->stopped, memory_order_relaxed) != 0) {
            bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
            sim_stopped = 1;
        } else {
            dfn(h->self, env, reply_buf, 1);
            if (!env_on_stack) {
                BedrockActorMsg *hm = ((BedrockActorMsg **)env)[-1];
                bedrock_actor_msg_free_with_flags(hm, bedrock_msg_get_flags(hm));
            }
        }
        bedrock_actor_sim_depth--;
        atomic_store_explicit(&h->state, BEDROCK_ACT_IDLE, memory_order_relaxed);
        h->inline_prev = NULL;
        bedrock_tls_cur_actor = cur;
        if (bedrock_actor_mb_has_any(h)) bedrock_actor_sim_mark_ready(h);
        bedrock_actor_release(h);
        bedrock_actor_sim_run_ready();
        if (sim_stopped) {
            if (allow_fail) return 1;
            bedrock_actor_fail("actor stopped: ask! to a stopped actor");
        }
        return 0;
    }

    /* Fast path: claim IDLE -> RUNNING directly on this thread (0 mutexes, 0 condvars, 0 mailbox push!) */
    int is_pool_worker = (bedrock_tls_worker_id >= 0);
    if (!is_pool_worker) {
        atomic_fetch_add_explicit(&bedrock_actor_pool.inflight, 1, memory_order_seq_cst);
    }
    uint32_t exp_idle = BEDROCK_ACT_IDLE;
    if (__builtin_expect(atomic_compare_exchange_strong_explicit(
            &h->state, &exp_idle, BEDROCK_ACT_RUNNING,
            memory_order_seq_cst, memory_order_seq_cst), 1)) {
        h->inline_prev = cur;
        bedrock_tls_cur_actor = h;

        /* Drain any raced queued messages first (usually empty -> single check) */
        if (__builtin_expect(bedrock_actor_mb_has_any(h), 0)) {
            BedrockActorMsg *qm;
            while ((qm = bedrock_actor_mb_pop(h)) != NULL) {
                bedrock_actor_exec_msg(h, qm);
            }
        }

        int32_t ask_stopped = 0;
        if (__builtin_expect(atomic_load_explicit(&h->stopped, memory_order_acquire) != 0, 0)) {
            bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
            ask_stopped = 1;
        } else {
            dfn(h->self, env, reply_buf, 1);
            if (!env_on_stack) {
                BedrockActorMsg *hm = ((BedrockActorMsg **)env)[-1];
                bedrock_actor_msg_free_with_flags(hm, bedrock_msg_get_flags(hm));
            }
        }

        h->inline_prev = NULL;
        bedrock_tls_cur_actor = cur;

        /* Release runner ownership: usually IDLE -> 1 CAS; only hand off if new msgs arrived */
        for (;;) {
            if (__builtin_expect(bedrock_actor_mb_has_any(h), 0)) {
                atomic_fetch_add_explicit(&h->refcount, 1, memory_order_relaxed);
                if (is_pool_worker) {
                    atomic_fetch_add_explicit(&bedrock_actor_pool.inflight, 1, memory_order_seq_cst);
                }
                atomic_store_explicit(&h->state, BEDROCK_ACT_SCHEDULED, memory_order_seq_cst);
                bedrock_actor_pool_push(h);
                break;
            }
            uint32_t exp_run = BEDROCK_ACT_RUNNING;
            if (__builtin_expect(atomic_compare_exchange_strong_explicit(
                    &h->state, &exp_run, BEDROCK_ACT_IDLE,
                    memory_order_seq_cst, memory_order_seq_cst), 1)) {
                if (!is_pool_worker) bedrock_actor_inflight_dec();
                break;
            }
            atomic_store_explicit(&h->state, BEDROCK_ACT_RUNNING, memory_order_seq_cst);
        }
        if (ask_stopped) {
            if (allow_fail) return 1;
            bedrock_actor_fail("actor stopped: ask! to a stopped actor");
        }
        return 0;
    }
    if (!is_pool_worker) bedrock_actor_inflight_dec();

    /* Slow path: target is currently SCHEDULED or RUNNING on another worker thread.
     * Flush thread-local runnext first so blocking here never strands queued work! */
    bedrock_actor_flush_runnext();

    /* Cross-thread deadlock cycle detection (publishing full inline chain) */
    if (cur != NULL) {
        pthread_mutex_lock(&bedrock_actor_wait_mu);
        cur->waiting_on = h;
        for (BedrockActorHdr *x = cur; x->inline_prev != NULL; x = x->inline_prev) {
            x->inline_prev->waiting_on = x;
        }
        BedrockActorHdr *p = h->waiting_on;
        while (p != NULL) {
            for (BedrockActorHdr *mine = cur; mine != NULL; mine = mine->inline_prev) {
                if (p == mine) {
                    for (BedrockActorHdr *x = cur; x != NULL; x = x->inline_prev) {
                        x->waiting_on = NULL;
                    }
                    pthread_mutex_unlock(&bedrock_actor_wait_mu);
                    bedrock_actor_drop_ask_env(h, dfn, env, env_on_stack);
                    bedrock_actor_fail("actor deadlock: ask! to an actor whose handler is still running "
                                       "(it is waiting, directly or through other asks, on this one)");
                }
            }
            p = p->waiting_on;
        }
        pthread_mutex_unlock(&bedrock_actor_wait_mu);
    }

    if (is_pool_worker) {
        uint32_t blk = atomic_fetch_add_explicit(&bedrock_actor_pool.blocked_in_ask, 1, memory_order_seq_cst) + 1;
        uint32_t tot = atomic_load_explicit(&bedrock_actor_pool.total_workers, memory_order_acquire);
        if (blk >= tot && tot < BEDROCK_ACT_MAX_WORKERS) {
            uint32_t next_id = tot;
            if (atomic_compare_exchange_strong_explicit(
                    &bedrock_actor_pool.total_workers, &tot, tot + 1,
                    memory_order_acq_rel, memory_order_acquire)) {
                bedrock_actor_pool_spawn_one(next_id);
            }
        }
    }

    if (timeout_ns == 0) {
        BedrockActorAskWait sw;
        pthread_mutex_init(&sw.mu, NULL);
        bedrock_actor_cond_init_mono(&sw.cv);
        sw.state = BEDROCK_ASK_PENDING;
        sw.use_sync = 1;
        sw.heap_owned = 0;
        sw.reply_buf = reply_buf;
        sw.reply_drop = NULL;

        BedrockActorMsg stack_msg;
        BedrockActorMsg *mp;
        if (env_on_stack) {
            atomic_init(&stack_msg.next, NULL);
            stack_msg.deliver = dfn;
            stack_msg.env = env;
            bedrock_msg_set_wait_flags(&stack_msg, &sw, BEDROCK_MSG_STACK);
            mp = &stack_msg;
        } else {
            mp = ((BedrockActorMsg **)env)[-1];
            mp->deliver = dfn;
            bedrock_msg_set_wait_flags(mp, &sw, bedrock_msg_get_flags(mp));
        }
        bedrock_actor_mb_push(h, mp);
        bedrock_actor_schedule(h);
        bedrock_actor_flush_runnext();

        pthread_mutex_lock(&sw.mu);
        while (sw.state == BEDROCK_ASK_PENDING) {
            pthread_cond_wait(&sw.cv, &sw.mu);
        }
        uint32_t st = sw.state;
        pthread_mutex_unlock(&sw.mu);
        pthread_cond_destroy(&sw.cv);
        pthread_mutex_destroy(&sw.mu);

        if (is_pool_worker) {
            atomic_fetch_sub_explicit(&bedrock_actor_pool.blocked_in_ask, 1, memory_order_seq_cst);
        }
        bedrock_actor_wait_chain_clear(cur);
        if (st == BEDROCK_ASK_DONE_STOPPED) {
            if (allow_fail) return 1;
            bedrock_actor_fail("actor stopped: ask! to a stopped actor");
        }
        return 0;
    } else {
        BedrockActorMsg *m = ((BedrockActorMsg **)env)[-1];
        m->deliver = dfn;
        size_t ral = (reply_al < 16) ? 16 : (size_t)reply_al;
        size_t roff = (sizeof(BedrockActorAskWait) + ral - 1) & ~(ral - 1);
        size_t rsz = reply_sz ? (size_t)reply_sz : 1;
        void *wp = NULL;
        if (posix_memalign(&wp, ral, roff + rsz) != 0) abort();
        BedrockActorAskWait *hw = (BedrockActorAskWait *)wp;
        pthread_mutex_init(&hw->mu, NULL);
        bedrock_actor_cond_init_mono(&hw->cv);
        hw->state = BEDROCK_ASK_PENDING;
        hw->use_sync = 1;
        hw->heap_owned = 1;
        hw->reply_buf = reply_sz ? ((char *)wp + roff) : NULL;
        hw->reply_drop = (BedrockActorDropFn)reply_drop;
        bedrock_msg_set_wait_flags(m, hw, bedrock_msg_get_flags(m));
        bedrock_actor_mb_push(h, m);
        bedrock_actor_schedule(h);
        bedrock_actor_flush_runnext();

        struct timespec start_ts;
        clock_gettime(CLOCK_MONOTONIC, &start_ts);
        uint64_t start_ns = (uint64_t)start_ts.tv_sec * 1000000000ULL + (uint64_t)start_ts.tv_nsec;
        uint64_t deadline_ns = (UINT64_MAX - start_ns < timeout_ns) ? UINT64_MAX : (start_ns + timeout_ns);
        pthread_mutex_lock(&hw->mu);
        while (hw->state == BEDROCK_ASK_PENDING) {
            struct timespec now_ts;
            clock_gettime(CLOCK_MONOTONIC, &now_ts);
            uint64_t now_ns = (uint64_t)now_ts.tv_sec * 1000000000ULL + (uint64_t)now_ts.tv_nsec;
            if (now_ns >= deadline_ns) break;
            int rc = bedrock_actor_cond_timedwait_ns(&hw->cv, &hw->mu, deadline_ns - now_ns);
            if (rc == ETIMEDOUT) break;
        }
        uint32_t st = hw->state;
        if (st == BEDROCK_ASK_PENDING) {
            hw->state = BEDROCK_ASK_CALLER_GONE;
            pthread_mutex_unlock(&hw->mu);
            if (is_pool_worker) {
                atomic_fetch_sub_explicit(&bedrock_actor_pool.blocked_in_ask, 1, memory_order_seq_cst);
            }
            bedrock_actor_wait_chain_clear(cur);
            return 2; /* ASK_TIMEOUT */
        }
        if (st == BEDROCK_ASK_DONE_OK && reply_buf && reply_sz > 0) {
            memcpy(reply_buf, hw->reply_buf, (size_t)reply_sz);
        }
        pthread_mutex_unlock(&hw->mu);
        pthread_cond_destroy(&hw->cv);
        pthread_mutex_destroy(&hw->mu);
        free(hw);

        if (is_pool_worker) {
            atomic_fetch_sub_explicit(&bedrock_actor_pool.blocked_in_ask, 1, memory_order_seq_cst);
        }
        bedrock_actor_wait_chain_clear(cur);
        if (st == BEDROCK_ASK_DONE_STOPPED) {
            if (allow_fail) return 1;
            bedrock_actor_fail("actor stopped: ask! to a stopped actor");
        }
        return 0;
    }
}

void bedrock_actor_drain(void) {
    if (atomic_load_explicit(&bedrock_actor_sim_mode, memory_order_acquire) != 0) {
        bedrock_actor_sim_run_ready();
        return;
    }
    bedrock_actor_flush_runnext();
    if (atomic_load_explicit(&bedrock_actor_pool.inflight, memory_order_seq_cst) == 0) {
        return;
    }
    atomic_fetch_add_explicit(&bedrock_actor_pool.drain_waiters, 1, memory_order_seq_cst);
    pthread_mutex_lock(&bedrock_actor_pool.mu);
    while (atomic_load_explicit(&bedrock_actor_pool.inflight, memory_order_seq_cst) > 0) {
        pthread_cond_wait(&bedrock_actor_pool.drain_cv, &bedrock_actor_pool.mu);
    }
    pthread_mutex_unlock(&bedrock_actor_pool.mu);
    atomic_fetch_sub_explicit(&bedrock_actor_pool.drain_waiters, 1, memory_order_seq_cst);
}

void bedrock_actor_set_workers(uint64_t n) {
    if (n < 1) n = 1;
    if (n > BEDROCK_ACT_MAX_WORKERS) n = BEDROCK_ACT_MAX_WORKERS;
    atomic_store_explicit(&bedrock_actor_pool.desired_workers, n, memory_order_release);
}

void bedrock_actor_sim_begin(uint64_t seed) {
    bedrock_actor_sim_rng = seed ? seed : 0x9e3779b97f4a7c15ULL;
    bedrock_actor_sim_depth = 0;
    bedrock_actor_sim_len = 0;
    atomic_store_explicit(&bedrock_actor_sim_mode, 1, memory_order_release);
}

void bedrock_actor_sim_end(void) {
    bedrock_actor_sim_run_ready();
    free(bedrock_actor_sim_ready);
    bedrock_actor_sim_ready = NULL;
    bedrock_actor_sim_len = 0;
    bedrock_actor_sim_cap = 0;
    atomic_store_explicit(&bedrock_actor_sim_mode, 0, memory_order_release);
}

#endif
"#;

const SYNC_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int64_t bedrock_mutex_new(void) { return 1; }
void bedrock_mutex_free(int64_t h) { (void)h; }
void bedrock_mutex_lock(int64_t h) { (void)h; }
int32_t bedrock_mutex_trylock(int64_t h) { (void)h; return 1; }
void bedrock_mutex_unlock(int64_t h) { (void)h; }
int64_t bedrock_cond_new(void) { return 1; }
void bedrock_cond_free(int64_t h) { (void)h; }
void bedrock_cond_wait(int64_t cv, int64_t mu, uint8_t *barrier) { (void)cv; (void)mu; (void)barrier; }
int32_t bedrock_cond_timedwait_ns(int64_t cv, int64_t mu, uint64_t timeout_ns, uint8_t *barrier) { (void)cv; (void)mu; (void)timeout_ns; (void)barrier; return 0; }
void bedrock_cond_signal(int64_t cv) { (void)cv; }
void bedrock_cond_broadcast(int64_t cv) { (void)cv; }
int64_t bedrock_rmutex_new(void) { return 1; }
void bedrock_rmutex_free(int64_t h) { (void)h; }
void bedrock_rmutex_lock(int64_t h) { (void)h; }
int32_t bedrock_rmutex_trylock(int64_t h) { (void)h; return 1; }
void bedrock_rmutex_unlock(int64_t h) { (void)h; }
int64_t bedrock_rwlock_new(void) { return 1; }
void bedrock_rwlock_free(int64_t h) { (void)h; }
void bedrock_rwlock_rdlock(int64_t h) { (void)h; }
int32_t bedrock_rwlock_tryrdlock(int64_t h) { (void)h; return 1; }
void bedrock_rwlock_wrlock(int64_t h) { (void)h; }
int32_t bedrock_rwlock_trywrlock(int64_t h) { (void)h; return 1; }
void bedrock_rwlock_unlock(int64_t h) { (void)h; }
void bedrock_sync_trap(int32_t code) { (void)code; __builtin_trap(); }
#else
int64_t bedrock_mutex_new(void) {
    pthread_mutex_t *m = (pthread_mutex_t *)malloc(sizeof(pthread_mutex_t));
    if (!m) abort();
    if (pthread_mutex_init(m, NULL) != 0) {
        free(m);
        abort();
    }
    BEDROCK_TRACK_ALLOC(sizeof(pthread_mutex_t));
    return (int64_t)(uintptr_t)m;
}
void bedrock_mutex_free(int64_t h) { if (!h) return; pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h; pthread_mutex_destroy(m); BEDROCK_TRACK_FREE(); free(m); }
void bedrock_mutex_lock(int64_t h) { if (h) pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h); }
int32_t bedrock_mutex_trylock(int64_t h) { return h && pthread_mutex_trylock((pthread_mutex_t *)(uintptr_t)h) == 0 ? 1 : 0; }
void bedrock_mutex_unlock(int64_t h) { if (h) pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h); }
int64_t bedrock_cond_new(void) {
    pthread_cond_t *cv = (pthread_cond_t *)malloc(sizeof(pthread_cond_t));
    if (!cv) abort();
#if defined(__APPLE__)
    if (pthread_cond_init(cv, NULL) != 0) {
        free(cv);
        abort();
    }
#else
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) {
        free(cv);
        abort();
    }
    int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(cv, &attr);
    pthread_condattr_destroy(&attr);
    if (rc != 0) {
        free(cv);
        abort();
    }
#endif
    BEDROCK_TRACK_ALLOC(sizeof(pthread_cond_t));
    return (int64_t)(uintptr_t)cv;
}
void bedrock_cond_free(int64_t h) { if (!h) return; pthread_cond_t *cv = (pthread_cond_t *)(uintptr_t)h; pthread_cond_destroy(cv); BEDROCK_TRACK_FREE(); free(cv); }
void bedrock_cond_wait(int64_t cv_h, int64_t mu_h, uint8_t *barrier) { (void)barrier; if (cv_h && mu_h) pthread_cond_wait((pthread_cond_t *)(uintptr_t)cv_h, (pthread_mutex_t *)(uintptr_t)mu_h); }
int32_t bedrock_cond_timedwait_ns(int64_t cv_h, int64_t mu_h, uint64_t timeout_ns, uint8_t *barrier) {
    (void)barrier;
    if (!cv_h || !mu_h) return 0;
    pthread_cond_t *cv = (pthread_cond_t *)(uintptr_t)cv_h;
    pthread_mutex_t *mu = (pthread_mutex_t *)(uintptr_t)mu_h;
#if defined(__APPLE__)
    struct timespec rel;
    rel.tv_sec = (time_t)(timeout_ns / 1000000000ULL);
    rel.tv_nsec = (long)(timeout_ns % 1000000000ULL);
    return pthread_cond_timedwait_relative_np(cv, mu, &rel) == ETIMEDOUT ? 0 : 1;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t total_ns = (uint64_t)ts.tv_nsec + (timeout_ns % 1000000000ULL);
    ts.tv_sec += (time_t)(timeout_ns / 1000000000ULL) + (time_t)(total_ns / 1000000000ULL);
    ts.tv_nsec = (long)(total_ns % 1000000000ULL);
    return pthread_cond_timedwait(cv, mu, &ts) == ETIMEDOUT ? 0 : 1;
#endif
}
void bedrock_cond_signal(int64_t cv_h) { if (cv_h) pthread_cond_signal((pthread_cond_t *)(uintptr_t)cv_h); }
void bedrock_cond_broadcast(int64_t cv_h) { if (cv_h) pthread_cond_broadcast((pthread_cond_t *)(uintptr_t)cv_h); }
int64_t bedrock_rmutex_new(void) {
    pthread_mutex_t *m = (pthread_mutex_t *)malloc(sizeof(pthread_mutex_t));
    if (!m) abort();
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) { free(m); abort(); }
    int rc = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    if (rc == 0) rc = pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) { free(m); abort(); }
    BEDROCK_TRACK_ALLOC(sizeof(pthread_mutex_t));
    return (int64_t)(uintptr_t)m;
}
void bedrock_rmutex_free(int64_t h) { if (!h) return; pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h; pthread_mutex_destroy(m); BEDROCK_TRACK_FREE(); free(m); }
void bedrock_rmutex_lock(int64_t h) { if (h) pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h); }
int32_t bedrock_rmutex_trylock(int64_t h) { return h && pthread_mutex_trylock((pthread_mutex_t *)(uintptr_t)h) == 0 ? 1 : 0; }
void bedrock_rmutex_unlock(int64_t h) { if (h) pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h); }
int64_t bedrock_rwlock_new(void) {
    pthread_rwlock_t *rw = (pthread_rwlock_t *)malloc(sizeof(pthread_rwlock_t));
    if (!rw) abort();
    if (pthread_rwlock_init(rw, NULL) != 0) { free(rw); abort(); }
    BEDROCK_TRACK_ALLOC(sizeof(pthread_rwlock_t));
    return (int64_t)(uintptr_t)rw;
}
void bedrock_rwlock_free(int64_t h) { if (!h) return; pthread_rwlock_t *rw = (pthread_rwlock_t *)(uintptr_t)h; pthread_rwlock_destroy(rw); BEDROCK_TRACK_FREE(); free(rw); }
void bedrock_rwlock_rdlock(int64_t h) { if (h) pthread_rwlock_rdlock((pthread_rwlock_t *)(uintptr_t)h); }
int32_t bedrock_rwlock_tryrdlock(int64_t h) { return h && pthread_rwlock_tryrdlock((pthread_rwlock_t *)(uintptr_t)h) == 0 ? 1 : 0; }
void bedrock_rwlock_wrlock(int64_t h) { if (h) pthread_rwlock_wrlock((pthread_rwlock_t *)(uintptr_t)h); }
int32_t bedrock_rwlock_trywrlock(int64_t h) { return h && pthread_rwlock_trywrlock((pthread_rwlock_t *)(uintptr_t)h) == 0 ? 1 : 0; }
void bedrock_rwlock_unlock(int64_t h) { if (h) pthread_rwlock_unlock((pthread_rwlock_t *)(uintptr_t)h); }
void bedrock_sync_trap(int32_t code) { (void)code; abort(); }
#endif
"#;

const OS_CSTR_HELPER_C: &str = r#"#if !defined(BEDROCK_FREESTANDING_WASM)
static char *bedrock_os_copy_cstr(const uint8_t *p, uint64_t n, char *sbuf, size_t scap) {
    if (n > 0 && !p) return NULL;
    if (n > (uint64_t)(SIZE_MAX - 1)) return NULL;
    if (n > 0 && memchr(p, 0, (size_t)n) != NULL) return NULL;
    char *dst = ((size_t)n < scap) ? sbuf : (char *)malloc((size_t)n + 1);
    if (!dst) return NULL;
    if (n > 0) memcpy(dst, p, (size_t)n);
    dst[n] = '\0';
    return dst;
}
static void bedrock_os_free_cstr(char *buf, char *sbuf) {
    if (buf && buf != sbuf) free(buf);
}
#endif
"#;

const OS_ERR_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int32_t bedrock_os_error_kind(int32_t code) { (void)code; return 0; }
uint64_t bedrock_os_strerror(int32_t code, uint8_t *out, uint64_t cap) { (void)code; (void)out; (void)cap; return 0; }
#else
int32_t bedrock_os_error_kind(int32_t code) {
    if (code == ENOENT) return 1;
    if (code == EACCES || code == EPERM) return 2;
    if (code == EAGAIN || code == EWOULDBLOCK) return 3;
    if (code == EMFILE || code == ENFILE) return 4;
    if (code == EINVAL) return 5;
    if (code == EINTR) return 6;
    if (code == EEXIST) return 7;
    if (code == EPIPE || code == ECONNRESET) return 8;
    return 0;
}
uint64_t bedrock_os_strerror(int32_t code, uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return 0;
    char tmp[256];
    const char *msg = NULL;
#if defined(__GLIBC__) && (defined(_GNU_SOURCE) || !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200112L))
    msg = strerror_r(code, tmp, sizeof(tmp));
#else
    if (strerror_r(code, tmp, sizeof(tmp)) == 0) msg = tmp;
#endif
    if (!msg) msg = "Unknown error";
    size_t n = strlen(msg);
    if ((uint64_t)n > cap) n = (size_t)cap;
    memcpy(out, msg, n);
    return (uint64_t)n;
}
#endif
"#;

const OS_CLOCK_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int64_t bedrock_os_clock_realtime_s(void) { return -1; }
uint64_t bedrock_os_clock_monotonic_ns(void) { return 0; }
int32_t bedrock_os_sleep_ns(uint64_t ns) { (void)ns; return -38; }
uint64_t bedrock_os_random_u64(void) { return 0; }
int32_t bedrock_os_time_split(int64_t epoch_s, int32_t utc, int32_t *out7) { (void)epoch_s; (void)utc; (void)out7; return 0; }
#else
int64_t bedrock_os_clock_realtime_s(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec;
}
uint64_t bedrock_os_clock_monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
int32_t bedrock_os_sleep_ns(uint64_t ns) {
    struct timespec req, rem;
    req.tv_sec = (time_t)(ns / 1000000000ULL);
    req.tv_nsec = (long)(ns % 1000000000ULL);
    while (nanosleep(&req, &rem) != 0) {
        if (errno == EINTR) {
            req = rem;
            continue;
        }
        return -errno;
    }
    return 0;
}
uint64_t bedrock_os_random_u64(void) {
    uint64_t val = 0;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(&val, sizeof(val));
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        uint8_t *dst = (uint8_t *)&val;
        while (got < sizeof(val)) {
            ssize_t r = read(fd, dst + got, sizeof(val) - got);
            if (r > 0) got += (size_t)r;
            else if (r < 0 && errno == EINTR) continue;
            else break;
        }
        close(fd);
    }
#endif
    return val;
}
int32_t bedrock_os_time_split(int64_t epoch_s, int32_t utc, int32_t *out7) {
    if (!out7) return 0;
    struct tm tm;
    time_t t = (time_t)epoch_s;
    if (!utc) {
        tzset();
        if (localtime_r(&t, &tm) == NULL) return 0;
    } else {
        if (gmtime_r(&t, &tm) == NULL) return 0;
    }
    out7[0] = (int32_t)(tm.tm_year + 1900);
    out7[1] = (int32_t)(tm.tm_mon + 1);
    out7[2] = (int32_t)tm.tm_mday;
    out7[3] = (int32_t)tm.tm_hour;
    out7[4] = (int32_t)tm.tm_min;
    out7[5] = (int32_t)tm.tm_sec;
    out7[6] = (int32_t)tm.tm_wday;
    return 1;
}
#endif
"#;

const OS_FS_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int32_t bedrock_os_open(const uint8_t *path, uint64_t plen, uint32_t flags, uint32_t mode) { (void)path; (void)plen; (void)flags; (void)mode; return -38; }
int32_t bedrock_os_close(int32_t fd) { (void)fd; return -38; }
int64_t bedrock_os_read(int32_t fd, uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int64_t bedrock_os_pread(int32_t fd, uint8_t *buf, uint64_t n, uint64_t off) { (void)fd; (void)buf; (void)n; (void)off; return -38; }
int64_t bedrock_os_write(int32_t fd, const uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int64_t bedrock_os_pwrite(int32_t fd, const uint8_t *buf, uint64_t n, uint64_t off) { (void)fd; (void)buf; (void)n; (void)off; return -38; }
int32_t bedrock_os_fsync(int32_t fd) { (void)fd; return -38; }
int64_t bedrock_os_fsize(int32_t fd) { (void)fd; return -38; }
int32_t bedrock_os_ftruncate(int32_t fd, uint64_t size) { (void)fd; (void)size; return -38; }
int32_t bedrock_os_stat(const uint8_t *path, uint64_t plen, int32_t follow, int64_t *out_size, int64_t *out_mtime) { (void)path; (void)plen; (void)follow; (void)out_size; (void)out_mtime; return -38; }
int32_t bedrock_os_fstat(int32_t fd, int64_t *out_size, int64_t *out_mtime) { (void)fd; (void)out_size; (void)out_mtime; return -38; }
int32_t bedrock_os_exists(const uint8_t *path, uint64_t plen) { (void)path; (void)plen; return -38; }
int32_t bedrock_os_mkdir(const uint8_t *path, uint64_t plen, uint32_t mode) { (void)path; (void)plen; (void)mode; return -38; }
int32_t bedrock_os_unlink(const uint8_t *path, uint64_t plen) { (void)path; (void)plen; return -38; }
int32_t bedrock_os_rename(const uint8_t *oldp, uint64_t olen, const uint8_t *newp, uint64_t nlen) { (void)oldp; (void)olen; (void)newp; (void)nlen; return -38; }
#else
int32_t bedrock_os_open(const uint8_t *path, uint64_t plen, uint32_t flags, uint32_t mode) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    int oflags = 0;
    int r = (flags & 1U) != 0;
    int w = (flags & 2U) != 0;
    if (r && w) oflags = O_RDWR;
    else if (w) oflags = O_WRONLY;
    else oflags = O_RDONLY;
    if (flags & 4U) oflags |= O_CREAT;
    if (flags & 8U) oflags |= O_TRUNC;
    if (flags & 16U) oflags |= O_APPEND;
    if (flags & 32U) oflags |= O_EXCL;
    if (flags & 64U) oflags |= O_NONBLOCK;
#ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
#endif
    int fd;
    do {
        fd = open(cpath, oflags, (mode_t)(mode ? mode : 0644));
    } while (fd < 0 && errno == EINTR);
    int err = (fd < 0) ? -errno : fd;
    bedrock_os_free_cstr(cpath, sbuf);
    return (int32_t)err;
}
int32_t bedrock_os_close(int32_t fd) {
    if (fd < 0) return -EBADF;
    int rc = close(fd);
    return (rc < 0) ? -errno : 0;
}
int64_t bedrock_os_read(int32_t fd, uint8_t *buf, uint64_t n) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = read(fd, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}
int64_t bedrock_os_pread(int32_t fd, uint8_t *buf, uint64_t n, uint64_t off) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = pread(fd, buf, (size_t)n, (off_t)off);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}
int64_t bedrock_os_write(int32_t fd, const uint8_t *buf, uint64_t n) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = write(fd, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}
int64_t bedrock_os_pwrite(int32_t fd, const uint8_t *buf, uint64_t n, uint64_t off) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = pwrite(fd, buf, (size_t)n, (off_t)off);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}
int32_t bedrock_os_fsync(int32_t fd) {
    int rc;
    do {
        rc = fsync(fd);
    } while (rc < 0 && errno == EINTR);
    return (rc < 0) ? -errno : 0;
}
int64_t bedrock_os_fsize(int32_t fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -(int64_t)errno;
    return (int64_t)st.st_size;
}
int32_t bedrock_os_ftruncate(int32_t fd, uint64_t size) {
    int rc;
    do {
        rc = ftruncate(fd, (off_t)size);
    } while (rc < 0 && errno == EINTR);
    return (rc < 0) ? -errno : 0;
}
static int32_t bedrock_os_stat_fill(const struct stat *st, int64_t *out_size, int64_t *out_mtime) {
    if (out_size) *out_size = (int64_t)st->st_size;
    if (out_mtime) *out_mtime = (int64_t)st->st_mtime;
    return S_ISREG(st->st_mode) ? 0 : S_ISDIR(st->st_mode) ? 1 : 2;
}
int32_t bedrock_os_stat(const uint8_t *path, uint64_t plen, int32_t follow, int64_t *out_size, int64_t *out_mtime) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    struct stat st;
    int rc = (follow ? stat : lstat)(cpath, &st);
    int res = (rc != 0) ? -errno : bedrock_os_stat_fill(&st, out_size, out_mtime);
    bedrock_os_free_cstr(cpath, sbuf);
    return (int32_t)res;
}
int32_t bedrock_os_fstat(int32_t fd, int64_t *out_size, int64_t *out_mtime) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    return bedrock_os_stat_fill(&st, out_size, out_mtime);
}
int32_t bedrock_os_exists(const uint8_t *path, uint64_t plen) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    struct stat st;
    int rc = stat(cpath, &st);
    int res;
    if (rc == 0) res = 1;
    else if (errno == ENOENT || errno == ENOTDIR) res = 0;
    else res = -errno;
    bedrock_os_free_cstr(cpath, sbuf);
    return (int32_t)res;
}
int32_t bedrock_os_mkdir(const uint8_t *path, uint64_t plen, uint32_t mode) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    int rc = mkdir(cpath, (mode_t)(mode ? mode : 0755));
    int res = (rc < 0) ? -errno : 0;
    bedrock_os_free_cstr(cpath, sbuf);
    return (int32_t)res;
}
int32_t bedrock_os_unlink(const uint8_t *path, uint64_t plen) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    int rc = unlink(cpath);
    int res = (rc < 0) ? -errno : 0;
    bedrock_os_free_cstr(cpath, sbuf);
    return (int32_t)res;
}
int32_t bedrock_os_rename(const uint8_t *oldp, uint64_t olen, const uint8_t *newp, uint64_t nlen) {
    char sbuf1[512], sbuf2[512];
    char *co = bedrock_os_copy_cstr(oldp, olen, sbuf1, sizeof(sbuf1));
    if (!co) return -EINVAL;
    char *cn = bedrock_os_copy_cstr(newp, nlen, sbuf2, sizeof(sbuf2));
    if (!cn) {
        bedrock_os_free_cstr(co, sbuf1);
        return -EINVAL;
    }
    int rc = rename(co, cn);
    int res = (rc < 0) ? -errno : 0;
    bedrock_os_free_cstr(cn, sbuf2);
    bedrock_os_free_cstr(co, sbuf1);
    return (int32_t)res;
}
#endif
"#;

const OS_DIR_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
void *bedrock_os_dir_open(const uint8_t *path, uint64_t plen, int32_t *out_err) { (void)path; (void)plen; if (out_err) *out_err = 38; return NULL; }
int64_t bedrock_os_dir_next(void *dir, uint8_t *out, uint64_t cap) { (void)dir; (void)out; (void)cap; return -1; }
int64_t bedrock_os_dir_next_typed(void *dir, uint8_t *out, uint64_t cap, int32_t *out_kind) { (void)dir; (void)out; (void)cap; if (out_kind) *out_kind = -1; return -1; }
void bedrock_os_dir_close(void *dir) { (void)dir; }
#else
void *bedrock_os_dir_open(const uint8_t *path, uint64_t plen, int32_t *out_err) {
    char sbuf[512];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) {
        if (out_err) *out_err = EINVAL;
        return NULL;
    }
    DIR *d = opendir(cpath);
    int err = d ? 0 : errno;
    bedrock_os_free_cstr(cpath, sbuf);
    if (!d && out_err) *out_err = err;
    return (void *)d;
}
int64_t bedrock_os_dir_next_typed(void *dir, uint8_t *out, uint64_t cap, int32_t *out_kind) {
    if (!dir || !out) return -1;
    struct dirent *e;
    while ((e = readdir((DIR *)dir)) != NULL) {
        if (e->d_name[0] == '.' && (e->d_name[1] == '\0' || (e->d_name[1] == '.' && e->d_name[2] == '\0'))) continue;
        size_t n = strlen(e->d_name);
        if ((uint64_t)n > cap) continue;
        memcpy(out, e->d_name, n);
        if (out_kind) {
#if defined(DT_REG) && defined(DT_DIR) && defined(DT_UNKNOWN)
            if (e->d_type == DT_REG) *out_kind = 0;
            else if (e->d_type == DT_DIR) *out_kind = 1;
            else if (e->d_type == DT_UNKNOWN) *out_kind = -1;
            else *out_kind = 2;
#else
            *out_kind = -1;
#endif
        }
        return (int64_t)n;
    }
    return -1;
}
int64_t bedrock_os_dir_next(void *dir, uint8_t *out, uint64_t cap) {
    return bedrock_os_dir_next_typed(dir, out, cap, NULL);
}
void bedrock_os_dir_close(void *dir) {
    if (dir) closedir((DIR *)dir);
}
#endif
"#;

const OS_STDIO_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int64_t bedrock_os_stdout_write(const uint8_t *buf, uint64_t n) { (void)buf; (void)n; return -38; }
int64_t bedrock_os_stderr_write(const uint8_t *buf, uint64_t n) { (void)buf; (void)n; return -38; }
int64_t bedrock_os_stdin_read(uint8_t *buf, uint64_t n) { (void)buf; (void)n; return -38; }
int32_t bedrock_os_isatty(int32_t fd) { (void)fd; return 0; }
#else
static int64_t bedrock_os_write_all_fd(int fd, const uint8_t *buf, uint64_t n) {
    uint64_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, (size_t)(n - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            return -(int64_t)errno;
        }
        if (w == 0) break;
        off += (uint64_t)w;
    }
    return (int64_t)off;
}
int64_t bedrock_os_stdout_write(const uint8_t *buf, uint64_t n) {
    return bedrock_os_write_all_fd(1, buf, n);
}
int64_t bedrock_os_stderr_write(const uint8_t *buf, uint64_t n) {
    return bedrock_os_write_all_fd(2, buf, n);
}
int64_t bedrock_os_stdin_read(uint8_t *buf, uint64_t n) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = read(0, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}
int32_t bedrock_os_isatty(int32_t fd) {
    return isatty(fd) ? 1 : 0;
}
#endif
"#;

const OS_ENV_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int64_t bedrock_os_getenv(const uint8_t *key, uint64_t klen, uint8_t *out, uint64_t cap) {
    (void)key; (void)klen; (void)out; (void)cap;
    return -1;
}
#else
int64_t bedrock_os_getenv(const uint8_t *key, uint64_t klen, uint8_t *out, uint64_t cap) {
    char sbuf[256];
    char *ckey = bedrock_os_copy_cstr(key, klen, sbuf, sizeof(sbuf));
    if (!ckey) return -1;
    const char *val = getenv(ckey);
    bedrock_os_free_cstr(ckey, sbuf);
    if (!val) return -1;
    size_t vlen = strlen(val);
    if ((uint64_t)vlen > cap) {
        return -((int64_t)vlen + 1);
    }
    if (vlen > 0 && out) {
        memcpy(out, val, vlen);
    }
    return (int64_t)vlen;
}
#endif
"#;

const OS_THREAD_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int64_t bedrock_os_thread_spawn(void (*entry)(uint8_t *), uint8_t *arg) { (void)entry; (void)arg; return -38; }
int32_t bedrock_os_thread_join(int64_t handle) { (void)handle; return -38; }
uint64_t bedrock_os_cpu_count(void) { return 1; }
#else
typedef struct {
    pthread_t tid;
    void (*entry)(uint8_t *);
    uint8_t *arg;
} BedrockOsThread;

static void *bedrock_os_thread_tramp(void *p) {
    BedrockOsThread *t = (BedrockOsThread *)p;
    t->entry(t->arg);
    return NULL;
}

int64_t bedrock_os_thread_spawn(void (*entry)(uint8_t *), uint8_t *arg) {
    if (!entry) return -EINVAL;
    BedrockOsThread *t = (BedrockOsThread *)malloc(sizeof(BedrockOsThread));
    if (!t) return -ENOMEM;
    t->entry = entry;
    t->arg = arg;
    int rc = pthread_create(&t->tid, NULL, bedrock_os_thread_tramp, t);
    if (rc != 0) {
        free(t);
        return -(int64_t)rc;
    }
    return (int64_t)(uintptr_t)t;
}

int32_t bedrock_os_thread_join(int64_t handle) {
    if (handle <= 0) return -EINVAL;
    BedrockOsThread *t = (BedrockOsThread *)(uintptr_t)handle;
    int rc = pthread_join(t->tid, NULL);
    free(t);
    return (rc != 0) ? -rc : 0;
}

uint64_t bedrock_os_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (uint64_t)n : 1ULL;
}
#endif
"#;

const OS_NET_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int32_t bedrock_os_tcp_listen(const uint8_t *host, uint64_t hlen, uint16_t port, int32_t backlog) { (void)host; (void)hlen; (void)port; (void)backlog; return -38; }
int32_t bedrock_os_tcp_local_port(int32_t fd) { (void)fd; return -38; }
int32_t bedrock_os_tcp_accept(int32_t fd) { (void)fd; return -38; }
int32_t bedrock_os_tcp_connect(const uint8_t *host, uint64_t hlen, uint16_t port) { (void)host; (void)hlen; (void)port; return -38; }
int32_t bedrock_os_unix_listen(const uint8_t *path, uint64_t plen, int32_t backlog) { (void)path; (void)plen; (void)backlog; return -38; }
int32_t bedrock_os_unix_connect(const uint8_t *path, uint64_t plen) { (void)path; (void)plen; return -38; }
int64_t bedrock_os_sock_read(int32_t fd, uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int64_t bedrock_os_sock_write(int32_t fd, const uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int32_t bedrock_os_sock_close(int32_t fd) { (void)fd; return -38; }
int32_t bedrock_os_sock_set_nonblock(int32_t fd, int32_t nb) { (void)fd; (void)nb; return -38; }
int32_t bedrock_os_sock_set_nodelay(int32_t fd, int32_t nd) { (void)fd; (void)nd; return -38; }
int64_t bedrock_os_sendfile(int32_t sock_fd, int32_t file_fd, int64_t off, uint64_t n) { (void)sock_fd; (void)file_fd; (void)off; (void)n; return -38; }
void bedrock_os_ignore_sigpipe(void) {}
int32_t bedrock_os_pipe(int32_t *out_fds) { (void)out_fds; return -38; }
#else
static void bedrock_os_sock_nosigpipe(int fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

static int bedrock_os_parse_ipv4(const char *chost, struct in_addr *out) {
    if (!chost || chost[0] == '\0' || strcmp(chost, "0.0.0.0") == 0) {
        out->s_addr = htonl(INADDR_ANY);
        return 0;
    }
    if (strcmp(chost, "localhost") == 0) {
        out->s_addr = htonl(INADDR_LOOPBACK);
        return 0;
    }
    if (inet_pton(AF_INET, chost, out) == 1) {
        return 0;
    }
    return -EINVAL;
}

int32_t bedrock_os_tcp_listen(const uint8_t *host, uint64_t hlen, uint16_t port, int32_t backlog) {
    char sbuf[256];
    char *chost = bedrock_os_copy_cstr(host, hlen, sbuf, sizeof(sbuf));
    if (!chost) return -EINVAL;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    int prc = bedrock_os_parse_ipv4(chost, &addr.sin_addr);
    bedrock_os_free_cstr(chost, sbuf);
    if (prc != 0) return prc;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    bedrock_os_sock_nosigpipe(fd);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (listen(fd, backlog > 0 ? backlog : 128) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return (int32_t)fd;
}

int32_t bedrock_os_tcp_local_port(int32_t fd) {
    struct sockaddr_in addr;
    socklen_t len = (socklen_t)sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        return -errno;
    }
    return (int32_t)ntohs(addr.sin_port);
}

int32_t bedrock_os_tcp_accept(int32_t fd) {
    int cfd;
    do {
        cfd = accept(fd, NULL, NULL);
    } while (cfd < 0 && errno == EINTR);
    if (cfd < 0) return -errno;
    bedrock_os_sock_nosigpipe(cfd);
    return (int32_t)cfd;
}

int32_t bedrock_os_tcp_connect(const uint8_t *host, uint64_t hlen, uint16_t port) {
    char sbuf[256];
    char *chost = bedrock_os_copy_cstr(host, hlen, sbuf, sizeof(sbuf));
    if (!chost) return -EINVAL;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bedrock_os_parse_ipv4(chost, &addr.sin_addr) == 0) {
        bedrock_os_free_cstr(chost, sbuf);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -errno;
        bedrock_os_sock_nosigpipe(fd);
        int rc;
        do {
            rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        } while (rc < 0 && errno == EINTR);
        if (rc < 0) {
            int e = errno;
            close(fd);
            return -e;
        }
        return (int32_t)fd;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    {
        unsigned p = (unsigned)port;
        char tmp[16];
        size_t ti = 0;
        do {
            tmp[ti++] = (char)('0' + (p % 10U));
            p /= 10U;
        } while (p != 0U);
        for (size_t k = 0; k < ti; k++) {
            port_str[k] = tmp[ti - 1 - k];
        }
        port_str[ti] = '\0';
    }
    int gai = getaddrinfo(chost, port_str, &hints, &res);
    bedrock_os_free_cstr(chost, sbuf);
    if (gai != 0 || !res) return -EINVAL;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        int e = errno;
        freeaddrinfo(res);
        return -e;
    }
    bedrock_os_sock_nosigpipe(fd);
    int rc;
    do {
        rc = connect(fd, res->ai_addr, res->ai_addrlen);
    } while (rc < 0 && errno == EINTR);
    int err = (rc < 0) ? -errno : fd;
    freeaddrinfo(res);
    if (err < 0) close(fd);
    return (int32_t)err;
}

int32_t bedrock_os_unix_listen(const uint8_t *path, uint64_t plen, int32_t backlog) {
    char sbuf[256];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (plen >= sizeof(addr.sun_path)) {
        bedrock_os_free_cstr(cpath, sbuf);
        return -ENAMETOOLONG;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, cpath, (size_t)plen + 1);
    bedrock_os_free_cstr(cpath, sbuf);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    bedrock_os_sock_nosigpipe(fd);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (listen(fd, backlog > 0 ? backlog : 128) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return (int32_t)fd;
}

int32_t bedrock_os_unix_connect(const uint8_t *path, uint64_t plen) {
    char sbuf[256];
    char *cpath = bedrock_os_copy_cstr(path, plen, sbuf, sizeof(sbuf));
    if (!cpath) return -EINVAL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (plen >= sizeof(addr.sun_path)) {
        bedrock_os_free_cstr(cpath, sbuf);
        return -ENAMETOOLONG;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, cpath, (size_t)plen + 1);
    bedrock_os_free_cstr(cpath, sbuf);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    bedrock_os_sock_nosigpipe(fd);
    int rc;
    do {
        rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return (int32_t)fd;
}

int64_t bedrock_os_sock_read(int32_t fd, uint8_t *buf, uint64_t n) {
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = read(fd, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}

int64_t bedrock_os_sock_write(int32_t fd, const uint8_t *buf, uint64_t n) {
    if (n == 0) return 0;
    ssize_t r;
    do {
#if defined(MSG_NOSIGNAL)
        r = send(fd, buf, (size_t)n, MSG_NOSIGNAL);
        if (r < 0 && errno == ENOTSOCK) {
            r = write(fd, buf, (size_t)n);
        }
#else
        r = write(fd, buf, (size_t)n);
#endif
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}

int32_t bedrock_os_sock_close(int32_t fd) {
    if (fd < 0) return -EBADF;
    int rc = close(fd);
    return (rc < 0) ? -errno : 0;
}

int32_t bedrock_os_sock_set_nonblock(int32_t fd, int32_t nb) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -errno;
    if (nb) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return (fcntl(fd, F_SETFL, flags) < 0) ? -errno : 0;
}

int32_t bedrock_os_sock_set_nodelay(int32_t fd, int32_t nd) {
    int v = nd ? 1 : 0;
    return (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v)) < 0) ? -errno : 0;
}

int64_t bedrock_os_sendfile(int32_t sock_fd, int32_t file_fd, int64_t off, uint64_t n) {
    if (n == 0) return 0;
#if defined(__linux__)
    off_t at = (off_t)off;
    ssize_t r;
    do {
        r = sendfile(sock_fd, file_fd, &at, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
#elif defined(__APPLE__)
    off_t len = (off_t)n;
    int rc = sendfile(file_fd, sock_fd, (off_t)off, &len, NULL, 0);
    if (rc == 0 || (len > 0 && (errno == EAGAIN || errno == EINTR))) return (int64_t)len;
    return -(int64_t)errno;
#else
    uint8_t buf[16384];
    size_t chunk = (n < sizeof(buf)) ? (size_t)n : sizeof(buf);
    ssize_t rd;
    do {
        rd = pread(file_fd, buf, chunk, (off_t)off);
    } while (rd < 0 && errno == EINTR);
    if (rd <= 0) return (rd < 0) ? -(int64_t)errno : 0;
    return bedrock_os_sock_write(sock_fd, buf, (uint64_t)rd);
#endif
}

void bedrock_os_ignore_sigpipe(void) {
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
}

int32_t bedrock_os_pipe(int32_t *out_fds) {
    if (!out_fds) return -EINVAL;
    int fds[2];
    if (pipe(fds) != 0) return -errno;
    out_fds[0] = (int32_t)fds[0];
    out_fds[1] = (int32_t)fds[1];
    return 0;
}
#endif
"#;

const OS_POLL_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int32_t bedrock_os_poller_new(void) { return -38; }
int32_t bedrock_os_poller_close(int32_t pfd) { (void)pfd; return -38; }
int32_t bedrock_os_poller_add(int32_t pfd, int32_t fd, uint32_t interests, uint64_t token) { (void)pfd; (void)fd; (void)interests; (void)token; return -38; }
int32_t bedrock_os_poller_del(int32_t pfd, int32_t fd) { (void)pfd; (void)fd; return -38; }
int32_t bedrock_os_poller_wait(int32_t pfd, uint64_t *out_tokens, uint32_t *out_events, uint32_t max_events, int32_t timeout_ms) { (void)pfd; (void)out_tokens; (void)out_events; (void)max_events; (void)timeout_ms; return -38; }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
int32_t bedrock_os_poller_new(void) {
    int kq = kqueue();
    return (kq < 0) ? -errno : (int32_t)kq;
}
int32_t bedrock_os_poller_close(int32_t pfd) {
    if (pfd < 0) return -EBADF;
    return (close(pfd) < 0) ? -errno : 0;
}
int32_t bedrock_os_poller_add(int32_t pfd, int32_t fd, uint32_t interests, uint64_t token) {
#ifdef EV_RECEIPT
    struct kevent evs[2], out[2];
    EV_SET(&evs[0], (uintptr_t)fd, EVFILT_READ,
           (interests & 1U) ? (EV_ADD | EV_ENABLE | EV_RECEIPT) : (EV_DELETE | EV_RECEIPT),
           0, 0, (void *)(uintptr_t)token);
    EV_SET(&evs[1], (uintptr_t)fd, EVFILT_WRITE,
           (interests & 2U) ? (EV_ADD | EV_ENABLE | EV_RECEIPT) : (EV_DELETE | EV_RECEIPT),
           0, 0, (void *)(uintptr_t)token);
    int rc = kevent(pfd, evs, 2, out, 2, NULL);
    if (rc < 0) return -errno;
    for (int i = 0; i < rc; i++) {
        if ((out[i].flags & EV_ERROR) && out[i].data != 0) {
            int want = (out[i].filter == EVFILT_READ) ? (interests & 1U) : (interests & 2U);
            if (want || out[i].data != ENOENT) return -(int32_t)out[i].data;
        }
    }
    return 0;
#else
    struct kevent evs[2];
    int n = 0;
    if (interests & 1U) {
        EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, (void *)(uintptr_t)token);
    }
    if (interests & 2U) {
        EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, (void *)(uintptr_t)token);
    }
    if (n > 0) {
        int rc = kevent(pfd, evs, n, NULL, 0, NULL);
        if (rc < 0) return -errno;
    }
    if (!(interests & 1U)) {
        struct kevent del;
        EV_SET(&del, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        (void)kevent(pfd, &del, 1, NULL, 0, NULL);
    }
    if (!(interests & 2U)) {
        struct kevent del;
        EV_SET(&del, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        (void)kevent(pfd, &del, 1, NULL, 0, NULL);
    }
    return 0;
#endif
}
int32_t bedrock_os_poller_del(int32_t pfd, int32_t fd) {
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    (void)kevent(pfd, &ev, 1, NULL, 0, NULL);
    EV_SET(&ev, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(pfd, &ev, 1, NULL, 0, NULL);
    return 0;
}
int32_t bedrock_os_poller_wait(int32_t pfd, uint64_t *out_tokens, uint32_t *out_events, uint32_t max_events, int32_t timeout_ms) {
    if (max_events == 0) return 0;
    struct kevent sbuf[64];
    struct kevent *evs = (max_events <= 64) ? sbuf : (struct kevent *)malloc(sizeof(struct kevent) * max_events);
    if (!evs) return -ENOMEM;
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    int n;
    do {
        n = kevent(pfd, NULL, 0, evs, (int)max_events, tsp);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        int e = errno;
        if (evs != sbuf) free(evs);
        return -e;
    }
    for (int i = 0; i < n; i++) {
        out_tokens[i] = (uint64_t)(uintptr_t)evs[i].udata;
        uint32_t flags = 0;
        if (evs[i].filter == EVFILT_READ) flags |= 1U;
        if (evs[i].filter == EVFILT_WRITE) flags |= 2U;
        if (evs[i].flags & (EV_EOF | EV_ERROR)) flags |= 4U;
        out_events[i] = flags;
    }
    if (evs != sbuf) free(evs);
    return (int32_t)n;
}
#elif defined(__linux__)
int32_t bedrock_os_poller_new(void) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    return (ep < 0) ? -errno : (int32_t)ep;
}
int32_t bedrock_os_poller_close(int32_t pfd) {
    if (pfd < 0) return -EBADF;
    return (close(pfd) < 0) ? -errno : 0;
}
int32_t bedrock_os_poller_add(int32_t pfd, int32_t fd, uint32_t interests, uint64_t token) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (interests & 1U) ev.events |= EPOLLIN;
    if (interests & 2U) ev.events |= EPOLLOUT;
    ev.data.u64 = token;
    int rc = epoll_ctl(pfd, EPOLL_CTL_ADD, fd, &ev);
    if (rc < 0 && errno == EEXIST) {
        rc = epoll_ctl(pfd, EPOLL_CTL_MOD, fd, &ev);
    }
    return (rc < 0) ? -errno : 0;
}
int32_t bedrock_os_poller_del(int32_t pfd, int32_t fd) {
    int rc = epoll_ctl(pfd, EPOLL_CTL_DEL, fd, NULL);
    return (rc < 0 && errno != ENOENT) ? -errno : 0;
}
int32_t bedrock_os_poller_wait(int32_t pfd, uint64_t *out_tokens, uint32_t *out_events, uint32_t max_events, int32_t timeout_ms) {
    if (max_events == 0) return 0;
    struct epoll_event sbuf[64];
    struct epoll_event *evs = (max_events <= 64) ? sbuf : (struct epoll_event *)malloc(sizeof(struct epoll_event) * max_events);
    if (!evs) return -ENOMEM;
    int n;
    do {
        n = epoll_wait(pfd, evs, (int)max_events, timeout_ms);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        int e = errno;
        if (evs != sbuf) free(evs);
        return -e;
    }
    for (int i = 0; i < n; i++) {
        out_tokens[i] = evs[i].data.u64;
        uint32_t flags = 0;
        if (evs[i].events & EPOLLIN) flags |= 1U;
        if (evs[i].events & EPOLLOUT) flags |= 2U;
        if (evs[i].events & (EPOLLERR | EPOLLHUP)) flags |= 4U;
        out_events[i] = flags;
    }
    if (evs != sbuf) free(evs);
    return (int32_t)n;
}
#else
int32_t bedrock_os_poller_new(void) { return -ENOSYS; }
int32_t bedrock_os_poller_close(int32_t pfd) { (void)pfd; return -ENOSYS; }
int32_t bedrock_os_poller_add(int32_t pfd, int32_t fd, uint32_t interests, uint64_t token) { (void)pfd; (void)fd; (void)interests; (void)token; return -ENOSYS; }
int32_t bedrock_os_poller_del(int32_t pfd, int32_t fd) { (void)pfd; (void)fd; return -ENOSYS; }
int32_t bedrock_os_poller_wait(int32_t pfd, uint64_t *out_tokens, uint32_t *out_events, uint32_t max_events, int32_t timeout_ms) { (void)pfd; (void)out_tokens; (void)out_events; (void)max_events; (void)timeout_ms; return -ENOSYS; }
#endif
"#;

const DST_C: &str = r#"/* Deterministic Simulation Testing (DST) weak default hooks.
 * Overridden by strong harness definitions in `bedrockc test` (`prop_runner.rs`). */
#ifndef BEDROCK_DST_HARNESS_PROVIDED
#if defined(__GNUC__) || defined(__clang__)
#define BEDROCK_DST_WEAK __attribute__((weak))
#else
#define BEDROCK_DST_WEAK
#endif

BEDROCK_DST_WEAK void bedrock_dst_state(uint64_t tag, uint64_t state_hash) {
    (void)tag; (void)state_hash;
}
BEDROCK_DST_WEAK void bedrock_dst_maximize(uint64_t site_id, uint64_t val) {
    (void)site_id; (void)val;
}
BEDROCK_DST_WEAK void bedrock_dst_minimize(uint64_t site_id, uint64_t val) {
    (void)site_id; (void)val;
}
BEDROCK_DST_WEAK void bedrock_dst_assert(uint64_t site_id, int32_t kind, int32_t cond,
                                         const uint8_t *name, uint64_t name_len) {
    (void)site_id;
    if ((kind == 0 && cond == 0) || kind == 3) {
#if !(defined(__wasm__) && !__has_include(<stdlib.h>))
        if (name && name_len > 0) {
            int n = (name_len > 256) ? 256 : (int)name_len;
            fprintf(stderr, "bedrock dst %s failed: %.*s\n",
                    kind == 0 ? "always" : "unreachable", n, (const char *)name);
        } else {
            fprintf(stderr, "bedrock dst %s failed (site %llu)\n",
                    kind == 0 ? "always" : "unreachable",
                    (unsigned long long)site_id);
        }
        abort();
#else
        __builtin_trap();
#endif
    }
}
BEDROCK_DST_WEAK void bedrock_dst_expect(uint64_t site_id, int32_t kind,
                                         const uint8_t *name, uint64_t name_len) {
    (void)site_id; (void)kind; (void)name; (void)name_len;
}
BEDROCK_DST_WEAK void bedrock_dst_event(uint64_t ts_ns, uint64_t node,
                                        const uint8_t *kind, uint64_t kind_len,
                                        int64_t detail_a, int64_t detail_b) {
    (void)ts_ns; (void)node; (void)kind; (void)kind_len; (void)detail_a; (void)detail_b;
}
BEDROCK_DST_WEAK uint64_t bedrock_dst_swarm_mask(void) {
    return ~(uint64_t)0;
}
#endif
"#;

const OS_PROC_C: &str = r#"#if defined(BEDROCK_FREESTANDING_WASM)
int32_t bedrock_os_proc_spawn(const uint8_t *prog, uint64_t prog_len,
                              const uint8_t *args_packed, uint64_t args_len, uint64_t argc,
                              const uint8_t *cwd, uint64_t cwd_len,
                              int32_t stdin_mode, int32_t stdout_mode, int32_t stderr_mode,
                              int64_t *out_pid, int32_t *out_fds) {
    (void)prog; (void)prog_len; (void)args_packed; (void)args_len; (void)argc;
    (void)cwd; (void)cwd_len; (void)stdin_mode; (void)stdout_mode; (void)stderr_mode;
    (void)out_pid; (void)out_fds;
    return -38;
}
int32_t bedrock_os_proc_wait(int64_t pid, int32_t *out_code, int32_t *out_sig) {
    (void)pid; (void)out_code; (void)out_sig; return -38;
}
int32_t bedrock_os_proc_try_wait(int64_t pid, int32_t *out_done, int32_t *out_code, int32_t *out_sig) {
    (void)pid; (void)out_done; (void)out_code; (void)out_sig; return -38;
}
int32_t bedrock_os_proc_kill(int64_t pid, int32_t sig) { (void)pid; (void)sig; return -38; }
int64_t bedrock_os_proc_read(int32_t fd, uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int64_t bedrock_os_proc_write(int32_t fd, const uint8_t *buf, uint64_t n) { (void)fd; (void)buf; (void)n; return -38; }
int32_t bedrock_os_proc_close(int32_t fd) { (void)fd; return -38; }
int32_t bedrock_os_proc_poll2(int32_t fd0, int32_t fd1, int32_t timeout_ms) {
    (void)fd0; (void)fd1; (void)timeout_ms; return -38;
}
#else
static void bedrock_os_set_cloexec(int fd) {
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFD, 0);
        if (fl >= 0) (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    }
}

int32_t bedrock_os_proc_spawn(const uint8_t *prog, uint64_t prog_len,
                              const uint8_t *args_packed, uint64_t args_len, uint64_t argc,
                              const uint8_t *cwd, uint64_t cwd_len,
                              int32_t stdin_mode, int32_t stdout_mode, int32_t stderr_mode,
                              int64_t *out_pid, int32_t *out_fds) {
    if (!prog || prog_len == 0 || !out_pid || !out_fds) return -EINVAL;
    out_fds[0] = -1; out_fds[1] = -1; out_fds[2] = -1;
    *out_pid = -1;

    char prog_stack[512];
    char *prog_c = bedrock_os_copy_cstr(prog, prog_len, prog_stack, sizeof(prog_stack));
    if (!prog_c) return -ENOMEM;

    char cwd_stack[512];
    char *cwd_c = NULL;
    if (cwd && cwd_len > 0) {
        cwd_c = bedrock_os_copy_cstr(cwd, cwd_len, cwd_stack, sizeof(cwd_stack));
        if (!cwd_c) {
            bedrock_os_free_cstr(prog_c, prog_stack);
            return -ENOMEM;
        }
    }

    /* Build NUL-terminated argv array: argv[0] = prog_c, argv[1..argc] from NUL-separated args_packed */
    char *argv_stack[66];
    char **argv = argv_stack;
    char *args_copy = NULL;
    if (argc + 2 > 66) {
        argv = (char **)malloc((size_t)(argc + 2) * sizeof(char *));
        if (!argv) {
            bedrock_os_free_cstr(prog_c, prog_stack);
            if (cwd_c) bedrock_os_free_cstr(cwd_c, cwd_stack);
            return -ENOMEM;
        }
    }
    argv[0] = prog_c;
    if (argc > 0) {
        args_copy = (char *)malloc((size_t)(args_len + 1));
        if (!args_copy) {
            if (argv != argv_stack) free(argv);
            bedrock_os_free_cstr(prog_c, prog_stack);
            if (cwd_c) bedrock_os_free_cstr(cwd_c, cwd_stack);
            return -ENOMEM;
        }
        if (args_len > 0 && args_packed) memcpy(args_copy, args_packed, (size_t)args_len);
        args_copy[args_len] = '\0';
        uint64_t pos = 0;
        for (uint64_t i = 0; i < argc; i++) {
            if (pos > args_len) {
                free(args_copy);
                if (argv != argv_stack) free(argv);
                bedrock_os_free_cstr(prog_c, prog_stack);
                if (cwd_c) bedrock_os_free_cstr(cwd_c, cwd_stack);
                return -EINVAL;
            }
            argv[i + 1] = args_copy + pos;
            while (pos < args_len && args_copy[pos] != '\0') pos++;
            if (pos < args_len) pos++;
        }
    }
    argv[argc + 1] = NULL;

    int in_pipe[2]  = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int rc = 0;

    if (stdin_mode == 1) {
        if (pipe(in_pipe) != 0) { rc = -errno; goto cleanup; }
        bedrock_os_set_cloexec(in_pipe[1]);
    }
    if (stdout_mode == 1) {
        if (pipe(out_pipe) != 0) { rc = -errno; goto cleanup; }
        bedrock_os_set_cloexec(out_pipe[0]);
    }
    if (stderr_mode == 1) {
        if (pipe(err_pipe) != 0) { rc = -errno; goto cleanup; }
        bedrock_os_set_cloexec(err_pipe[0]);
    }

    pid_t pid = -1;
#if !defined(__APPLE__)
    if (cwd_c != NULL) {
        pid = fork();
        if (pid < 0) {
            rc = -errno;
            goto cleanup;
        }
        if (pid == 0) {
            if (stdin_mode == 1) {
                (void)close(in_pipe[1]);
                (void)dup2(in_pipe[0], STDIN_FILENO);
                (void)close(in_pipe[0]);
            } else if (stdin_mode == 2) {
                int devnull = open("/dev/null", O_RDONLY);
                if (devnull >= 0) { (void)dup2(devnull, STDIN_FILENO); (void)close(devnull); }
            }
            if (stdout_mode == 1) {
                (void)close(out_pipe[0]);
                (void)dup2(out_pipe[1], STDOUT_FILENO);
                (void)close(out_pipe[1]);
            } else if (stdout_mode == 2) {
                int devnull = open("/dev/null", O_WRONLY);
                if (devnull >= 0) { (void)dup2(devnull, STDOUT_FILENO); (void)close(devnull); }
            }
            if (stderr_mode == 1) {
                (void)close(err_pipe[0]);
                (void)dup2(err_pipe[1], STDERR_FILENO);
                (void)close(err_pipe[1]);
            } else if (stderr_mode == 2) {
                int devnull = open("/dev/null", O_WRONLY);
                if (devnull >= 0) { (void)dup2(devnull, STDERR_FILENO); (void)close(devnull); }
            }
            if (chdir(cwd_c) != 0) _exit(127);
            execvp(prog_c, argv);
            _exit(127);
        }
    } else
#endif
    {
        posix_spawn_file_actions_t actions;
        int init_rc = posix_spawn_file_actions_init(&actions);
        if (init_rc != 0) { rc = -init_rc; goto cleanup; }

        if (stdin_mode == 1) {
            (void)posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
            (void)posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
        } else if (stdin_mode == 2) {
            (void)posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
        }
        if (stdout_mode == 1) {
            (void)posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
            (void)posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
        } else if (stdout_mode == 2) {
            (void)posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
        }
        if (stderr_mode == 1) {
            (void)posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
            (void)posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
            (void)posix_spawn_file_actions_addclose(&actions, err_pipe[1]);
        } else if (stderr_mode == 2) {
            (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        }
#if defined(__APPLE__)
        if (cwd_c != NULL) {
#if defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED >= 260000
            (void)posix_spawn_file_actions_addchdir(&actions, cwd_c);
#else
            (void)posix_spawn_file_actions_addchdir_np(&actions, cwd_c);
#endif
        }
#endif
        int sp_rc = posix_spawnp(&pid, prog_c, &actions, NULL, argv, environ);
        (void)posix_spawn_file_actions_destroy(&actions);
        if (sp_rc != 0) {
            rc = -sp_rc;
            goto cleanup;
        }
    }

    /* Success: close child ends, hand parent ends to caller. */
    if (in_pipe[0] >= 0)  { (void)close(in_pipe[0]);  in_pipe[0] = -1; }
    if (out_pipe[1] >= 0) { (void)close(out_pipe[1]); out_pipe[1] = -1; }
    if (err_pipe[1] >= 0) { (void)close(err_pipe[1]); err_pipe[1] = -1; }
    out_fds[0] = in_pipe[1];  in_pipe[1] = -1;
    out_fds[1] = out_pipe[0]; out_pipe[0] = -1;
    out_fds[2] = err_pipe[0]; err_pipe[0] = -1;
    *out_pid = (int64_t)pid;
    rc = 0;

cleanup:
    if (in_pipe[0] >= 0)  (void)close(in_pipe[0]);
    if (in_pipe[1] >= 0)  (void)close(in_pipe[1]);
    if (out_pipe[0] >= 0) (void)close(out_pipe[0]);
    if (out_pipe[1] >= 0) (void)close(out_pipe[1]);
    if (err_pipe[0] >= 0) (void)close(err_pipe[0]);
    if (err_pipe[1] >= 0) (void)close(err_pipe[1]);
    if (args_copy) free(args_copy);
    if (argv != argv_stack) free(argv);
    bedrock_os_free_cstr(prog_c, prog_stack);
    if (cwd_c) bedrock_os_free_cstr(cwd_c, cwd_stack);
    return rc;
}

static void bedrock_os_decode_wait_status(int st, int32_t *out_code, int32_t *out_sig) {
    if (WIFEXITED(st)) {
        if (out_code) *out_code = (int32_t)WEXITSTATUS(st);
        if (out_sig)  *out_sig = 0;
    } else if (WIFSIGNALED(st)) {
        if (out_code) *out_code = -1;
        if (out_sig)  *out_sig = (int32_t)WTERMSIG(st);
    } else {
        if (out_code) *out_code = -1;
        if (out_sig)  *out_sig = 0;
    }
}

int32_t bedrock_os_proc_wait(int64_t pid, int32_t *out_code, int32_t *out_sig) {
    if (pid <= 0) return -EINVAL;
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, 0);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    bedrock_os_decode_wait_status(st, out_code, out_sig);
    return 0;
}

int32_t bedrock_os_proc_try_wait(int64_t pid, int32_t *out_done, int32_t *out_code, int32_t *out_sig) {
    if (pid <= 0 || !out_done) return -EINVAL;
    int st = 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &st, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    if (r == 0) {
        *out_done = 0;
        return 0;
    }
    *out_done = 1;
    bedrock_os_decode_wait_status(st, out_code, out_sig);
    return 0;
}

int32_t bedrock_os_proc_kill(int64_t pid, int32_t sig) {
    if (pid <= 0) return -EINVAL;
    return (kill((pid_t)pid, (int)sig) < 0) ? -errno : 0;
}

int64_t bedrock_os_proc_read(int32_t fd, uint8_t *buf, uint64_t n) {
    if (fd < 0) return -EBADF;
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = read(fd, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}

int64_t bedrock_os_proc_write(int32_t fd, const uint8_t *buf, uint64_t n) {
    if (fd < 0) return -EBADF;
    if (n == 0) return 0;
    ssize_t r;
    do {
        r = write(fd, buf, (size_t)n);
    } while (r < 0 && errno == EINTR);
    return (r < 0) ? -(int64_t)errno : (int64_t)r;
}

int32_t bedrock_os_proc_close(int32_t fd) {
    if (fd < 0) return 0;
    return (close(fd) < 0) ? -errno : 0;
}

/* Poll up to two readable pipe fds (passing -1 to ignore an fd).
 * Returns bitmask (bit 0 = fd0 readable/hup, bit 1 = fd1 readable/hup), 0 on timeout, or -errno. */
int32_t bedrock_os_proc_poll2(int32_t fd0, int32_t fd1, int32_t timeout_ms) {
    struct pollfd pfds[2];
    int idx0 = -1, idx1 = -1;
    nfds_t nfds = 0;
    if (fd0 >= 0) {
        idx0 = (int)nfds;
        pfds[nfds].fd = fd0;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (fd1 >= 0) {
        idx1 = (int)nfds;
        pfds[nfds].fd = fd1;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (nfds == 0) return 0;
    int r;
    do {
        r = poll(pfds, nfds, timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    if (r == 0) return 0;
    int32_t mask = 0;
    if (idx0 >= 0 && pfds[idx0].revents != 0) mask |= 1;
    if (idx1 >= 0 && pfds[idx1].revents != 0) mask |= 2;
    return mask;
}
#endif
"#;
