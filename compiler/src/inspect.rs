//! Shared signature, layout, and proof-summary formatting for `lsp` and `def --layout/--proofs`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::expand::find_repo_root;
use crate::kernel::ast::*;
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::{check_program_full, CheckOptions};

// ============================================================================
// Shared Signature & Attribute Formatting Helpers (reused by `lsp.rs`)
// ============================================================================

pub fn format_param(p: &KParam) -> String {
    let sc = match &p.scoped_to {
        Some(t) => format!(" #:scoped-to {}", t),
        None => String::new(),
    };
    match p.mode {
        Mode::Owned => format!("[{} : {}{}]", p.name, p.ty, sc),
        Mode::Ref => format!("[{} : (Ref {}){}]", p.name, p.ty, sc),
        Mode::Mut => format!("[{} : (Mut {}){}]", p.name, p.ty, sc),
    }
}

pub fn format_fn_sig(f: &DFn) -> String {
    if let Some((in_params, out_params, no_suspend)) = f.view_sig() {
        let mut s = format!("(define-view ({}", f.name);
        let user_forall: Vec<&String> = f
            .forall
            .iter()
            .filter(|v| !v.starts_with("__view_R"))
            .collect();
        if !user_forall.is_empty() {
            s.push_str(&format!(
                " #:forall ({})",
                user_forall
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if !f.regions.is_empty() {
            s.push_str(&format!(" #:regions ({})", f.regions.join(" ")));
        }
        if !f.ghosts.is_empty() {
            let gs: Vec<String> = f
                .ghosts
                .iter()
                .map(|g| format!("[{} : {}]", g.name, g.ty))
                .collect();
            s.push_str(&format!(" #:ghost ({})", gs.join(" ")));
        }
        for p in in_params {
            s.push(' ');
            s.push_str(&format_param(p));
        }
        s.push_str(") -> ");
        if no_suspend {
            s.push_str("#:no-suspend ");
        }
        if out_params.len() == 1 {
            s.push_str(&format_param(&out_params[0]));
        } else {
            let outs: Vec<String> = out_params.iter().map(format_param).collect();
            s.push_str(&format!("({})", outs.join(" ")));
        }
        s.push(')');
        return s;
    }

    let mut s = format!("(define-fn ({}", f.name);
    if !f.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", f.forall.join(" ")));
    }
    if !f.regions.is_empty() {
        s.push_str(&format!(" #:regions ({})", f.regions.join(" ")));
    }
    if !f.ghosts.is_empty() {
        let gs: Vec<String> = f
            .ghosts
            .iter()
            .map(|g| format!("[{} : {}]", g.name, g.ty))
            .collect();
        s.push_str(&format!(" #:ghost ({})", gs.join(" ")));
    }
    for p in &f.params {
        s.push(' ');
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_export_c_sig(f: &DExportC) -> String {
    let mut s = format!("(export-c ({}", f.name);
    for p in &f.params {
        s.push(' ');
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_import_c_sig(f: &DImportC) -> String {
    let mut s = format!("(import-c {}", f.name);
    if f.c_name != f.name {
        s.push_str(&format!(" #:c-name \"{}\"", f.c_name));
    }
    s.push_str(" (");
    for (i, p) in f.params.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_struct_sig(st: &DStruct) -> String {
    let mut s = format!("(define-struct {}", st.name);
    if !st.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", st.forall.join(" ")));
    }
    let layout_s = match st.layout {
        StructLayoutKind::C => "c",
        StructLayoutKind::Packed => "packed",
        StructLayoutKind::Opaque => "opaque",
        StructLayoutKind::Union => "union",
    };
    s.push_str(&format!(" #:layout {}", layout_s));
    if let Some(ref d) = st.drop_fn {
        s.push_str(&format!(" #:drop {}", d.name));
    }
    if st.linear {
        s.push_str(" #:linear");
    }
    if st.send {
        s.push_str(" #:send");
    }
    if st.static_zero {
        s.push_str(" #:static-zero");
    }
    if let Some(al) = st.align {
        s.push_str(&format!(" #:align {}", al));
    }
    s.push(')');
    s
}

pub fn format_union_sig(u: &DUnion) -> String {
    let mut s = format!("(define-union {}", u.name);
    if !u.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", u.forall.join(" ")));
    }
    let tags: Vec<&str> = u.variants.iter().map(|v| v.tag.as_str()).collect();
    if !tags.is_empty() {
        s.push_str(&format!(" [{}]", tags.join(" | ")));
    }
    s.push(')');
    s
}

pub fn format_effect_sig(e: &DEffect) -> String {
    let kind = if e.is_taint {
        "#:taint"
    } else {
        match e.kind {
            EffectKind::Abort => "#:abort",
            EffectKind::Call => "#:call",
            EffectKind::Resumable => "#:resumable",
        }
    };
    if e.params.is_empty() && (e.kind == EffectKind::Abort || e.is_taint) {
        format!("(define-effect {} {})", e.name, kind)
    } else {
        let ps: Vec<String> = e.params.iter().map(format_param).collect();
        format!(
            "(define-effect ({} {}) -> {} {})",
            e.name,
            ps.join(" "),
            e.ret_ty,
            kind
        )
    }
}

pub fn format_const_sig(c: &DConst) -> String {
    format!("(define-const {} : {})", c.name, c.ty)
}

pub fn format_global_sig(g: &DGlobal) -> String {
    let kw = match g.scope {
        GlobalScope::Static => "define-static",
        GlobalScope::ThreadLocal => "define-thread-local",
    };
    format!("({} {} : {})", kw, g.name, g.ty)
}

pub fn format_dispatch_table_sig(dt: &DDispatchTable) -> String {
    let ps: Vec<String> = dt.params.iter().map(format_param).collect();
    format!(
        "(define-dispatch-table {} ({}) -> {} [{} entries])",
        dt.name,
        ps.join(" "),
        dt.ret_ty,
        dt.entries.len()
    )
}

pub fn format_actor_sig(a: &DActor) -> String {
    format!(
        "(define-actor {} [{} fields, {} handlers])",
        a.name,
        a.fields.len(),
        a.handlers.len()
    )
}

pub fn format_fn_attrs(attrs: &FnAttrs) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(inl) = attrs.inline {
        out.push(format!(
            "#:inline {}",
            match inl {
                InlineAttr::Always => "always",
                InlineAttr::Never => "never",
            }
        ));
    }
    if attrs.cold {
        out.push("#:cold".to_string());
    }
    if attrs.no_suspend {
        out.push("#:no-suspend".to_string());
    }
    if attrs.cc != CallConv::Default {
        out.push("#:cc preserve-none".to_string());
    }
    if !attrs.target.is_empty() {
        out.push(format!("#:target ({})", attrs.target.join(" ")));
    }
    out
}

// ============================================================================
// Proof Obligation Summary
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct ProofSummary {
    pub total: usize,
    pub tier1: usize,
    pub cache: usize,
    pub z3: usize,
    pub trapped: usize,
    pub deferred: usize,
    pub z3_ms: f64,
    pub items: Vec<Obligation>,
}

impl ProofSummary {
    pub fn from_art_fn(art: &ModuleArtifact, fn_name: &str) -> Self {
        let mut s = Self::default();
        for o in art
            .checked_obls
            .iter()
            .chain(art.deferred_obls.iter())
            .filter(|o| o.fn_name == fn_name)
        {
            s.record(o);
        }
        s
    }

    fn record(&mut self, o: &Obligation) {
        self.total += 1;
        self.z3_ms += o.z3_ms;
        if o.deferred {
            self.deferred += 1;
        }
        match o.tier {
            ProofTier::Tier1 => self.tier1 += 1,
            ProofTier::Cache => self.cache += 1,
            ProofTier::Z3 => self.z3 += 1,
            ProofTier::Trapped => self.trapped += 1,
            ProofTier::Pending => {
                if o.outcome == ObligationOutcome::Trapped {
                    self.trapped += 1;
                }
            }
        }
        self.items.push(o.clone());
    }

    pub fn summary_line(&self) -> String {
        format!(
            "{} total ({} T1 / {} cache / {} Z3 / {} trapped / {} deferred, {:.2} ms Z3)",
            self.total, self.tier1, self.cache, self.z3, self.trapped, self.deferred, self.z3_ms
        )
    }
}

// ============================================================================
// Layout Helpers for Structs & Unions
// ============================================================================

pub fn collect_layout_tables(
    arts: &[ModuleArtifact],
) -> (HashMap<KRef, DStruct>, HashMap<KRef, DUnion>) {
    let mut structs = HashMap::new();
    let mut unions = HashMap::new();
    for art in arts {
        for s in &art.structs {
            structs.insert(KRef::qualified(&art.mod_path, &s.name), s.clone());
        }
        for u in &art.unions {
            unions.insert(KRef::qualified(&art.mod_path, &u.name), u.clone());
        }
    }
    (structs, unions)
}

pub fn format_struct_layout_text(mod_path: &str, st: &DStruct, lenv: &LayoutEnv<'_>) -> String {
    let kref = KRef::qualified(mod_path, &st.name);
    let ty = Type::Struct(kref.clone(), Vec::new());
    let mut out = String::new();
    let layout_kind = match st.layout {
        StructLayoutKind::C => "c",
        StructLayoutKind::Packed => "packed",
        StructLayoutKind::Opaque => "opaque",
        StructLayoutKind::Union => "union",
    };
    if st.forall.is_empty() {
        if let Ok(info) = lenv.struct_layout(&kref, &[]) {
            out.push_str(&format!(
                "  layout: {} | size: {} bytes | align: {} | send: {} | needs-drop: {}",
                layout_kind,
                info.size,
                info.align,
                lenv.is_sendable(&ty),
                lenv.needs_drop(&ty)
            ));
            if let Some(ref d) = st.drop_fn {
                out.push_str(&format!(" | #:drop {}", d.name));
            }
            out.push('\n');
            if let Some(ref inv) = st.invariant {
                out.push_str(&format!("  #:invariant {}\n", inv));
            }
            for f in &st.fields {
                let off = info.field_offsets.get(&f.name).copied().unwrap_or(0);
                let sz_str = lenv
                    .type_size(&f.ty)
                    .map(|n| format!(" ({} B)", n))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "    +{:<4} {} : {}{}\n",
                    off, f.name, f.ty, sz_str
                ));
            }
        }
    } else {
        out.push_str(&format!(
            "  layout: {} | generic forall ({}) | send-attr: {}",
            layout_kind,
            st.forall.join(" "),
            st.send
        ));
        if let Some(ref d) = st.drop_fn {
            out.push_str(&format!(" | #:drop {}", d.name));
        }
        out.push('\n');
        if let Some(ref inv) = st.invariant {
            out.push_str(&format!("  #:invariant {}\n", inv));
        }
        for f in &st.fields {
            out.push_str(&format!("    {} : {}\n", f.name, f.ty));
        }
    }
    out
}

pub fn format_union_layout_text(mod_path: &str, u: &DUnion, lenv: &LayoutEnv<'_>) -> String {
    let kref = KRef::qualified(mod_path, &u.name);
    let ty = Type::Union(kref.clone(), Vec::new());
    let mut out = String::new();
    if u.forall.is_empty() {
        if let Ok(info) = lenv.union_layout(&kref, &[]) {
            out.push_str(&format!(
                "  size: {} bytes | align: {} | tag: {} B | payload-offset: {} | niche: {} | send: {} | needs-drop: {}\n",
                info.size,
                info.align,
                info.tag_size,
                info.payload_offset,
                info.niche.is_some(),
                lenv.is_sendable(&ty),
                lenv.needs_drop(&ty)
            ));
            for (vl, dv) in info.variants.iter().zip(u.variants.iter()) {
                let fs: Vec<String> = dv
                    .fields
                    .iter()
                    .map(|f| {
                        let off = vl.field_offsets.get(&f.name).copied().unwrap_or(0);
                        format!("+{} {}:{}", info.payload_offset + off, f.name, f.ty)
                    })
                    .collect();
                if fs.is_empty() {
                    out.push_str(&format!("    [{}] ({})\n", vl.index, vl.tag));
                } else {
                    out.push_str(&format!("    [{}] ({} {})\n", vl.index, vl.tag, fs.join(", ")));
                }
            }
        }
    } else {
        out.push_str(&format!("  generic forall ({})\n", u.forall.join(" ")));
        for (idx, dv) in u.variants.iter().enumerate() {
            let fs: Vec<String> = dv
                .fields
                .iter()
                .map(|f| format!("{}:{}", f.name, f.ty))
                .collect();
            if fs.is_empty() {
                out.push_str(&format!("    [{}] ({})\n", idx, dv.tag));
            } else {
                out.push_str(&format!("    [{}] ({} {})\n", idx, dv.tag, fs.join(", ")));
            }
        }
    }
    out
}

fn resolve_proof_cache_for_inspect(entry: &Path, enabled: bool) -> Option<PathBuf> {
    if !enabled {
        return None;
    }
    if let Ok(env_dir) = std::env::var("BEDROCK_PROOF_CACHE_DIR") {
        let s = env_dir.trim();
        let lower = s.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "off" | "0") {
            return None;
        }
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    let root = find_repo_root(entry);
    Some(root.join(".bedrock-proof-cache"))
}

// ============================================================================
// Compiler-Checked Layout & Proof Details for `def --layout / --proofs`
// ============================================================================

pub fn inspect_symbol(
    file: &Path,
    name: &str,
    want_layout: bool,
    want_proofs: bool,
    use_cache: bool,
) -> Result<String, String> {
    let check_opts = CheckOptions {
        proof_cache_dir: resolve_proof_cache_for_inspect(file, use_cache),
        use_expand_cache: use_cache,
        checked_mode: false,
        rlimit: 5_000_000,
    };
    let empty = HashMap::new();
    let (entry_mod_path, _mods, arts, _timings) =
        check_program_full(file, &empty, &check_opts, None)?;
    let root_art = arts
        .iter()
        .find(|a| a.mod_path == entry_mod_path)
        .ok_or_else(|| format!("def: checked module `{}` not found", entry_mod_path))?;

    let mut out = String::new();
    if want_layout {
        let (all_structs, all_unions) = collect_layout_tables(&arts);
        let lcache = LayoutCache::default();
        let lenv = LayoutEnv {
            structs: (&all_structs).into(),
            unions: (&all_unions).into(),
            ptr_size: std::mem::size_of::<usize>(),
            cache: Some(&lcache),
        };
        if let Some(st) = root_art.structs.iter().find(|s| s.name == name) {
            out.push_str(&format_struct_layout_text(&root_art.mod_path, st, &lenv));
        } else if let Some(u) = root_art.unions.iter().find(|u| u.name == name) {
            out.push_str(&format_union_layout_text(&root_art.mod_path, u, &lenv));
        } else {
            out.push_str("  layout: (only available for structs and unions)\n");
        }
    }
    if want_proofs {
        let ps = ProofSummary::from_art_fn(root_art, name);
        out.push_str(&format!("  proofs: {}\n", ps.summary_line()));
        for o in &ps.items {
            let ms = if o.z3_ms > 0.0 {
                format!(", {:.2} ms", o.z3_ms)
            } else {
                String::new()
            };
            let def_tag = if o.deferred { ", deferred" } else { "" };
            out.push_str(&format!(
                "    [{}] {}: {} (line {}{}{})\n",
                o.tier.as_str(),
                o.reason,
                o.goal,
                o.loc.line,
                ms,
                def_tag
            ));
        }
    }
    Ok(out)
}
