//! Native hygienic `syntax-rules` / `define-syntax-rule` / `let-syntax` macro expander.
//!
//! Eliminates Racket subprocess invocations for pure `#lang bedrock` modules that use
//! standard hygienic pattern/template macros (including `bedrock/std/sys.rkt`).
//!
//! Hygiene guarantees:
//!   1. **Call-site binder hygiene**: template-introduced binders (in `let`, `let*`, `var`,
//!      `loop`, `for-index`, `for-slice`, `for-vec`, `let-view`, `with-view`, `use-view`,
//!      `lambda`, `match`, `if-let`, `when-let`, `handle`, `with-arena`, `define-fn`,
//!      `define-view`, `export-c`) that did NOT originate from a pattern variable are
//!      alpha-renamed to `<name>#__m<step>` consistently across their lexical scope.
//!   2. **Definition-site free-reference hygiene**: free identifiers in a macro template
//!      that are neither pattern variables, template-bound locals, nor kernel keywords
//!      resolve against the defining module's captured `def_refs` (`SExprKind::ResolvedSym`),
//!      so `(require (only-in bedrock/std/sys with-step-clock step-clock-new))` works even
//!      when the caller did not import `Clock` or `step-clock-next!`, and caller locals
//!      never capture definition-site references.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::KRef;
use crate::sexpr::{Loc, SExpr, SExprKind};

pub const MAX_EXPANSION_DEPTH: usize = 256;

/// Definition-site binding captured by a `MacroDef` for hygienic free-reference resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefRef {
    Struct(KRef),
    Union(KRef),
    Variant(KRef, String), // (union_ref, original_tag)
    Effect(KRef),
    Const(KRef),
    Global(KRef),
    DispatchTable(KRef),
    Fn(KRef),
    Actor(KRef),
    /// Local variable captured at the definition site of a `let-syntax` macro.
    Local(String),
    /// Built-in `bedrock/std/bytes-sugar` form imported at the macro's definition site,
    /// carrying definition-site resolutions for any helper functions (`bytes-from-slice`,
    /// `bytes-empty`, `bytes-len`, `bytes-get`, `bytes-append-slice!`, `bytebuf-append-slice!`)
    /// emitted during desugaring.
    BytesSugar(Vec<(String, KRef)>),
}

#[derive(Clone, Debug)]
pub enum Pattern {
    Wildcard,
    Literal(String),
    Var(String),
    Keyword(String),
    Int(i128),
    Float(f64),
    Bool(bool),
    Char(u32),
    Str(String),
    Bytes(Vec<u8>),
    List {
        prefix: Vec<Pattern>,
        ellipsis: Option<Box<Pattern>>,
        suffix: Vec<Pattern>,
    },
}

#[derive(Clone, Debug)]
pub struct TmplItem {
    pub tmpl: Template,
    pub ellipsis_depth: usize,
}

#[derive(Clone, Debug)]
pub enum Template {
    Var(String),
    Sym(String),
    Keyword(String),
    Int(i128),
    Float(f64),
    Bool(bool),
    Char(u32),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<TmplItem>),
}

#[derive(Clone, Debug)]
pub struct MacroRule {
    pub pattern: Pattern,
    pub template: Template,
}

#[derive(Clone, Debug)]
pub struct MacroDef {
    pub name: String,
    pub def_mod: String,
    pub literals: Vec<String>,
    pub rules: Vec<MacroRule>,
    pub def_refs: HashMap<String, DefRef>,
    pub def_macros: HashMap<String, MacroDef>,
    pub loc: Loc,
}

impl MacroDef {
    /// Returns true if any rule template directly mentions `self.name` as a template symbol.
    pub fn is_self_recursive(&self) -> bool {
        let mut syms = HashSet::new();
        for r in &self.rules {
            collect_free_template_syms(&r.template, &HashSet::new(), &mut syms);
        }
        syms.contains(&self.name)
    }
}

/// Returns `true` iff `form` is a native `syntax-rules` or `define-syntax-rule` definition
/// that `bedrockc` can expand directly without invoking Racket:
/// - `(define-syntax <sym> (syntax-rules [ellipsis] (<lit> ...) [pat tmpl] ...))`
/// - `(define-syntax-rule (<sym> <pat> ...) <tmpl>)`
///
/// Forms containing opaque Racket reader datums (e.g. dotted pairs `(a . b)` or vectors `#(...)`)
/// return `false` so they fall back to Racket expansion.
pub fn is_native_syntax_def(form: &SExpr) -> bool {
    let Some(xs) = form.as_list() else {
        return false;
    };
    if xs.len() != 3 || contains_opaque(form) {
        return false;
    }
    match xs[0].as_sym() {
        Some("define-syntax") => xs[1].as_sym().is_some() && is_syntax_rules_form(&xs[2]),
        Some("define-syntax-rule") => xs[1]
            .as_list()
            .is_some_and(|hdr| hdr.first().and_then(SExpr::as_sym).is_some()),
        _ => false,
    }
}

fn is_syntax_rules_form(x: &SExpr) -> bool {
    let Some(xs) = x.as_list() else {
        return false;
    };
    if xs.first().and_then(SExpr::as_sym) != Some("syntax-rules") {
        return false;
    }
    // Standard: (syntax-rules (lit ...) clause ...)
    // Custom ellipsis: (syntax-rules ellip (lit ...) clause ...)
    (xs.len() >= 2 && xs[1].as_list().is_some())
        || (xs.len() >= 3 && xs[1].as_sym().is_some() && xs[2].as_list().is_some())
}

fn contains_opaque(x: &SExpr) -> bool {
    match &x.kind {
        SExprKind::Opaque(_) => true,
        SExprKind::List(xs) => xs.iter().any(contains_opaque),
        _ => false,
    }
}

/// Parse a top-level `(define-syntax name (syntax-rules ...))` or
/// `(define-syntax-rule (name pat ...) tmpl)` form into a `MacroDef`.
pub fn parse_macro_def(form: &SExpr, def_mod: &str) -> Result<MacroDef, String> {
    let xs = form.as_list().ok_or_else(|| {
        format!(
            "bedrock [macro]: {}: expected syntax definition list",
            form.loc
        )
    })?;
    let head = xs.first().and_then(SExpr::as_sym).ok_or_else(|| {
        format!(
            "bedrock [macro]: {}: expected define-syntax or define-syntax-rule",
            form.loc
        )
    })?;
    match head {
        "define-syntax" => {
            if xs.len() != 3 {
                return Err(format!(
                    "bedrock [macro]: {}: expected `(define-syntax name (syntax-rules ...))`",
                    form.loc
                ));
            }
            let name = xs[1].as_sym().ok_or_else(|| {
                format!(
                    "bedrock [macro]: {}: `define-syntax` expects a macro name symbol",
                    xs[1].loc
                )
            })?;
            parse_syntax_rules(name, def_mod, &xs[2], &form.loc)
        }
        "define-syntax-rule" => {
            if xs.len() != 3 {
                return Err(format!(
                    "bedrock [macro]: {}: expected `(define-syntax-rule (name pat ...) tmpl)`",
                    form.loc
                ));
            }
            let hdr = xs[1].as_list().ok_or_else(|| {
                format!(
                    "bedrock [macro]: {}: `define-syntax-rule` expects pattern list `(name pat ...)`",
                    xs[1].loc
                )
            })?;
            let name = hdr.first().and_then(SExpr::as_sym).ok_or_else(|| {
                format!(
                    "bedrock [macro]: {}: `define-syntax-rule` pattern must start with macro name",
                    xs[1].loc
                )
            })?;
            let literals = HashSet::new();
            let mut pat_vars = HashMap::new();
            let pattern = compile_clause_pattern(&xs[1], "...", &literals, &mut pat_vars)?;
            let template = compile_template(&xs[2], "...", true, &pat_vars)?;
            validate_template_depths(&template, 0, &pat_vars, &xs[2].loc)?;
            Ok(MacroDef {
                name: name.to_string(),
                def_mod: def_mod.to_string(),
                literals: Vec::new(),
                rules: vec![MacroRule { pattern, template }],
                def_refs: HashMap::new(),
                def_macros: HashMap::new(),
                loc: form.loc.clone(),
            })
        }
        other => Err(format!(
            "bedrock [macro]: {}: unsupported syntax definition form `{}`",
            form.loc, other
        )),
    }
}

/// Parse a `(syntax-rules [ellipsis] (lit ...) [pat tmpl] ...)` transformer expression.
pub fn parse_syntax_rules(
    name: &str,
    def_mod: &str,
    rhs: &SExpr,
    loc: &Loc,
) -> Result<MacroDef, String> {
    let xs = rhs.as_list().ok_or_else(|| {
        format!(
            "bedrock [macro]: {}: expected `(syntax-rules (lit ...) [pat tmpl] ...)` for macro `{}`",
            rhs.loc, name
        )
    })?;
    if xs.first().and_then(SExpr::as_sym) != Some("syntax-rules") {
        return Err(format!(
            "bedrock [macro]: {}: expected `syntax-rules` transformer for macro `{}`",
            rhs.loc, name
        ));
    }
    let (ellipsis_sym, lit_expr, clause_exprs) =
        if xs.len() >= 3 && xs[1].as_sym().is_some() && xs[2].as_list().is_some() {
            (xs[1].as_sym().unwrap(), &xs[2], &xs[3..])
        } else if xs.len() >= 2 && xs[1].as_list().is_some() {
            ("...", &xs[1], &xs[2..])
        } else {
            return Err(format!(
                "bedrock [macro]: {}: malformed `syntax-rules` for macro `{}` (expected literal list)",
                rhs.loc, name
            ));
        };

    let lit_list = lit_expr.as_list().unwrap();
    let mut literals_vec = Vec::with_capacity(lit_list.len());
    let mut literals_set = HashSet::with_capacity(lit_list.len());
    for l in lit_list {
        let s = l.as_sym().ok_or_else(|| {
            format!(
                "bedrock [macro]: {}: `syntax-rules` literal must be an identifier",
                l.loc
            )
        })?;
        if s == ellipsis_sym {
            return Err(format!(
                "bedrock [macro]: {}: ellipsis `{}` cannot appear in literals list",
                l.loc, ellipsis_sym
            ));
        }
        if literals_set.insert(s.to_string()) {
            literals_vec.push(s.to_string());
        }
    }

    let mut rules = Vec::with_capacity(clause_exprs.len());
    for cl in clause_exprs {
        let cl_xs = cl.as_list().ok_or_else(|| {
            format!(
                "bedrock [macro]: {}: expected `[pattern template]` clause in macro `{}`",
                cl.loc, name
            )
        })?;
        if cl_xs.len() != 2 {
            return Err(format!(
                "bedrock [macro]: {}: `syntax-rules` clause in macro `{}` must have exactly 2 elements `[pattern template]`",
                cl.loc, name
            ));
        }
        let mut pat_vars = HashMap::new();
        let pattern = compile_clause_pattern(&cl_xs[0], ellipsis_sym, &literals_set, &mut pat_vars)?;
        let template = compile_template(&cl_xs[1], ellipsis_sym, true, &pat_vars)?;
        validate_template_depths(&template, 0, &pat_vars, &cl_xs[1].loc)?;
        rules.push(MacroRule { pattern, template });
    }

    Ok(MacroDef {
        name: name.to_string(),
        def_mod: def_mod.to_string(),
        literals: literals_vec,
        rules,
        def_refs: HashMap::new(),
        def_macros: HashMap::new(),
        loc: loc.clone(),
    })
}

fn compile_clause_pattern(
    pat_sexpr: &SExpr,
    ellipsis_sym: &str,
    literals: &HashSet<String>,
    pat_vars: &mut HashMap<String, usize>,
) -> Result<Pattern, String> {
    let xs = pat_sexpr.as_list().ok_or_else(|| {
        format!(
            "bedrock [macro]: {}: macro clause pattern must be a parenthesized list",
            pat_sexpr.loc
        )
    })?;
    if xs.is_empty() {
        return Err(format!(
            "bedrock [macro]: {}: macro clause pattern cannot be empty ()",
            pat_sexpr.loc
        ));
    }
    if xs[0].as_sym().is_none() {
        return Err(format!(
            "bedrock [macro]: {}: macro clause pattern must start with identifier or `_`",
            xs[0].loc
        ));
    }
    if xs.get(1).and_then(SExpr::as_sym) == Some(ellipsis_sym) {
        return Err(format!(
            "bedrock [macro]: {}: ellipsis `{}` cannot immediately follow macro keyword",
            xs[1].loc, ellipsis_sym
        ));
    }
    let (mut prefix, ellipsis, suffix) =
        compile_list_pattern_items(&xs[1..], ellipsis_sym, literals, 0, pat_vars)?;
    prefix.insert(0, Pattern::Wildcard);
    Ok(Pattern::List {
        prefix,
        ellipsis,
        suffix,
    })
}

fn compile_list_pattern_items(
    xs: &[SExpr],
    ellipsis_sym: &str,
    literals: &HashSet<String>,
    depth: usize,
    pat_vars: &mut HashMap<String, usize>,
) -> Result<(Vec<Pattern>, Option<Box<Pattern>>, Vec<Pattern>), String> {
    let mut ellip_pos: Option<usize> = None;
    for (i, item) in xs.iter().enumerate() {
        if item.as_sym() == Some(ellipsis_sym) {
            if i == 0 {
                return Err(format!(
                    "bedrock [macro]: {}: unexpected ellipsis `{}` at start of list pattern",
                    item.loc, ellipsis_sym
                ));
            }
            if ellip_pos.is_some() {
                return Err(format!(
                    "bedrock [macro]: {}: multiple ellipses `{}` in the same list pattern",
                    item.loc, ellipsis_sym
                ));
            }
            ellip_pos = Some(i);
        }
    }

    if let Some(ep) = ellip_pos {
        let mut prefix = Vec::with_capacity(ep - 1);
        for item in &xs[..ep - 1] {
            prefix.push(compile_pattern(item, ellipsis_sym, literals, depth, pat_vars)?);
        }
        let rep = compile_pattern(&xs[ep - 1], ellipsis_sym, literals, depth + 1, pat_vars)?;
        let mut suffix = Vec::with_capacity(xs.len() - ep - 1);
        for item in &xs[ep + 1..] {
            suffix.push(compile_pattern(item, ellipsis_sym, literals, depth, pat_vars)?);
        }
        Ok((prefix, Some(Box::new(rep)), suffix))
    } else {
        let mut prefix = Vec::with_capacity(xs.len());
        for item in xs {
            prefix.push(compile_pattern(item, ellipsis_sym, literals, depth, pat_vars)?);
        }
        Ok((prefix, None, Vec::new()))
    }
}

fn compile_pattern(
    x: &SExpr,
    ellipsis_sym: &str,
    literals: &HashSet<String>,
    depth: usize,
    pat_vars: &mut HashMap<String, usize>,
) -> Result<Pattern, String> {
    match &x.kind {
        SExprKind::Symbol(s) | SExprKind::ResolvedSym(s, _) => {
            if s == ellipsis_sym {
                return Err(format!(
                    "bedrock [macro]: {}: misplaced ellipsis `{}` in pattern",
                    x.loc, ellipsis_sym
                ));
            }
            if literals.contains(s) {
                Ok(Pattern::Literal(s.clone()))
            } else if s == "_" {
                Ok(Pattern::Wildcard)
            } else {
                if pat_vars.contains_key(s) {
                    return Err(format!(
                        "bedrock [macro]: {}: duplicate pattern variable `{}`",
                        x.loc, s
                    ));
                }
                pat_vars.insert(s.clone(), depth);
                Ok(Pattern::Var(s.clone()))
            }
        }
        SExprKind::Keyword(k) => Ok(Pattern::Keyword(k.clone())),
        SExprKind::Int(n) => Ok(Pattern::Int(*n)),
        SExprKind::Float(f) => Ok(Pattern::Float(*f)),
        SExprKind::Bool(b) => Ok(Pattern::Bool(*b)),
        SExprKind::Char(c) => Ok(Pattern::Char(*c as u32)),
        SExprKind::Str(s) => Ok(Pattern::Str(s.clone())),
        SExprKind::Bytes(b) => Ok(Pattern::Bytes(b.clone())),
        SExprKind::List(xs) => {
            let (prefix, ellipsis, suffix) =
                compile_list_pattern_items(xs, ellipsis_sym, literals, depth, pat_vars)?;
            Ok(Pattern::List {
                prefix,
                ellipsis,
                suffix,
            })
        }
        SExprKind::Opaque(s) => Err(format!(
            "bedrock [macro]: {}: unsupported Racket datum `{}` in syntax-rules pattern",
            x.loc, s
        )),
    }
}

fn compile_template(
    x: &SExpr,
    ellipsis_sym: &str,
    ellipsis_enabled: bool,
    pat_vars: &HashMap<String, usize>,
) -> Result<Template, String> {
    match &x.kind {
        SExprKind::Symbol(s) | SExprKind::ResolvedSym(s, _) => {
            if ellipsis_enabled && s == ellipsis_sym {
                return Err(format!(
                    "bedrock [macro]: {}: misplaced ellipsis `{}` in template",
                    x.loc, ellipsis_sym
                ));
            }
            if pat_vars.contains_key(s) {
                Ok(Template::Var(s.clone()))
            } else {
                Ok(Template::Sym(s.clone()))
            }
        }
        SExprKind::Keyword(k) => Ok(Template::Keyword(k.clone())),
        SExprKind::Int(n) => Ok(Template::Int(*n)),
        SExprKind::Float(f) => Ok(Template::Float(*f)),
        SExprKind::Bool(b) => Ok(Template::Bool(*b)),
        SExprKind::Char(c) => Ok(Template::Char(*c as u32)),
        SExprKind::Str(s) => Ok(Template::Str(s.clone())),
        SExprKind::Bytes(b) => Ok(Template::Bytes(b.clone())),
        SExprKind::List(xs) => {
            // R7RS/Racket ellipsis escape: `(... <template>)` disables ellipsis inside `<template>`.
            if ellipsis_enabled && xs.len() == 2 && xs[0].as_sym() == Some(ellipsis_sym) {
                return compile_template(&xs[1], ellipsis_sym, false, pat_vars);
            }
            let mut items = Vec::with_capacity(xs.len());
            let mut i = 0;
            while i < xs.len() {
                if ellipsis_enabled && xs[i].as_sym() == Some(ellipsis_sym) {
                    return Err(format!(
                        "bedrock [macro]: {}: unexpected ellipsis `{}` in template",
                        xs[i].loc, ellipsis_sym
                    ));
                }
                let tmpl = compile_template(&xs[i], ellipsis_sym, ellipsis_enabled, pat_vars)?;
                let mut ellipsis_depth = 0usize;
                while ellipsis_enabled
                    && i + 1 < xs.len()
                    && xs[i + 1].as_sym() == Some(ellipsis_sym)
                {
                    ellipsis_depth += 1;
                    i += 1;
                }
                items.push(TmplItem {
                    tmpl,
                    ellipsis_depth,
                });
                i += 1;
            }
            Ok(Template::List(items))
        }
        SExprKind::Opaque(s) => Err(format!(
            "bedrock [macro]: {}: unsupported Racket datum `{}` in syntax-rules template",
            x.loc, s
        )),
    }
}

fn max_pat_depth_in(tmpl: &Template, pat_vars: &HashMap<String, usize>) -> Option<usize> {
    match tmpl {
        Template::Var(v) => pat_vars.get(v).copied(),
        Template::List(items) => {
            let mut best: Option<usize> = None;
            for item in items {
                if let Some(d) = max_pat_depth_in(&item.tmpl, pat_vars) {
                    best = Some(best.map_or(d, |cur| cur.max(d)));
                }
            }
            best
        }
        _ => None,
    }
}

fn validate_template_depths(
    tmpl: &Template,
    cur_depth: usize,
    pat_vars: &HashMap<String, usize>,
    loc: &Loc,
) -> Result<(), String> {
    match tmpl {
        Template::Var(v) => {
            let need = pat_vars.get(v).copied().unwrap_or(0);
            if cur_depth < need {
                return Err(format!(
                    "bedrock [macro]: {}: missing ellipsis `...` for pattern variable `{}` (requires depth {}, used at depth {})",
                    loc, v, need, cur_depth
                ));
            }
            Ok(())
        }
        Template::List(items) => {
            for item in items {
                if item.ellipsis_depth > 0 {
                    let next_depth = cur_depth + item.ellipsis_depth;
                    match max_pat_depth_in(&item.tmpl, pat_vars) {
                        Some(max_d) if max_d >= next_depth => {}
                        _ => {
                            return Err(format!(
                                "bedrock [macro]: {}: too many ellipses `...` in template (no pattern variable of depth >= {})",
                                loc, next_depth
                            ));
                        }
                    }
                    validate_template_depths(&item.tmpl, next_depth, pat_vars, loc)?;
                } else {
                    validate_template_depths(&item.tmpl, cur_depth, pat_vars, loc)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Populate `mdef.def_refs` with only the top-level / imported symbols that actually
/// appear free in `mdef`'s templates (excluding kernel keywords and template-local binders).
pub fn populate_macro_def_refs(mdef: &mut MacroDef, in_scope_refs: &HashMap<String, DefRef>) {
    let mut free_syms = HashSet::new();
    for rule in &mdef.rules {
        collect_free_template_syms(&rule.template, &HashSet::new(), &mut free_syms);
    }
    mdef.def_refs.clear();
    for sym in free_syms {
        if let Some(dref) = in_scope_refs.get(&sym) {
            if !is_kernel_keyword(&sym) || matches!(dref, DefRef::BytesSugar(_)) {
                mdef.def_refs.insert(sym, dref.clone());
            }
        }
    }
}

/// Populate `mdef.def_macros` with any helper macros from the defining module that appear
/// free in `mdef`'s templates (excluding `mdef.name` itself to avoid cyclic embedding;
/// self-recursion is handled directly during expansion).
pub fn populate_macro_def_macros(mdef: &mut MacroDef, all_macros: &HashMap<String, MacroDef>) {
    let mut free_syms = HashSet::new();
    for rule in &mdef.rules {
        collect_free_template_syms(&rule.template, &HashSet::new(), &mut free_syms);
    }
    mdef.def_macros.clear();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(mdef.name.clone());
    let mut work: Vec<String> = free_syms.into_iter().collect();
    while let Some(sym) = work.pop() {
        if is_kernel_keyword(&sym) || !seen.insert(sym.clone()) {
            continue;
        }
        if let Some(target) = all_macros.get(&sym) {
            let mut copy = target.clone();
            // Prevent accidental back-reference cycles into `mdef`
            copy.def_macros.remove(&mdef.name);
            let mut sub_syms = HashSet::new();
            for rule in &copy.rules {
                collect_free_template_syms(&rule.template, &HashSet::new(), &mut sub_syms);
            }
            for s in sub_syms {
                if !seen.contains(&s) {
                    work.push(s);
                }
            }
            mdef.def_macros.insert(sym, copy);
        }
    }
}

fn collect_match_pattern_syms(
    pat: &Template,
    bound: &HashSet<String>,
    inner: &mut HashSet<String>,
    out: &mut HashSet<String>,
) {
    match pat {
        Template::Sym(s) if s == "_" || s == "else" => {}
        Template::Sym(s) => {
            if !bound.contains(s) && !is_kernel_keyword(s) {
                out.insert(s.clone());
            }
            if !s.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                inner.insert(s.clone());
            }
        }
        Template::List(pl) if !pl.is_empty() => {
            if let Template::Sym(h) = &pl[0].tmpl {
                if h == "or" || h == "box" {
                    for sub in &pl[1..] {
                        collect_match_pattern_syms(&sub.tmpl, bound, inner, out);
                    }
                    return;
                }
            }
            collect_free_template_syms(&pl[0].tmpl, bound, out);
            for sub in &pl[1..] {
                collect_match_pattern_syms(&sub.tmpl, bound, inner, out);
            }
        }
        _ => {}
    }
}

/// Collect free template symbols (ignoring template-introduced binders, field names, etc.)
/// so `def_refs` and `def_macros` remain minimal and accurate for `check_cache` hashing.
fn collect_free_template_syms(tmpl: &Template, bound: &HashSet<String>, out: &mut HashSet<String>) {
    match tmpl {
        Template::Sym(s) => {
            if !bound.contains(s) && (!is_kernel_keyword(s) || is_bytes_sugar_form(s)) {
                out.insert(s.clone());
            }
        }
        Template::List(items) => {
            if items.is_empty() {
                return;
            }
            let head = if items[0].ellipsis_depth == 0 {
                match &items[0].tmpl {
                    Template::Sym(s) if !bound.contains(s) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            match head {
                Some("quote" | "define-syntax" | "define-syntax-rule" | "syntax-rules") => {}
                Some("field") if items.len() == 3 && items[2].ellipsis_depth == 0 => {
                    collect_free_template_syms(&items[1].tmpl, bound, out);
                }
                Some("set-field!" | "replace-field!")
                    if items.len() == 4 && items[2].ellipsis_depth == 0 =>
                {
                    collect_free_template_syms(&items[1].tmpl, bound, out);
                    collect_free_template_syms(&items[3].tmpl, bound, out);
                }
                Some("actor-send!" | "actor-ask!")
                    if items.len() >= 3 && items[2].ellipsis_depth == 0 =>
                {
                    collect_free_template_syms(&items[1].tmpl, bound, out);
                    for it in &items[3..] {
                        collect_free_template_syms(&it.tmpl, bound, out);
                    }
                }
                Some("let" | "let*" | "var") if items.len() >= 2 => {
                    let seq = head != Some("let");
                    if let Template::List(bs) = &items[1].tmpl {
                        if items[1].ellipsis_depth == 0 && !looks_like_single_binding(bs) {
                            let mut inner = bound.clone();
                            for b in bs {
                                if let Template::List(bl) = &b.tmpl {
                                    collect_let_binding_free_syms(bl, seq, bound, &mut inner, out);
                                } else {
                                    collect_free_template_syms(&b.tmpl, if seq { &inner } else { bound }, out);
                                }
                            }
                            collect_body_seq_free_syms(&items[2..], &inner, out);
                            return;
                        }
                    }
                    // Statement-style or unknown shape
                    let mut inner = bound.clone();
                    for b in &items[1..] {
                        if let Template::List(bl) = &b.tmpl {
                            collect_let_binding_free_syms(bl, true, bound, &mut inner, out);
                        } else {
                            collect_free_template_syms(&b.tmpl, &inner, out);
                        }
                    }
                }
                Some("handle") if items.len() >= 2 => {
                    collect_free_template_syms(&items[1].tmpl, bound, out);
                    for cl in &items[2..] {
                        if let Template::List(cl_items) = &cl.tmpl {
                            if !cl_items.is_empty() {
                                let mut inner = bound.clone();
                                if let Template::List(pat) = &cl_items[0].tmpl {
                                    if let Some(eff) = pat.first() {
                                        collect_free_template_syms(&eff.tmpl, bound, out);
                                    }
                                    for v in pat.iter().skip(1) {
                                        if let Template::Sym(vn) = &v.tmpl {
                                            inner.insert(vn.clone());
                                        }
                                    }
                                }
                                collect_body_seq_free_syms(&cl_items[1..], &inner, out);
                            }
                        } else {
                            collect_free_template_syms(&cl.tmpl, bound, out);
                        }
                    }
                }
                Some("match") if items.len() >= 3 => {
                    let start = if matches!(items[1].tmpl, Template::Keyword(_)) { 2 } else { 1 };
                    if start < items.len() {
                        collect_free_template_syms(&items[start].tmpl, bound, out);
                        for arm in &items[start + 1..] {
                            if let Template::List(al) = &arm.tmpl {
                                if !al.is_empty() {
                                    let mut inner = bound.clone();
                                    collect_match_pattern_syms(&al[0].tmpl, bound, &mut inner, out);
                                    if al.len() >= 4 && matches!(&al[1].tmpl, Template::Keyword(k) if k == "when") {
                                        collect_free_template_syms(&al[2].tmpl, &inner, out);
                                        collect_body_seq_free_syms(&al[3..], &inner, out);
                                    } else {
                                        collect_body_seq_free_syms(&al[1..], &inner, out);
                                    }
                                }
                            } else {
                                collect_free_template_syms(&arm.tmpl, bound, out);
                            }
                        }
                    }
                }
                Some("lambda") if items.len() >= 3 => {
                    let mut inner = bound.clone();
                    if let Template::List(ps) = &items[1].tmpl {
                        for p in ps {
                            match &p.tmpl {
                                Template::Sym(n) => {
                                    inner.insert(n.clone());
                                }
                                Template::List(pl) if pl.len() == 3 => {
                                    if let Template::Sym(n) = &pl[0].tmpl {
                                        inner.insert(n.clone());
                                    }
                                    collect_free_template_syms(&pl[2].tmpl, &inner, out);
                                }
                                _ => collect_free_template_syms(&p.tmpl, &inner, out),
                            }
                        }
                    }
                    collect_body_seq_free_syms(&items[2..], &inner, out);
                }
                Some("for-index") if items.len() >= 3 => {
                    let mut inner = bound.clone();
                    if let Template::List(hdr) = &items[1].tmpl {
                        if let Some(Template::List(bl)) = hdr.first().map(|x| &x.tmpl) {
                            if bl.len() == 2 {
                                collect_free_template_syms(&bl[1].tmpl, bound, out);
                                if let Template::Sym(vn) = &bl[0].tmpl {
                                    inner.insert(vn.clone());
                                }
                            }
                        }
                    }
                    collect_body_seq_free_syms(&items[2..], &inner, out);
                }
                Some("loop") if items.len() >= 3 => {
                    let mut idx = 1;
                    if matches!(items[idx].tmpl, Template::Sym(_) | Template::Var(_)) {
                        idx += 1;
                    }
                    let mut inner = bound.clone();
                    if idx < items.len() {
                        if let Template::List(bs) = &items[idx].tmpl {
                            for b in bs {
                                if let Template::List(bl) = &b.tmpl {
                                    collect_let_binding_free_syms(bl, false, bound, &mut inner, out);
                                }
                            }
                            idx += 1;
                        }
                    }
                    collect_body_seq_free_syms(&items[idx..], &inner, out);
                }
                Some("let-view") if items.len() >= 3 => {
                    let start = if matches!(items[1].tmpl, Template::Keyword(_)) { 2 } else { 1 };
                    let mut inner = bound.clone();
                    if start < items.len() {
                        if let Template::List(bs) = &items[start].tmpl {
                            for b in bs {
                                if let Template::List(bl) = &b.tmpl {
                                    if bl.len() == 2 {
                                        collect_free_template_syms(&bl[1].tmpl, &inner, out);
                                        collect_lhs_names(&bl[0].tmpl, &mut inner);
                                    }
                                }
                            }
                        }
                        collect_body_seq_free_syms(&items[start + 1..], &inner, out);
                    }
                }
                Some("begin") => {
                    collect_body_seq_free_syms(&items[1..], bound, out);
                }
                Some("define-struct") if items.len() >= 2 => {
                    let mut field_names = bound.clone();
                    let mut i = 2;
                    let mut inv_idx = None;
                    while i < items.len() {
                        match &items[i].tmpl {
                            Template::Keyword(k) if k == "forall" => {
                                if let Some(Template::List(tvs)) = items.get(i + 1).map(|x| &x.tmpl) {
                                    for tv in tvs {
                                        if let Template::Sym(s) = &tv.tmpl {
                                            field_names.insert(s.clone());
                                        }
                                    }
                                }
                                i += 2;
                            }
                            Template::Keyword(k) if k == "drop" => {
                                if let Some(d) = items.get(i + 1) {
                                    collect_free_template_syms(&d.tmpl, bound, out);
                                }
                                i += 2;
                            }
                            Template::Keyword(k) if k == "invariant" => {
                                inv_idx = Some(i + 1);
                                i += 2;
                            }
                            Template::Keyword(k) if matches!(k.as_str(), "layout" | "align") => {
                                i += 2;
                            }
                            Template::Keyword(_) => i += 1,
                            _ => break,
                        }
                    }
                    for f in &items[i..] {
                        if let Template::List(fl) = &f.tmpl {
                            if fl.len() >= 3 {
                                if let Template::Sym(fnm) = &fl[0].tmpl {
                                    field_names.insert(fnm.clone());
                                }
                                collect_free_template_syms(&fl[2].tmpl, &field_names, out);
                            }
                        }
                    }
                    if let Some(ii) = inv_idx {
                        if let Some(inv) = items.get(ii) {
                            collect_free_template_syms(&inv.tmpl, &field_names, out);
                        }
                    }
                }
                Some("define-fn" | "define-view" | "export-c") if items.len() >= 3 => {
                    let mut inner = bound.clone();
                    if let Template::List(hdr) = &items[1].tmpl {
                        // Pass 1: bind all type/region variables and parameter names before
                        // scanning parameter types so dependent slice indices like
                        // `[s : (Ref (Slice u8 n))] [n : u64]` resolve to the sibling param.
                        let mut i = 1;
                        while i < hdr.len() {
                            match &hdr[i].tmpl {
                                Template::Keyword(k) if k == "forall" || k == "region" => {
                                    if let Some(Template::List(vs)) = hdr.get(i + 1).map(|x| &x.tmpl) {
                                        for v in vs {
                                            if let Template::Sym(s) = &v.tmpl {
                                                inner.insert(s.clone());
                                            }
                                        }
                                    }
                                    i += 2;
                                }
                                Template::Keyword(k) if k == "ghost" => {
                                    if let Some(Template::List(gs)) = hdr.get(i + 1).map(|x| &x.tmpl) {
                                        for g in gs {
                                            if let Template::List(gl) = &g.tmpl {
                                                if gl.len() == 3 {
                                                    if let Template::Sym(s) = &gl[0].tmpl {
                                                        inner.insert(s.clone());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    i += 2;
                                }
                                Template::List(pl) if pl.len() == 3 => {
                                    if let Template::Sym(s) = &pl[0].tmpl {
                                        inner.insert(s.clone());
                                    }
                                    i += 1;
                                }
                                _ => {
                                    i += 1;
                                }
                            }
                        }
                        // Pass 2: collect free symbols in parameter/ghost types.
                        let mut i = 1;
                        while i < hdr.len() {
                            match &hdr[i].tmpl {
                                Template::Keyword(k) if k == "forall" || k == "region" => {
                                    i += 2;
                                }
                                Template::Keyword(k) if k == "ghost" => {
                                    if let Some(Template::List(gs)) = hdr.get(i + 1).map(|x| &x.tmpl) {
                                        for g in gs {
                                            if let Template::List(gl) = &g.tmpl {
                                                if gl.len() == 3 {
                                                    collect_free_template_syms(&gl[2].tmpl, &inner, out);
                                                }
                                            }
                                        }
                                    }
                                    i += 2;
                                }
                                Template::List(pl) if pl.len() == 3 => {
                                    collect_free_template_syms(&pl[2].tmpl, &inner, out);
                                    i += 1;
                                }
                                _ => {
                                    collect_free_template_syms(&hdr[i].tmpl, &inner, out);
                                    i += 1;
                                }
                            }
                        }
                    }
                    collect_body_seq_free_syms(&items[2..], &inner, out);
                }
                _ => {
                    for it in items {
                        collect_free_template_syms(&it.tmpl, bound, out);
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_body_seq_free_syms(
    items: &[TmplItem],
    bound: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    let mut cur = bound.clone();
    for it in items {
        if let Template::List(xs) = &it.tmpl {
            if let Some(Template::Sym(h)) = xs.first().map(|x| &x.tmpl) {
                if matches!(h.as_str(), "var" | "let" | "let*")
                    && !cur.contains(h)
                    && xs.len() >= 2
                {
                    if let Template::List(b0) = &xs[1].tmpl {
                        if looks_like_single_binding(b0) {
                            for b in &xs[1..] {
                                if let Template::List(bl) = &b.tmpl {
                                    collect_let_binding_free_syms(bl, true, bound, &mut cur, out);
                                }
                            }
                            continue;
                        }
                    }
                }
            }
        }
        collect_free_template_syms(&it.tmpl, &cur, out);
    }
}

fn collect_let_binding_free_syms(
    bl: &[TmplItem],
    seq: bool,
    outer: &HashSet<String>,
    inner: &mut HashSet<String>,
    out: &mut HashSet<String>,
) {
    let eval_env = if seq { &*inner } else { outer };
    if bl.len() == 2 {
        collect_free_template_syms(&bl[1].tmpl, eval_env, out);
        if let Template::Sym(n) = &bl[0].tmpl {
            inner.insert(n.clone());
        }
    } else if bl.len() == 4 && matches!(&bl[1].tmpl, Template::Sym(s) if s == ":") {
        collect_free_template_syms(&bl[2].tmpl, eval_env, out);
        collect_free_template_syms(&bl[3].tmpl, eval_env, out);
        if let Template::Sym(n) = &bl[0].tmpl {
            inner.insert(n.clone());
        }
    } else {
        for x in bl {
            collect_free_template_syms(&x.tmpl, eval_env, out);
        }
    }
}

fn collect_lhs_names(lhs: &Template, out: &mut HashSet<String>) {
    match lhs {
        Template::Sym(s) => {
            out.insert(s.clone());
        }
        Template::List(xs) => {
            for x in xs {
                if let Template::Sym(s) = &x.tmpl {
                    out.insert(s.clone());
                }
            }
        }
        _ => {}
    }
}

fn looks_like_single_binding(bs: &[TmplItem]) -> bool {
    if bs.len() == 2 {
        matches!(bs[0].tmpl, Template::Sym(_) | Template::Var(_))
    } else if bs.len() == 4 {
        matches!(bs[0].tmpl, Template::Sym(_) | Template::Var(_))
            && matches!(&bs[1].tmpl, Template::Sym(s) if s == ":")
    } else {
        false
    }
}

// ============================================================================
// Pattern matching & hygienic template instantiation
// ============================================================================

#[derive(Clone, Debug)]
enum MatchVal<'a> {
    Atom(&'a SExpr),
    Seq(Vec<MatchVal<'a>>),
}

fn collect_pat_var_names(pat: &Pattern, out: &mut Vec<String>) {
    match pat {
        Pattern::Var(v) => out.push(v.clone()),
        Pattern::List {
            prefix,
            ellipsis,
            suffix,
        } => {
            for p in prefix {
                collect_pat_var_names(p, out);
            }
            if let Some(ep) = ellipsis {
                collect_pat_var_names(ep, out);
            }
            for p in suffix {
                collect_pat_var_names(p, out);
            }
        }
        _ => {}
    }
}

fn match_pattern<'a>(
    pat: &Pattern,
    input: &'a SExpr,
    env: &mut HashMap<String, MatchVal<'a>>,
) -> bool {
    match pat {
        Pattern::Wildcard => true,
        Pattern::Literal(lit) => input.as_sym() == Some(lit.as_str()),
        Pattern::Var(v) => {
            env.insert(v.clone(), MatchVal::Atom(input));
            true
        }
        Pattern::Keyword(k) => input.as_kw() == Some(k.as_str()),
        Pattern::Int(n) => matches!(input.kind, SExprKind::Int(m) if m == *n),
        Pattern::Float(f) => matches!(input.kind, SExprKind::Float(g) if g.to_bits() == f.to_bits()),
        Pattern::Bool(b) => matches!(input.kind, SExprKind::Bool(c) if c == *b),
        Pattern::Char(c) => matches!(input.kind, SExprKind::Char(ch) if (ch as u32) == *c),
        Pattern::Str(s) => matches!(&input.kind, SExprKind::Str(t) if t == s),
        Pattern::Bytes(b) => matches!(&input.kind, SExprKind::Bytes(c) if c == b),
        Pattern::List {
            prefix,
            ellipsis,
            suffix,
        } => {
            let Some(xs) = input.as_list() else {
                return false;
            };
            if let Some(rep_pat) = ellipsis {
                let min_len = prefix.len() + suffix.len();
                if xs.len() < min_len {
                    return false;
                }
                for (p, x) in prefix.iter().zip(&xs[..prefix.len()]) {
                    if !match_pattern(p, x, env) {
                        return false;
                    }
                }
                let mid_end = xs.len() - suffix.len();
                for (p, x) in suffix.iter().zip(&xs[mid_end..]) {
                    if !match_pattern(p, x, env) {
                        return false;
                    }
                }
                let mid = &xs[prefix.len()..mid_end];
                let mut rep_vars = Vec::new();
                collect_pat_var_names(rep_pat, &mut rep_vars);
                let mut acc: HashMap<String, Vec<MatchVal<'a>>> = rep_vars
                    .iter()
                    .map(|v| (v.clone(), Vec::with_capacity(mid.len())))
                    .collect();
                for elem in mid {
                    let mut sub_env = HashMap::new();
                    if !match_pattern(rep_pat, elem, &mut sub_env) {
                        return false;
                    }
                    for v in &rep_vars {
                        let val = sub_env.remove(v).unwrap();
                        acc.get_mut(v).unwrap().push(val);
                    }
                }
                for (v, vals) in acc {
                    env.insert(v, MatchVal::Seq(vals));
                }
                true
            } else {
                if xs.len() != prefix.len() {
                    return false;
                }
                for (p, x) in prefix.iter().zip(xs) {
                    if !match_pattern(p, x, env) {
                        return false;
                    }
                }
                true
            }
        }
    }
}

fn collect_template_vars(tmpl: &Template, out: &mut HashSet<String>) {
    match tmpl {
        Template::Var(v) => {
            out.insert(v.clone());
        }
        Template::List(items) => {
            for item in items {
                collect_template_vars(&item.tmpl, out);
            }
        }
        _ => {}
    }
}

/// Stateful hygienic macro expander holding a monotonically increasing rename counter.
#[derive(Default)]
pub struct MacroExpander {
    step: usize,
}

#[derive(Clone, Default)]
struct HygieneEnv {
    /// Template-introduced variable binders: original name -> `<name>#__m<step>`.
    renames: HashMap<String, String>,
    /// Template-introduced loop label binders: original label -> `<label>#__m<step>`.
    label_renames: HashMap<String, String>,
    /// Names bound in template scope that must stay raw `Symbol`s (never `ResolvedSym`),
    /// e.g. struct fields in `#:invariant`, `#:forall` type vars, `result`, `yield`, `self`.
    raw_bound: HashSet<String>,
}

impl MacroExpander {
    pub fn new() -> Self {
        Self { step: 0 }
    }

    fn next_step(&mut self) -> usize {
        self.step += 1;
        self.step
    }

    fn fresh_name(&mut self, base: &str) -> String {
        let s = self.next_step();
        format!("{}#__m{}", base, s)
    }

    /// Perform a single macro expansion step for `call` using `mdef`.
    pub fn expand_once(&mut self, mdef: &MacroDef, call: &SExpr) -> Result<SExpr, String> {
        for rule in &mdef.rules {
            let mut match_env: HashMap<String, MatchVal<'_>> = HashMap::new();
            if match_pattern(&rule.pattern, call, &mut match_env) {
                let env = HygieneEnv::default();
                return self.instantiate_template(
                    &rule.template,
                    &match_env,
                    &env,
                    mdef,
                    &call.loc,
                    false,
                );
            }
        }
        Err(format!(
            "bedrock [macro]: {}: no matching `syntax-rules` clause for macro `{}` on {}",
            call.loc,
            mdef.name,
            call.short_desc()
        ))
    }

    fn instantiate_item(
        &mut self,
        item: &TmplItem,
        depth_rem: usize,
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
        raw_mode: bool,
        out: &mut Vec<SExpr>,
    ) -> Result<(), String> {
        if depth_rem == 0 {
            out.push(self.instantiate_template(
                &item.tmpl, match_env, hyg, mdef, use_loc, raw_mode,
            )?);
            return Ok(());
        }
        let mut used_vars = HashSet::new();
        collect_template_vars(&item.tmpl, &mut used_vars);
        let mut seq_len: Option<(String, usize)> = None;
        for v in &used_vars {
            if let Some(MatchVal::Seq(seq)) = match_env.get(v) {
                match &seq_len {
                    None => seq_len = Some((v.clone(), seq.len())),
                    Some((first_v, first_len)) if *first_len != seq.len() => {
                        return Err(format!(
                            "bedrock [macro]: {}: mismatched ellipsis lengths in macro `{}`: `{}` has {} items, `{}` has {} items",
                            use_loc, mdef.name, first_v, first_len, v, seq.len()
                        ));
                    }
                    _ => {}
                }
            }
        }
        let Some((_, len)) = seq_len else {
            return Err(format!(
                "bedrock [macro]: {}: too many ellipses while expanding macro `{}`",
                use_loc, mdef.name
            ));
        };
        for idx in 0..len {
            let mut proj: HashMap<String, MatchVal<'_>> = HashMap::with_capacity(match_env.len());
            for (k, val) in match_env {
                if used_vars.contains(k) {
                    if let MatchVal::Seq(seq) = val {
                        proj.insert(k.clone(), seq[idx].clone());
                        continue;
                    }
                }
                proj.insert(k.clone(), val.clone());
            }
            self.instantiate_item(
                item,
                depth_rem - 1,
                &proj,
                hyg,
                mdef,
                use_loc,
                raw_mode,
                out,
            )?;
        }
        Ok(())
    }

    fn instantiate_items_raw(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
        raw_mode: bool,
    ) -> Result<Vec<SExpr>, String> {
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            self.instantiate_item(
                it,
                it.ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                raw_mode,
                &mut out,
            )?;
        }
        Ok(out)
    }

    fn instantiate_template(
        &mut self,
        tmpl: &Template,
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
        raw_mode: bool,
    ) -> Result<SExpr, String> {
        match tmpl {
            Template::Var(v) => match match_env.get(v) {
                Some(MatchVal::Atom(sexpr)) => Ok((*sexpr).clone()),
                Some(MatchVal::Seq(_)) => Err(format!(
                    "bedrock [macro]: {}: missing ellipsis `...` for pattern variable `{}` in macro `{}`",
                    use_loc, v, mdef.name
                )),
                None => Err(format!(
                    "bedrock [macro]: {}: internal error: unbound pattern variable `{}` in macro `{}`",
                    use_loc, v, mdef.name
                )),
            },
            Template::Sym(s) => {
                if raw_mode {
                    return Ok(SExpr {
                        kind: SExprKind::Symbol(s.clone()),
                        loc: use_loc.clone(),
                    });
                }
                if let Some(renamed) = hyg.renames.get(s) {
                    return Ok(SExpr {
                        kind: SExprKind::Symbol(renamed.clone()),
                        loc: use_loc.clone(),
                    });
                }
                if hyg.raw_bound.contains(s) {
                    return Ok(SExpr {
                        kind: SExprKind::Symbol(s.clone()),
                        loc: use_loc.clone(),
                    });
                }
                if let Some(dref @ DefRef::BytesSugar(_)) = mdef.def_refs.get(s) {
                    return Ok(SExpr {
                        kind: SExprKind::ResolvedSym(s.clone(), dref.clone()),
                        loc: use_loc.clone(),
                    });
                }
                if is_kernel_keyword(s) {
                    return Ok(SExpr {
                        kind: SExprKind::Symbol(s.clone()),
                        loc: use_loc.clone(),
                    });
                }
                if let Some(dref) = mdef.def_refs.get(s) {
                    return Ok(SExpr {
                        kind: SExprKind::ResolvedSym(s.clone(), dref.clone()),
                        loc: use_loc.clone(),
                    });
                }
                Ok(SExpr {
                    kind: SExprKind::Symbol(s.clone()),
                    loc: use_loc.clone(),
                })
            }
            Template::Keyword(k) => Ok(SExpr {
                kind: SExprKind::Keyword(k.clone()),
                loc: use_loc.clone(),
            }),
            Template::Int(n) => Ok(SExpr {
                kind: SExprKind::Int(*n),
                loc: use_loc.clone(),
            }),
            Template::Float(f) => Ok(SExpr {
                kind: SExprKind::Float(*f),
                loc: use_loc.clone(),
            }),
            Template::Bool(b) => Ok(SExpr {
                kind: SExprKind::Bool(*b),
                loc: use_loc.clone(),
            }),
            Template::Char(c) => Ok(SExpr {
                kind: SExprKind::Char(char::from_u32(*c).unwrap_or('\0')),
                loc: use_loc.clone(),
            }),
            Template::Str(s) => Ok(SExpr {
                kind: SExprKind::Str(s.clone()),
                loc: use_loc.clone(),
            }),
            Template::Bytes(b) => Ok(SExpr {
                kind: SExprKind::Bytes(b.clone()),
                loc: use_loc.clone(),
            }),
            Template::List(items) => {
                if raw_mode || items.is_empty() {
                    let out = self.instantiate_items_raw(
                        items, match_env, hyg, mdef, use_loc, raw_mode,
                    )?;
                    return Ok(SExpr {
                        kind: SExprKind::List(out),
                        loc: use_loc.clone(),
                    });
                }
                let head = if items[0].ellipsis_depth == 0 {
                    match &items[0].tmpl {
                        Template::Sym(s) if !hyg.renames.contains_key(s) => Some(s.as_str()),
                        _ => None,
                    }
                } else {
                    None
                };
                match head {
                    Some("quote" | "define-syntax" | "define-syntax-rule" | "syntax-rules") => {
                        // Do not alpha-rename or def_ref-resolve quoted data or nested macro definitions.
                        let out = self.instantiate_items_raw(
                            items, match_env, hyg, mdef, use_loc, true,
                        )?;
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                    Some("begin") => {
                        let mut out = vec![sym_sexpr("begin", use_loc)];
                        self.instantiate_body_seq(&items[1..], match_env, hyg, mdef, use_loc, &mut out)?;
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                    Some("let" | "let*" | "var") if items.len() >= 2 => {
                        self.instantiate_let_form(head.unwrap(), items, match_env, hyg, mdef, use_loc)
                    }
                    Some("loop") if items.len() >= 3 => {
                        self.instantiate_loop_form(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("while") if items.len() >= 3 => {
                        self.instantiate_while_form(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("recur" | "continue" | "break") => {
                        self.instantiate_jump_form(head.unwrap(), items, match_env, hyg, mdef, use_loc)
                    }
                    Some("for-index") if items.len() >= 3 => {
                        self.instantiate_for_index(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("for-slice" | "for-vec") if items.len() >= 3 => {
                        self.instantiate_for_slice_vec(
                            head.unwrap(),
                            items,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                        )
                    }
                    Some("let-view") if items.len() >= 3 => {
                        self.instantiate_let_view(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("with-view") if items.len() >= 3 => {
                        self.instantiate_with_view(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("lambda") if items.len() >= 3 => {
                        self.instantiate_lambda(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("match") if items.len() >= 3 => {
                        self.instantiate_match(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("if-let" | "when-let") if items.len() >= 3 => {
                        self.instantiate_if_when_let(
                            head.unwrap(),
                            items,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                        )
                    }
                    Some("let-else") if items.len() >= 3 => {
                        self.instantiate_let_else(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("handle") if items.len() >= 2 => {
                        self.instantiate_handle(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("with-arena") if items.len() >= 3 => {
                        self.instantiate_with_arena(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("field") if items.len() == 3 && items[2].ellipsis_depth == 0 => {
                        let mut out = vec![sym_sexpr("field", use_loc)];
                        self.instantiate_item(
                            &items[1],
                            items[1].ellipsis_depth,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                            false,
                            &mut out,
                        )?;
                        out.push(self.instantiate_template(
                            &items[2].tmpl, match_env, hyg, mdef, use_loc, true,
                        )?);
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                    Some("set-field!" | "replace-field!")
                        if items.len() == 4 && items[2].ellipsis_depth == 0 =>
                    {
                        let mut out = vec![sym_sexpr(head.unwrap(), use_loc)];
                        self.instantiate_item(
                            &items[1],
                            items[1].ellipsis_depth,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                            false,
                            &mut out,
                        )?;
                        out.push(self.instantiate_template(
                            &items[2].tmpl, match_env, hyg, mdef, use_loc, true,
                        )?);
                        self.instantiate_item(
                            &items[3],
                            items[3].ellipsis_depth,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                            false,
                            &mut out,
                        )?;
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                    Some("actor-send!" | "actor-ask!")
                        if items.len() >= 3 && items[2].ellipsis_depth == 0 =>
                    {
                        let mut out = vec![sym_sexpr(head.unwrap(), use_loc)];
                        self.instantiate_item(
                            &items[1],
                            items[1].ellipsis_depth,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                            false,
                            &mut out,
                        )?;
                        out.push(self.instantiate_template(
                            &items[2].tmpl, match_env, hyg, mdef, use_loc, true,
                        )?);
                        for it in &items[3..] {
                            self.instantiate_item(
                                it,
                                it.ellipsis_depth,
                                match_env,
                                hyg,
                                mdef,
                                use_loc,
                                false,
                                &mut out,
                            )?;
                        }
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                    Some("define-struct") if items.len() >= 2 => {
                        self.instantiate_define_struct(items, match_env, hyg, mdef, use_loc)
                    }
                    Some("define-fn" | "define-view" | "export-c") if items.len() >= 3 => {
                        self.instantiate_define_fn_like(
                            head.unwrap(),
                            items,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                        )
                    }
                    _ => {
                        let out = self.instantiate_items_raw(
                            items, match_env, hyg, mdef, use_loc, false,
                        )?;
                        Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        })
                    }
                }
            }
        }
    }

    fn bind_template_var(
        &mut self,
        tmpl: &Template,
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        match tmpl {
            Template::Sym(s) if s != "_" => {
                let fresh = self.fresh_name(s);
                hyg.renames.insert(s.clone(), fresh.clone());
                Ok(sym_sexpr(&fresh, use_loc))
            }
            Template::Sym(s) => Ok(sym_sexpr(s, use_loc)),
            Template::Var(_) => {
                self.instantiate_template(tmpl, match_env, hyg, mdef, use_loc, true)
            }
            _ => self.instantiate_template(tmpl, match_env, hyg, mdef, use_loc, false),
        }
    }

    fn bind_lhs_view(
        &mut self,
        tmpl: &Template,
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        match tmpl {
            Template::List(xs) => {
                let mut out = Vec::with_capacity(xs.len());
                for x in xs {
                    if x.ellipsis_depth > 0 {
                        self.instantiate_item(
                            x,
                            x.ellipsis_depth,
                            match_env,
                            hyg,
                            mdef,
                            use_loc,
                            true,
                            &mut out,
                        )?;
                    } else {
                        out.push(self.bind_template_var(&x.tmpl, match_env, hyg, mdef, use_loc)?);
                    }
                }
                Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                })
            }
            _ => self.bind_template_var(tmpl, match_env, hyg, mdef, use_loc),
        }
    }

    fn instantiate_body_seq(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
        out: &mut Vec<SExpr>,
    ) -> Result<(), String> {
        let mut cur_hyg = hyg.clone();
        for it in items {
            if it.ellipsis_depth == 0 {
                if let Template::List(xs) = &it.tmpl {
                    if let Some(Template::Sym(h)) = xs.first().map(|x| &x.tmpl) {
                        if !cur_hyg.renames.contains_key(h) && xs.len() >= 2 {
                            if matches!(h.as_str(), "var" | "let" | "let*")
                                && xs[1].ellipsis_depth == 0
                            {
                                if let Template::List(b0) = &xs[1].tmpl {
                                    if looks_like_single_binding(b0) {
                                        let mut stmt = vec![sym_sexpr(h, use_loc)];
                                        for b in &xs[1..] {
                                            if b.ellipsis_depth == 0 {
                                                if let Template::List(bl) = &b.tmpl {
                                                    let b_sexpr = self.instantiate_single_let_binding(
                                                        bl,
                                                        true,
                                                        match_env,
                                                        hyg,
                                                        &mut cur_hyg,
                                                        mdef,
                                                        use_loc,
                                                    )?;
                                                    stmt.push(b_sexpr);
                                                    continue;
                                                }
                                            }
                                            self.instantiate_item(
                                                b,
                                                b.ellipsis_depth,
                                                match_env,
                                                &cur_hyg,
                                                mdef,
                                                use_loc,
                                                false,
                                                &mut stmt,
                                            )?;
                                        }
                                        out.push(SExpr {
                                            kind: SExprKind::List(stmt),
                                            loc: use_loc.clone(),
                                        });
                                        continue;
                                    }
                                }
                            } else if h == "use-view" {
                                let mut stmt = vec![sym_sexpr("use-view", use_loc)];
                                let mut idx = 1;
                                if idx < xs.len()
                                    && xs[idx].ellipsis_depth == 0
                                    && matches!(&xs[idx].tmpl, Template::Keyword(k) if k == "mut")
                                {
                                    stmt.push(SExpr {
                                        kind: SExprKind::Keyword("mut".into()),
                                        loc: use_loc.clone(),
                                    });
                                    idx += 1;
                                }
                                for b in &xs[idx..] {
                                    if b.ellipsis_depth == 0 {
                                        if let Template::List(bl) = &b.tmpl {
                                            let b_sexpr = self.instantiate_with_view_binding(
                                                bl,
                                                match_env,
                                                &mut cur_hyg,
                                                mdef,
                                                use_loc,
                                            )?;
                                            stmt.push(b_sexpr);
                                            continue;
                                        }
                                    }
                                    self.instantiate_item(
                                        b,
                                        b.ellipsis_depth,
                                        match_env,
                                        &cur_hyg,
                                        mdef,
                                        use_loc,
                                        false,
                                        &mut stmt,
                                    )?;
                                }
                                out.push(SExpr {
                                    kind: SExprKind::List(stmt),
                                    loc: use_loc.clone(),
                                });
                                continue;
                            } else if h == "let-else" && xs.len() >= 3 {
                                let mut idx = 1usize;
                                let mut stmt = vec![sym_sexpr("let-else", use_loc)];
                                if idx < xs.len() && xs[idx].ellipsis_depth == 0 {
                                    if let Template::Keyword(k) = &xs[idx].tmpl {
                                        if k == "ref" || k == "mut" {
                                            stmt.push(SExpr {
                                                kind: SExprKind::Keyword(k.clone()),
                                                loc: use_loc.clone(),
                                            });
                                            idx += 1;
                                        }
                                    }
                                }
                                // Statement form: exactly 2 args remaining (binding + else-expr)
                                if xs.len() == idx + 2
                                    && xs[idx].ellipsis_depth == 0
                                    && xs[idx + 1].ellipsis_depth == 0
                                {
                                    let unwrapped = match &xs[idx].tmpl {
                                        Template::List(bind)
                                            if bind.len() == 2
                                                && bind[0].ellipsis_depth == 0
                                                && bind[1].ellipsis_depth == 0 =>
                                        {
                                            Some((&bind[0].tmpl, &bind[1].tmpl, false))
                                        }
                                        Template::List(bind)
                                            if bind.len() == 1 && bind[0].ellipsis_depth == 0 =>
                                        {
                                            match &bind[0].tmpl {
                                                Template::List(inner)
                                                    if inner.len() == 2
                                                        && inner[0].ellipsis_depth == 0
                                                        && inner[1].ellipsis_depth == 0 =>
                                                {
                                                    Some((&inner[0].tmpl, &inner[1].tmpl, true))
                                                }
                                                _ => None,
                                            }
                                        }
                                        _ => None,
                                    };
                                    if let Some((pat_t, expr_t, wrapped)) = unwrapped {
                                        let target_s = self.instantiate_template(
                                            expr_t, match_env, &cur_hyg, mdef, use_loc, false,
                                        )?;
                                        let else_s = self.instantiate_template(
                                            &xs[idx + 1].tmpl,
                                            match_env,
                                            &cur_hyg,
                                            mdef,
                                            use_loc,
                                            false,
                                        )?;
                                        let outer_hyg = cur_hyg.clone();
                                        let pat_s = self.instantiate_match_pattern(
                                            pat_t,
                                            match_env,
                                            &outer_hyg,
                                            &mut cur_hyg,
                                            mdef,
                                            use_loc,
                                        )?;
                                        let pair = SExpr {
                                            kind: SExprKind::List(vec![pat_s, target_s]),
                                            loc: use_loc.clone(),
                                        };
                                        stmt.push(if wrapped {
                                            SExpr {
                                                kind: SExprKind::List(vec![pair]),
                                                loc: use_loc.clone(),
                                            }
                                        } else {
                                            pair
                                        });
                                        stmt.push(else_s);
                                        out.push(SExpr {
                                            kind: SExprKind::List(stmt),
                                            loc: use_loc.clone(),
                                        });
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            self.instantiate_item(
                it,
                it.ellipsis_depth,
                match_env,
                &cur_hyg,
                mdef,
                use_loc,
                false,
                out,
            )?;
        }
        Ok(())
    }

    fn instantiate_single_let_binding(
        &mut self,
        bl: &[TmplItem],
        seq: bool,
        match_env: &HashMap<String, MatchVal<'_>>,
        outer_hyg: &HygieneEnv,
        inner_hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let eval_hyg = if seq { inner_hyg.clone() } else { outer_hyg.clone() };
        if bl.len() == 2 && bl[0].ellipsis_depth == 0 && bl[1].ellipsis_depth == 0 {
            let init = self.instantiate_template(
                &bl[1].tmpl, match_env, &eval_hyg, mdef, use_loc, false,
            )?;
            let binder = self.bind_template_var(&bl[0].tmpl, match_env, inner_hyg, mdef, use_loc)?;
            Ok(SExpr {
                kind: SExprKind::List(vec![binder, init]),
                loc: use_loc.clone(),
            })
        } else if bl.len() == 4
            && bl[0].ellipsis_depth == 0
            && bl[1].ellipsis_depth == 0
            && bl[2].ellipsis_depth == 0
            && bl[3].ellipsis_depth == 0
            && matches!(&bl[1].tmpl, Template::Sym(s) if s == ":")
        {
            let ty = self.instantiate_template(
                &bl[2].tmpl, match_env, &eval_hyg, mdef, use_loc, false,
            )?;
            let init = self.instantiate_template(
                &bl[3].tmpl, match_env, &eval_hyg, mdef, use_loc, false,
            )?;
            let binder = self.bind_template_var(&bl[0].tmpl, match_env, inner_hyg, mdef, use_loc)?;
            Ok(SExpr {
                kind: SExprKind::List(vec![binder, sym_sexpr(":", use_loc), ty, init]),
                loc: use_loc.clone(),
            })
        } else {
            let xs = self.instantiate_items_raw(bl, match_env, &eval_hyg, mdef, use_loc, false)?;
            Ok(SExpr {
                kind: SExprKind::List(xs),
                loc: use_loc.clone(),
            })
        }
    }

    fn instantiate_let_form(
        &mut self,
        head: &str,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let seq = head != "let";
        if items[1].ellipsis_depth == 0 {
            if let Template::List(bs) = &items[1].tmpl {
                if !looks_like_single_binding(bs) {
                    let mut inner_hyg = hyg.clone();
                    let mut out_bs = Vec::with_capacity(bs.len());
                    for b in bs {
                        if b.ellipsis_depth == 0 {
                            if let Template::List(bl) = &b.tmpl {
                                out_bs.push(self.instantiate_single_let_binding(
                                    bl,
                                    seq,
                                    match_env,
                                    hyg,
                                    &mut inner_hyg,
                                    mdef,
                                    use_loc,
                                )?);
                                continue;
                            }
                        }
                        self.instantiate_item(
                            b,
                            b.ellipsis_depth,
                            match_env,
                            if seq { &inner_hyg } else { hyg },
                            mdef,
                            use_loc,
                            false,
                            &mut out_bs,
                        )?;
                    }
                    let mut out = vec![
                        sym_sexpr(head, use_loc),
                        SExpr {
                            kind: SExprKind::List(out_bs),
                            loc: use_loc.clone(),
                        },
                    ];
                    self.instantiate_body_seq(
                        &items[2..],
                        match_env,
                        &inner_hyg,
                        mdef,
                        use_loc,
                        &mut out,
                    )?;
                    return Ok(SExpr {
                        kind: SExprKind::List(out),
                        loc: use_loc.clone(),
                    });
                }
            }
        }
        // Fallback: binding list is a pattern var or statement form
        let out = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_loop_form(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("loop", use_loc)];
        let mut inner_hyg = hyg.clone();
        let mut idx = 1usize;
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            match &items[idx].tmpl {
                Template::Sym(lbl) => {
                    let fresh = self.fresh_name(lbl);
                    inner_hyg.label_renames.insert(lbl.clone(), fresh.clone());
                    out.push(sym_sexpr(&fresh, use_loc));
                    idx += 1;
                }
                Template::Var(_) => {
                    out.push(self.instantiate_template(
                        &items[idx].tmpl, match_env, hyg, mdef, use_loc, true,
                    )?);
                    idx += 1;
                }
                _ => {}
            }
        }
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::List(bs) = &items[idx].tmpl {
                let mut out_bs = Vec::with_capacity(bs.len());
                for b in bs {
                    if b.ellipsis_depth == 0 {
                        if let Template::List(bl) = &b.tmpl {
                            out_bs.push(self.instantiate_single_let_binding(
                                bl,
                                false,
                                match_env,
                                hyg,
                                &mut inner_hyg,
                                mdef,
                                use_loc,
                            )?);
                            continue;
                        }
                    }
                    self.instantiate_item(
                        b,
                        b.ellipsis_depth,
                        match_env,
                        hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out_bs,
                    )?;
                }
                out.push(SExpr {
                    kind: SExprKind::List(out_bs),
                    loc: use_loc.clone(),
                });
                idx += 1;
            }
        }
        // Clauses (`#:invariant`, `#:decreases`) and body all see `inner_hyg`
        self.instantiate_body_seq(&items[idx..], match_env, &inner_hyg, mdef, use_loc, &mut out)?;
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_while_form(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("while", use_loc)];
        let mut inner_hyg = hyg.clone();
        let mut idx = 1usize;
        if idx + 1 < items.len()
            && items[idx].ellipsis_depth == 0
            && items[idx + 1].ellipsis_depth == 0
            && matches!(&items[idx].tmpl, Template::Keyword(k) if k == "label")
        {
            out.push(SExpr {
                kind: SExprKind::Keyword("label".into()),
                loc: use_loc.clone(),
            });
            match &items[idx + 1].tmpl {
                Template::Sym(lbl) => {
                    let fresh = self.fresh_name(lbl);
                    inner_hyg.label_renames.insert(lbl.clone(), fresh.clone());
                    out.push(sym_sexpr(&fresh, use_loc));
                }
                _ => {
                    out.push(self.instantiate_template(
                        &items[idx + 1].tmpl,
                        match_env,
                        hyg,
                        mdef,
                        use_loc,
                        true,
                    )?);
                }
            }
            idx += 2;
        }
        if idx < items.len() {
            self.instantiate_item(
                &items[idx],
                items[idx].ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
            idx += 1;
        }
        self.instantiate_body_seq(&items[idx..], match_env, &inner_hyg, mdef, use_loc, &mut out)?;
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_jump_form(
        &mut self,
        head: &str,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr(head, use_loc)];
        let mut idx = 1usize;
        if idx + 1 < items.len()
            && items[idx].ellipsis_depth == 0
            && items[idx + 1].ellipsis_depth == 0
            && matches!(&items[idx].tmpl, Template::Keyword(k) if k == "label")
        {
            out.push(SExpr {
                kind: SExprKind::Keyword("label".into()),
                loc: use_loc.clone(),
            });
            match &items[idx + 1].tmpl {
                Template::Sym(lbl) => {
                    let renamed = hyg.label_renames.get(lbl).unwrap_or(lbl);
                    out.push(sym_sexpr(renamed, use_loc));
                }
                _ => {
                    out.push(self.instantiate_template(
                        &items[idx + 1].tmpl,
                        match_env,
                        hyg,
                        mdef,
                        use_loc,
                        true,
                    )?);
                }
            }
            idx += 2;
        } else if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::Sym(lbl) = &items[idx].tmpl {
                if let Some(renamed) = hyg.label_renames.get(lbl) {
                    out.push(sym_sexpr(renamed, use_loc));
                    idx += 1;
                }
            }
        }
        for it in &items[idx..] {
            self.instantiate_item(
                it,
                it.ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
        }
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_for_index(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut inner_hyg = hyg.clone();
        let hdr_sexpr = if items[1].ellipsis_depth == 0 {
            if let Template::List(hdr) = &items[1].tmpl {
                if hdr.len() == 1 && hdr[0].ellipsis_depth == 0 {
                    if let Template::List(bl) = &hdr[0].tmpl {
                        if bl.len() == 2 && bl[0].ellipsis_depth == 0 && bl[1].ellipsis_depth == 0 {
                            let bound_e = self.instantiate_template(
                                &bl[1].tmpl, match_env, hyg, mdef, use_loc, false,
                            )?;
                            let var_s = self.bind_template_var(
                                &bl[0].tmpl, match_env, &mut inner_hyg, mdef, use_loc,
                            )?;
                            Some(SExpr {
                                kind: SExprKind::List(vec![SExpr {
                                    kind: SExprKind::List(vec![var_s, bound_e]),
                                    loc: use_loc.clone(),
                                }]),
                                loc: use_loc.clone(),
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let Some(hdr_sexpr) = hdr_sexpr else {
            let out = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
            return Ok(SExpr {
                kind: SExprKind::List(out),
                loc: use_loc.clone(),
            });
        };
        let mut out = vec![sym_sexpr("for-index", use_loc), hdr_sexpr];
        self.instantiate_body_seq(&items[2..], match_env, &inner_hyg, mdef, use_loc, &mut out)?;
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_for_slice_vec(
        &mut self,
        head: &str,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let is_vec = head == "for-vec";
        let mut out = vec![sym_sexpr(head, use_loc)];
        let mut inner_hyg = hyg.clone();
        let mut idx = 1usize;
        while idx < items.len() && items[idx].ellipsis_depth == 0 {
            match &items[idx].tmpl {
                Template::Keyword(k) if k == "mut" => {
                    out.push(SExpr {
                        kind: SExprKind::Keyword("mut".into()),
                        loc: use_loc.clone(),
                    });
                    idx += 1;
                }
                Template::Keyword(k)
                    if k == "label" && idx + 1 < items.len() && items[idx + 1].ellipsis_depth == 0 =>
                {
                    out.push(SExpr {
                        kind: SExprKind::Keyword("label".into()),
                        loc: use_loc.clone(),
                    });
                    match &items[idx + 1].tmpl {
                        Template::Sym(lbl) => {
                            let fresh = self.fresh_name(lbl);
                            inner_hyg.label_renames.insert(lbl.clone(), fresh.clone());
                            out.push(sym_sexpr(&fresh, use_loc));
                        }
                        _ => {
                            out.push(self.instantiate_template(
                                &items[idx + 1].tmpl,
                                match_env,
                                hyg,
                                mdef,
                                use_loc,
                                true,
                            )?);
                        }
                    }
                    idx += 2;
                }
                _ => break,
            }
        }
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::List(hdr) = &items[idx].tmpl {
                if hdr.len() == 1 && hdr[0].ellipsis_depth == 0 {
                    if let Template::List(bl) = &hdr[0].tmpl {
                        let binder_count = if is_vec {
                            match bl.len() {
                                2 => Some(1),
                                3 => Some(2),
                                _ => None,
                            }
                        } else {
                            match bl.len() {
                                3 => Some(1),
                                4 => Some(2),
                                _ => None,
                            }
                        };
                        if let Some(bc) = binder_count {
                            if bl.iter().all(|b| b.ellipsis_depth == 0) {
                                let mut exprs = Vec::with_capacity(bl.len() - bc);
                                for e in &bl[bc..] {
                                    exprs.push(self.instantiate_template(
                                        &e.tmpl, match_env, hyg, mdef, use_loc, false,
                                    )?);
                                }
                                let mut b_items = Vec::with_capacity(bl.len());
                                for b in &bl[..bc] {
                                    b_items.push(self.bind_template_var(
                                        &b.tmpl,
                                        match_env,
                                        &mut inner_hyg,
                                        mdef,
                                        use_loc,
                                    )?);
                                }
                                b_items.extend(exprs);
                                out.push(SExpr {
                                    kind: SExprKind::List(vec![SExpr {
                                        kind: SExprKind::List(b_items),
                                        loc: use_loc.clone(),
                                    }]),
                                    loc: use_loc.clone(),
                                });
                                idx += 1;
                                self.instantiate_body_seq(
                                    &items[idx..],
                                    match_env,
                                    &inner_hyg,
                                    mdef,
                                    use_loc,
                                    &mut out,
                                )?;
                                return Ok(SExpr {
                                    kind: SExprKind::List(out),
                                    loc: use_loc.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_let_view(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("let-view", use_loc)];
        let mut idx = 1usize;
        if idx < items.len()
            && items[idx].ellipsis_depth == 0
            && matches!(&items[idx].tmpl, Template::Keyword(k) if k == "mut")
        {
            out.push(SExpr {
                kind: SExprKind::Keyword("mut".into()),
                loc: use_loc.clone(),
            });
            idx += 1;
        }
        let mut inner_hyg = hyg.clone();
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::List(bs) = &items[idx].tmpl {
                let mut out_bs = Vec::with_capacity(bs.len());
                for b in bs {
                    if b.ellipsis_depth == 0 {
                        if let Template::List(bl) = &b.tmpl {
                            if bl.len() == 2
                                && bl[0].ellipsis_depth == 0
                                && bl[1].ellipsis_depth == 0
                            {
                                let view_e = self.instantiate_template(
                                    &bl[1].tmpl,
                                    match_env,
                                    &inner_hyg,
                                    mdef,
                                    use_loc,
                                    false,
                                )?;
                                let lhs = self.bind_lhs_view(
                                    &bl[0].tmpl,
                                    match_env,
                                    &mut inner_hyg,
                                    mdef,
                                    use_loc,
                                )?;
                                out_bs.push(SExpr {
                                    kind: SExprKind::List(vec![lhs, view_e]),
                                    loc: use_loc.clone(),
                                });
                                continue;
                            }
                        }
                    }
                    self.instantiate_item(
                        b,
                        b.ellipsis_depth,
                        match_env,
                        &inner_hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out_bs,
                    )?;
                }
                out.push(SExpr {
                    kind: SExprKind::List(out_bs),
                    loc: use_loc.clone(),
                });
                idx += 1;
                self.instantiate_body_seq(
                    &items[idx..],
                    match_env,
                    &inner_hyg,
                    mdef,
                    use_loc,
                    &mut out,
                )?;
                return Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                });
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_with_view_binding(
        &mut self,
        bl: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        inner_hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        if bl.len() == 2 && bl[0].ellipsis_depth == 0 && bl[1].ellipsis_depth == 0 {
            let view_e = self.instantiate_template(
                &bl[1].tmpl, match_env, inner_hyg, mdef, use_loc, false,
            )?;
            let lhs = self.bind_lhs_view(&bl[0].tmpl, match_env, inner_hyg, mdef, use_loc)?;
            Ok(SExpr {
                kind: SExprKind::List(vec![lhs, view_e]),
                loc: use_loc.clone(),
            })
        } else if bl.len() >= 4
            && bl[0].ellipsis_depth == 0
            && bl[1].ellipsis_depth == 0
            && bl[2].ellipsis_depth == 0
            && matches!(&bl[2].tmpl, Template::Sym(s) if s == "->")
        {
            let base_e = self.instantiate_template(
                &bl[1].tmpl, match_env, inner_hyg, mdef, use_loc, false,
            )?;
            let mut steps = Vec::with_capacity(bl.len() - 3);
            for st in &bl[3..] {
                if st.ellipsis_depth == 0 {
                    match &st.tmpl {
                        Template::Sym(_) => {
                            // Bare step is either a field name or builtin projection; keep raw.
                            steps.push(self.instantiate_template(
                                &st.tmpl, match_env, inner_hyg, mdef, use_loc, true,
                            )?);
                            continue;
                        }
                        Template::List(sl) if !sl.is_empty() && sl[0].ellipsis_depth == 0 => {
                            if matches!(&sl[0].tmpl, Template::Sym(op) if op == "field")
                                && sl.len() == 2
                                && sl[1].ellipsis_depth == 0
                            {
                                let f = self.instantiate_template(
                                    &sl[1].tmpl, match_env, inner_hyg, mdef, use_loc, true,
                                )?;
                                steps.push(SExpr {
                                    kind: SExprKind::List(vec![sym_sexpr("field", use_loc), f]),
                                    loc: use_loc.clone(),
                                });
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
                self.instantiate_item(
                    st,
                    st.ellipsis_depth,
                    match_env,
                    inner_hyg,
                    mdef,
                    use_loc,
                    false,
                    &mut steps,
                )?;
            }
            let lhs = self.bind_lhs_view(&bl[0].tmpl, match_env, inner_hyg, mdef, use_loc)?;
            let mut row = vec![lhs, base_e, sym_sexpr("->", use_loc)];
            row.extend(steps);
            Ok(SExpr {
                kind: SExprKind::List(row),
                loc: use_loc.clone(),
            })
        } else {
            let xs = self.instantiate_items_raw(bl, match_env, inner_hyg, mdef, use_loc, false)?;
            Ok(SExpr {
                kind: SExprKind::List(xs),
                loc: use_loc.clone(),
            })
        }
    }

    fn instantiate_with_view(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("with-view", use_loc)];
        let mut idx = 1usize;
        if idx < items.len()
            && items[idx].ellipsis_depth == 0
            && matches!(&items[idx].tmpl, Template::Keyword(k) if k == "mut")
        {
            out.push(SExpr {
                kind: SExprKind::Keyword("mut".into()),
                loc: use_loc.clone(),
            });
            idx += 1;
        }
        let mut inner_hyg = hyg.clone();
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::List(bs) = &items[idx].tmpl {
                let mut out_bs = Vec::with_capacity(bs.len());
                for b in bs {
                    if b.ellipsis_depth == 0 {
                        if let Template::List(bl) = &b.tmpl {
                            out_bs.push(self.instantiate_with_view_binding(
                                bl,
                                match_env,
                                &mut inner_hyg,
                                mdef,
                                use_loc,
                            )?);
                            continue;
                        }
                    }
                    self.instantiate_item(
                        b,
                        b.ellipsis_depth,
                        match_env,
                        &inner_hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out_bs,
                    )?;
                }
                out.push(SExpr {
                    kind: SExprKind::List(out_bs),
                    loc: use_loc.clone(),
                });
                idx += 1;
                self.instantiate_body_seq(
                    &items[idx..],
                    match_env,
                    &inner_hyg,
                    mdef,
                    use_loc,
                    &mut out,
                )?;
                return Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                });
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_lambda(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut inner_hyg = hyg.clone();
        inner_hyg.label_renames.clear();
        if items[1].ellipsis_depth == 0 {
            if let Template::List(ps) = &items[1].tmpl {
                let mut out_ps = Vec::with_capacity(ps.len());
                for p in ps {
                    if p.ellipsis_depth == 0 {
                        match &p.tmpl {
                            Template::Sym(_) | Template::Var(_) => {
                                out_ps.push(self.bind_template_var(
                                    &p.tmpl,
                                    match_env,
                                    &mut inner_hyg,
                                    mdef,
                                    use_loc,
                                )?);
                                continue;
                            }
                            Template::List(pl)
                                if pl.len() == 3
                                    && pl[0].ellipsis_depth == 0
                                    && pl[1].ellipsis_depth == 0
                                    && pl[2].ellipsis_depth == 0
                                    && matches!(&pl[1].tmpl, Template::Sym(s) if s == ":") =>
                            {
                                let ty = self.instantiate_template(
                                    &pl[2].tmpl,
                                    match_env,
                                    &inner_hyg,
                                    mdef,
                                    use_loc,
                                    false,
                                )?;
                                let pn = self.bind_template_var(
                                    &pl[0].tmpl,
                                    match_env,
                                    &mut inner_hyg,
                                    mdef,
                                    use_loc,
                                )?;
                                out_ps.push(SExpr {
                                    kind: SExprKind::List(vec![pn, sym_sexpr(":", use_loc), ty]),
                                    loc: use_loc.clone(),
                                });
                                continue;
                            }
                            _ => {}
                        }
                    }
                    self.instantiate_item(
                        p,
                        p.ellipsis_depth,
                        match_env,
                        &inner_hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out_ps,
                    )?;
                }
                let mut out = vec![
                    sym_sexpr("lambda", use_loc),
                    SExpr {
                        kind: SExprKind::List(out_ps),
                        loc: use_loc.clone(),
                    },
                ];
                self.instantiate_body_seq(
                    &items[2..],
                    match_env,
                    &inner_hyg,
                    mdef,
                    use_loc,
                    &mut out,
                )?;
                return Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                });
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_match_pattern(
        &mut self,
        pat: &Template,
        match_env: &HashMap<String, MatchVal<'_>>,
        outer_hyg: &HygieneEnv,
        arm_hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        self.instantiate_match_pattern_rec(pat, true, match_env, outer_hyg, arm_hyg, mdef, use_loc)
    }

    fn instantiate_match_pattern_rec(
        &mut self,
        pat: &Template,
        top_level: bool,
        match_env: &HashMap<String, MatchVal<'_>>,
        outer_hyg: &HygieneEnv,
        arm_hyg: &mut HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        match pat {
            Template::Sym(s) if s == "_" || (top_level && s == "else") => {
                Ok(sym_sexpr(s, use_loc))
            }
            Template::Sym(s) => {
                // Known definition-site variant or constant resolves via def_refs;
                // otherwise treat as a pattern variable binder.
                if top_level
                    || matches!(
                        mdef.def_refs.get(s),
                        Some(DefRef::Variant(_, _) | DefRef::Const(_))
                    )
                {
                    if matches!(
                        mdef.def_refs.get(s),
                        Some(DefRef::Variant(_, _) | DefRef::Const(_))
                    ) || (top_level && s.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
                    {
                        return self.instantiate_template(
                            pat, match_env, outer_hyg, mdef, use_loc, false,
                        );
                    }
                }
                self.bind_template_var(pat, match_env, arm_hyg, mdef, use_loc)
            }
            Template::List(pl) if !pl.is_empty() && pl[0].ellipsis_depth == 0 => {
                if let Template::Sym(head) = &pl[0].tmpl {
                    if head == "or" {
                        let mut out = vec![sym_sexpr("or", use_loc)];
                        for alt in &pl[1..] {
                            if alt.ellipsis_depth == 0 {
                                out.push(self.instantiate_match_pattern_rec(
                                    &alt.tmpl, top_level, match_env, outer_hyg, arm_hyg, mdef,
                                    use_loc,
                                )?);
                            } else {
                                self.instantiate_item(
                                    alt, alt.ellipsis_depth, match_env, arm_hyg, mdef, use_loc,
                                    true, &mut out,
                                )?;
                            }
                        }
                        return Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        });
                    }
                    if head == "box"
                        && !matches!(
                            mdef.def_refs.get("box"),
                            Some(DefRef::Variant(_, _) | DefRef::Struct(_))
                        )
                    {
                        let mut out = vec![sym_sexpr("box", use_loc)];
                        for sub in &pl[1..] {
                            if sub.ellipsis_depth == 0 {
                                out.push(self.instantiate_match_pattern_rec(
                                    &sub.tmpl, false, match_env, outer_hyg, arm_hyg, mdef, use_loc,
                                )?);
                            } else {
                                self.instantiate_item(
                                    sub, sub.ellipsis_depth, match_env, arm_hyg, mdef, use_loc,
                                    true, &mut out,
                                )?;
                            }
                        }
                        return Ok(SExpr {
                            kind: SExprKind::List(out),
                            loc: use_loc.clone(),
                        });
                    }
                }
                let tag = self.instantiate_template(
                    &pl[0].tmpl, match_env, outer_hyg, mdef, use_loc, false,
                )?;
                let mut out = vec![tag];
                for v in &pl[1..] {
                    if v.ellipsis_depth == 0 {
                        out.push(self.instantiate_match_pattern_rec(
                            &v.tmpl, false, match_env, outer_hyg, arm_hyg, mdef, use_loc,
                        )?);
                    } else {
                        self.instantiate_item(
                            v,
                            v.ellipsis_depth,
                            match_env,
                            arm_hyg,
                            mdef,
                            use_loc,
                            true,
                            &mut out,
                        )?;
                    }
                }
                Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                })
            }
            _ => self.instantiate_template(pat, match_env, outer_hyg, mdef, use_loc, false),
        }
    }

    fn instantiate_match(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("match", use_loc)];
        let mut idx = 1usize;
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::Keyword(k) = &items[idx].tmpl {
                if k == "ref" || k == "mut" {
                    out.push(SExpr {
                        kind: SExprKind::Keyword(k.clone()),
                        loc: use_loc.clone(),
                    });
                    idx += 1;
                }
            }
        }
        if idx < items.len() {
            self.instantiate_item(
                &items[idx],
                items[idx].ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
            idx += 1;
        }
        for arm in &items[idx..] {
            if arm.ellipsis_depth == 0 {
                if let Template::List(al) = &arm.tmpl {
                    if al.len() >= 2 && al[0].ellipsis_depth == 0 {
                        let mut arm_hyg = hyg.clone();
                        let pat = self.instantiate_match_pattern(
                            &al[0].tmpl,
                            match_env,
                            hyg,
                            &mut arm_hyg,
                            mdef,
                            use_loc,
                        )?;
                        let mut arm_out = vec![pat];
                        if al.len() >= 4
                            && al[1].ellipsis_depth == 0
                            && matches!(&al[1].tmpl, Template::Keyword(k) if k == "when")
                        {
                            arm_out.push(SExpr {
                                kind: SExprKind::Keyword("when".to_string()),
                                loc: use_loc.clone(),
                            });
                            self.instantiate_item(
                                &al[2],
                                al[2].ellipsis_depth,
                                match_env,
                                &arm_hyg,
                                mdef,
                                use_loc,
                                false,
                                &mut arm_out,
                            )?;
                            self.instantiate_body_seq(
                                &al[3..],
                                match_env,
                                &arm_hyg,
                                mdef,
                                use_loc,
                                &mut arm_out,
                            )?;
                        } else {
                            self.instantiate_body_seq(
                                &al[1..],
                                match_env,
                                &arm_hyg,
                                mdef,
                                use_loc,
                                &mut arm_out,
                            )?;
                        }
                        out.push(SExpr {
                            kind: SExprKind::List(arm_out),
                            loc: use_loc.clone(),
                        });
                        continue;
                    }
                }
            }
            self.instantiate_item(
                arm,
                arm.ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
        }
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_if_when_let(
        &mut self,
        head: &str,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr(head, use_loc)];
        let mut idx = 1usize;
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::Keyword(k) = &items[idx].tmpl {
                if k == "ref" || k == "mut" {
                    out.push(SExpr {
                        kind: SExprKind::Keyword(k.clone()),
                        loc: use_loc.clone(),
                    });
                    idx += 1;
                }
            }
        }
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            let unwrapped = match &items[idx].tmpl {
                Template::List(bind)
                    if bind.len() == 2
                        && bind[0].ellipsis_depth == 0
                        && bind[1].ellipsis_depth == 0 =>
                {
                    Some((&bind[0].tmpl, &bind[1].tmpl, false))
                }
                Template::List(bind) if bind.len() == 1 && bind[0].ellipsis_depth == 0 => {
                    match &bind[0].tmpl {
                        Template::List(inner)
                            if inner.len() == 2
                                && inner[0].ellipsis_depth == 0
                                && inner[1].ellipsis_depth == 0 =>
                        {
                            Some((&inner[0].tmpl, &inner[1].tmpl, true))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((pat_t, expr_t, wrapped)) = unwrapped {
                let expr = self.instantiate_template(
                    expr_t, match_env, hyg, mdef, use_loc, false,
                )?;
                let mut then_hyg = hyg.clone();
                let pat = self.instantiate_match_pattern(
                    pat_t,
                    match_env,
                    hyg,
                    &mut then_hyg,
                    mdef,
                    use_loc,
                )?;
                let pair = SExpr {
                    kind: SExprKind::List(vec![pat, expr]),
                    loc: use_loc.clone(),
                };
                out.push(if wrapped {
                    SExpr {
                        kind: SExprKind::List(vec![pair]),
                        loc: use_loc.clone(),
                    }
                } else {
                    pair
                });
                idx += 1;
                if head == "if-let" && idx + 1 < items.len() {
                    self.instantiate_item(
                        &items[idx],
                        items[idx].ellipsis_depth,
                        match_env,
                        &then_hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out,
                    )?;
                    self.instantiate_item(
                        &items[idx + 1],
                        items[idx + 1].ellipsis_depth,
                        match_env,
                        hyg,
                        mdef,
                        use_loc,
                        false,
                        &mut out,
                    )?;
                } else {
                    self.instantiate_body_seq(
                        &items[idx..],
                        match_env,
                        &then_hyg,
                        mdef,
                        use_loc,
                        &mut out,
                    )?;
                }
                return Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                });
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_let_else(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("let-else", use_loc)];
        let mut idx = 1usize;
        if idx < items.len() && items[idx].ellipsis_depth == 0 {
            if let Template::Keyword(k) = &items[idx].tmpl {
                if k == "ref" || k == "mut" {
                    out.push(SExpr {
                        kind: SExprKind::Keyword(k.clone()),
                        loc: use_loc.clone(),
                    });
                    idx += 1;
                }
            }
        }
        if idx + 1 < items.len()
            && items[idx].ellipsis_depth == 0
            && items[idx + 1].ellipsis_depth == 0
        {
            let unwrapped = match &items[idx].tmpl {
                Template::List(bind)
                    if bind.len() == 2
                        && bind[0].ellipsis_depth == 0
                        && bind[1].ellipsis_depth == 0 =>
                {
                    Some((&bind[0].tmpl, &bind[1].tmpl, false))
                }
                Template::List(bind) if bind.len() == 1 && bind[0].ellipsis_depth == 0 => {
                    match &bind[0].tmpl {
                        Template::List(inner)
                            if inner.len() == 2
                                && inner[0].ellipsis_depth == 0
                                && inner[1].ellipsis_depth == 0 =>
                        {
                            Some((&inner[0].tmpl, &inner[1].tmpl, true))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((pat_t, expr_t, wrapped)) = unwrapped {
                let expr = self.instantiate_template(
                    expr_t, match_env, hyg, mdef, use_loc, false,
                )?;
                let else_s = self.instantiate_template(
                    &items[idx + 1].tmpl,
                    match_env,
                    hyg,
                    mdef,
                    use_loc,
                    false,
                )?;
                let mut body_hyg = hyg.clone();
                let pat = self.instantiate_match_pattern(
                    pat_t,
                    match_env,
                    hyg,
                    &mut body_hyg,
                    mdef,
                    use_loc,
                )?;
                let pair = SExpr {
                    kind: SExprKind::List(vec![pat, expr]),
                    loc: use_loc.clone(),
                };
                out.push(if wrapped {
                    SExpr {
                        kind: SExprKind::List(vec![pair]),
                        loc: use_loc.clone(),
                    }
                } else {
                    pair
                });
                out.push(else_s);
                idx += 2;
                if idx < items.len() {
                    self.instantiate_body_seq(
                        &items[idx..],
                        match_env,
                        &body_hyg,
                        mdef,
                        use_loc,
                        &mut out,
                    )?;
                }
                return Ok(SExpr {
                    kind: SExprKind::List(out),
                    loc: use_loc.clone(),
                });
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_handle(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("handle", use_loc)];
        self.instantiate_item(
            &items[1],
            items[1].ellipsis_depth,
            match_env,
            hyg,
            mdef,
            use_loc,
            false,
            &mut out,
        )?;
        for cl in &items[2..] {
            if cl.ellipsis_depth == 0 {
                if let Template::List(cl_items) = &cl.tmpl {
                    if cl_items.len() >= 2 && cl_items[0].ellipsis_depth == 0 {
                        if let Template::List(pat) = &cl_items[0].tmpl {
                            if !pat.is_empty() && pat[0].ellipsis_depth == 0 {
                                let eff = self.instantiate_template(
                                    &pat[0].tmpl,
                                    match_env,
                                    hyg,
                                    mdef,
                                    use_loc,
                                    false,
                                )?;
                                let mut cl_hyg = hyg.clone();
                                let mut pat_out = vec![eff];
                                for v in &pat[1..] {
                                    if v.ellipsis_depth == 0 {
                                        pat_out.push(self.bind_template_var(
                                            &v.tmpl,
                                            match_env,
                                            &mut cl_hyg,
                                            mdef,
                                            use_loc,
                                        )?);
                                    } else {
                                        self.instantiate_item(
                                            v,
                                            v.ellipsis_depth,
                                            match_env,
                                            &cl_hyg,
                                            mdef,
                                            use_loc,
                                            true,
                                            &mut pat_out,
                                        )?;
                                    }
                                }
                                let mut cl_out = vec![SExpr {
                                    kind: SExprKind::List(pat_out),
                                    loc: use_loc.clone(),
                                }];
                                self.instantiate_body_seq(
                                    &cl_items[1..],
                                    match_env,
                                    &cl_hyg,
                                    mdef,
                                    use_loc,
                                    &mut cl_out,
                                )?;
                                out.push(SExpr {
                                    kind: SExprKind::List(cl_out),
                                    loc: use_loc.clone(),
                                });
                                continue;
                            }
                        }
                    }
                }
            }
            self.instantiate_item(
                cl,
                cl.ellipsis_depth,
                match_env,
                hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
        }
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_with_arena(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        if items[1].ellipsis_depth == 0 {
            if let Template::List(rl) = &items[1].tmpl {
                if rl.len() == 1 && rl[0].ellipsis_depth == 0 {
                    let mut inner_hyg = hyg.clone();
                    let r = self.bind_template_var(
                        &rl[0].tmpl,
                        match_env,
                        &mut inner_hyg,
                        mdef,
                        use_loc,
                    )?;
                    let mut out = vec![
                        sym_sexpr("with-arena", use_loc),
                        SExpr {
                            kind: SExprKind::List(vec![r]),
                            loc: use_loc.clone(),
                        },
                    ];
                    self.instantiate_body_seq(
                        &items[2..],
                        match_env,
                        &inner_hyg,
                        mdef,
                        use_loc,
                        &mut out,
                    )?;
                    return Ok(SExpr {
                        kind: SExprKind::List(out),
                        loc: use_loc.clone(),
                    });
                }
            }
        }
        let fallback = self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
        Ok(SExpr {
            kind: SExprKind::List(fallback),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_define_struct(
        &mut self,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut out = vec![sym_sexpr("define-struct", use_loc)];
        // Struct name is kept raw (not def_refs-resolved)
        out.push(self.instantiate_template(
            &items[1].tmpl, match_env, hyg, mdef, use_loc, true,
        )?);
        let mut struct_hyg = hyg.clone();
        // Pre-scan forall type vars and field names so #:invariant doesn't def_ref-resolve them.
        let mut i = 2usize;
        while i < items.len() && items[i].ellipsis_depth == 0 {
            match &items[i].tmpl {
                Template::Keyword(k) if k == "forall" => {
                    if let Some(Template::List(tvs)) = items.get(i + 1).map(|x| &x.tmpl) {
                        for tv in tvs {
                            if let Template::Sym(s) = &tv.tmpl {
                                struct_hyg.raw_bound.insert(s.clone());
                            }
                        }
                    }
                    i += 2;
                }
                Template::Keyword(k)
                    if matches!(k.as_str(), "layout" | "drop" | "align" | "invariant") =>
                {
                    i += 2;
                }
                Template::Keyword(_) => i += 1,
                _ => break,
            }
        }
        for f in &items[i..] {
            if let Template::List(fl) = &f.tmpl {
                if let Some(Template::Sym(fnm)) = fl.first().map(|x| &x.tmpl) {
                    struct_hyg.raw_bound.insert(fnm.clone());
                }
            }
        }

        // Emit clauses
        let mut j = 2usize;
        while j < i {
            let kw = match &items[j].tmpl {
                Template::Keyword(k) => k.as_str(),
                _ => break,
            };
            out.push(SExpr {
                kind: SExprKind::Keyword(kw.to_string()),
                loc: use_loc.clone(),
            });
            match kw {
                "forall" | "layout" | "align" => {
                    if let Some(arg) = items.get(j + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl, match_env, &struct_hyg, mdef, use_loc, true,
                        )?);
                    }
                    j += 2;
                }
                "drop" => {
                    if let Some(arg) = items.get(j + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl, match_env, hyg, mdef, use_loc, false,
                        )?);
                    }
                    j += 2;
                }
                "invariant" => {
                    if let Some(arg) = items.get(j + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl, match_env, &struct_hyg, mdef, use_loc, false,
                        )?);
                    }
                    j += 2;
                }
                _ => j += 1,
            }
        }
        // Emit fields (keep field names raw, instantiate field types in struct_hyg)
        for f in &items[i..] {
            if f.ellipsis_depth == 0 {
                if let Template::List(fl) = &f.tmpl {
                    if fl.len() >= 3
                        && fl[0].ellipsis_depth == 0
                        && fl[1].ellipsis_depth == 0
                        && matches!(&fl[1].tmpl, Template::Sym(s) if s == ":")
                    {
                        let fname = self.instantiate_template(
                            &fl[0].tmpl, match_env, &struct_hyg, mdef, use_loc, true,
                        )?;
                        let fty = self.instantiate_template(
                            &fl[2].tmpl, match_env, &struct_hyg, mdef, use_loc, false,
                        )?;
                        let mut f_out = vec![fname, sym_sexpr(":", use_loc), fty];
                        for extra in &fl[3..] {
                            self.instantiate_item(
                                extra,
                                extra.ellipsis_depth,
                                match_env,
                                &struct_hyg,
                                mdef,
                                use_loc,
                                true,
                                &mut f_out,
                            )?;
                        }
                        out.push(SExpr {
                            kind: SExprKind::List(f_out),
                            loc: use_loc.clone(),
                        });
                        continue;
                    }
                }
            }
            self.instantiate_item(
                f,
                f.ellipsis_depth,
                match_env,
                &struct_hyg,
                mdef,
                use_loc,
                false,
                &mut out,
            )?;
        }
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }

    fn instantiate_define_fn_like(
        &mut self,
        head: &str,
        items: &[TmplItem],
        match_env: &HashMap<String, MatchVal<'_>>,
        hyg: &HygieneEnv,
        mdef: &MacroDef,
        use_loc: &Loc,
    ) -> Result<SExpr, String> {
        let mut fn_hyg = hyg.clone();
        fn_hyg.label_renames.clear();
        if head == "define-view" {
            fn_hyg.raw_bound.insert("yield".to_string());
        }
        let hdr_sexpr = if items[1].ellipsis_depth == 0 {
            if let Template::List(hdr) = &items[1].tmpl {
                if !hdr.is_empty() && hdr[0].ellipsis_depth == 0 {
                    let fname = self.instantiate_template(
                        &hdr[0].tmpl, match_env, hyg, mdef, use_loc, true,
                    )?;
                    let mut out_hdr = vec![fname];
                    // Pass 1: bind all `#:forall` / `#:region` vars, `#:ghost` param names, and
                    // value parameter names into `fn_hyg` BEFORE instantiating any parameter types.
                    // Otherwise dependent slice indices such as `[s : (Ref (Slice u8 n))] [n : u64]`
                    // leave `n` unrenamed inside `s`'s type while renaming `[n : u64]`.
                    let mut bound_param_names: HashMap<usize, SExpr> = HashMap::new();
                    let mut bound_ghost_names: HashMap<(usize, usize), SExpr> = HashMap::new();
                    let mut i = 1usize;
                    while i < hdr.len() {
                        if hdr[i].ellipsis_depth == 0 {
                            match &hdr[i].tmpl {
                                Template::Keyword(k)
                                    if (k == "forall" || k == "region")
                                        && i + 1 < hdr.len()
                                        && hdr[i + 1].ellipsis_depth == 0 =>
                                {
                                    if let Template::List(vs) = &hdr[i + 1].tmpl {
                                        for v in vs {
                                            if let Template::Sym(s) = &v.tmpl {
                                                fn_hyg.raw_bound.insert(s.clone());
                                            }
                                        }
                                    }
                                    i += 2;
                                    continue;
                                }
                                Template::Keyword(k)
                                    if k == "ghost"
                                        && i + 1 < hdr.len()
                                        && hdr[i + 1].ellipsis_depth == 0 =>
                                {
                                    if let Template::List(gs) = &hdr[i + 1].tmpl {
                                        for (gi, g) in gs.iter().enumerate() {
                                            if g.ellipsis_depth == 0 {
                                                if let Template::List(gl) = &g.tmpl {
                                                    if gl.len() == 3
                                                        && gl[0].ellipsis_depth == 0
                                                        && gl[1].ellipsis_depth == 0
                                                        && gl[2].ellipsis_depth == 0
                                                        && matches!(&gl[1].tmpl, Template::Sym(s) if s == ":")
                                                    {
                                                        let gn = self.bind_template_var(
                                                            &gl[0].tmpl,
                                                            match_env,
                                                            &mut fn_hyg,
                                                            mdef,
                                                            use_loc,
                                                        )?;
                                                        bound_ghost_names.insert((i, gi), gn);
                                                    }
                                                }
                                            }
                                        }
                                        i += 2;
                                        continue;
                                    }
                                }
                                Template::List(pl)
                                    if pl.len() == 3
                                        && pl[0].ellipsis_depth == 0
                                        && pl[1].ellipsis_depth == 0
                                        && pl[2].ellipsis_depth == 0
                                        && matches!(&pl[1].tmpl, Template::Sym(s) if s == ":") =>
                                {
                                    let pn = self.bind_template_var(
                                        &pl[0].tmpl,
                                        match_env,
                                        &mut fn_hyg,
                                        mdef,
                                        use_loc,
                                    )?;
                                    bound_param_names.insert(i, pn);
                                    i += 1;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        i += 1;
                    }
                    // Pass 2: instantiate parameter and ghost types using the complete `fn_hyg`.
                    let mut i = 1usize;
                    while i < hdr.len() {
                        if hdr[i].ellipsis_depth == 0 {
                            match &hdr[i].tmpl {
                                Template::Keyword(k)
                                    if (k == "forall" || k == "region")
                                        && i + 1 < hdr.len()
                                        && hdr[i + 1].ellipsis_depth == 0 =>
                                {
                                    out_hdr.push(SExpr {
                                        kind: SExprKind::Keyword(k.clone()),
                                        loc: use_loc.clone(),
                                    });
                                    out_hdr.push(self.instantiate_template(
                                        &hdr[i + 1].tmpl,
                                        match_env,
                                        &fn_hyg,
                                        mdef,
                                        use_loc,
                                        true,
                                    )?);
                                    i += 2;
                                    continue;
                                }
                                Template::Keyword(k)
                                    if k == "ghost"
                                        && i + 1 < hdr.len()
                                        && hdr[i + 1].ellipsis_depth == 0 =>
                                {
                                    if let Template::List(gs) = &hdr[i + 1].tmpl {
                                        out_hdr.push(SExpr {
                                            kind: SExprKind::Keyword("ghost".into()),
                                            loc: use_loc.clone(),
                                        });
                                        let mut out_gs = Vec::with_capacity(gs.len());
                                        for (gi, g) in gs.iter().enumerate() {
                                            if let Some(gn) = bound_ghost_names.remove(&(i, gi)) {
                                                if let Template::List(gl) = &g.tmpl {
                                                    let gty = self.instantiate_template(
                                                        &gl[2].tmpl,
                                                        match_env,
                                                        &fn_hyg,
                                                        mdef,
                                                        use_loc,
                                                        false,
                                                    )?;
                                                    out_gs.push(SExpr {
                                                        kind: SExprKind::List(vec![
                                                            gn,
                                                            sym_sexpr(":", use_loc),
                                                            gty,
                                                        ]),
                                                        loc: use_loc.clone(),
                                                    });
                                                    continue;
                                                }
                                            }
                                            self.instantiate_item(
                                                g,
                                                g.ellipsis_depth,
                                                match_env,
                                                &fn_hyg,
                                                mdef,
                                                use_loc,
                                                false,
                                                &mut out_gs,
                                            )?;
                                        }
                                        out_hdr.push(SExpr {
                                            kind: SExprKind::List(out_gs),
                                            loc: use_loc.clone(),
                                        });
                                        i += 2;
                                        continue;
                                    }
                                }
                                Template::List(pl)
                                    if pl.len() == 3
                                        && pl[0].ellipsis_depth == 0
                                        && pl[1].ellipsis_depth == 0
                                        && pl[2].ellipsis_depth == 0
                                        && matches!(&pl[1].tmpl, Template::Sym(s) if s == ":") =>
                                {
                                    let pn = bound_param_names.remove(&i).unwrap();
                                    let pty = self.instantiate_template(
                                        &pl[2].tmpl,
                                        match_env,
                                        &fn_hyg,
                                        mdef,
                                        use_loc,
                                        false,
                                    )?;
                                    out_hdr.push(SExpr {
                                        kind: SExprKind::List(vec![
                                            pn,
                                            sym_sexpr(":", use_loc),
                                            pty,
                                        ]),
                                        loc: use_loc.clone(),
                                    });
                                    i += 1;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        self.instantiate_item(
                            &hdr[i],
                            hdr[i].ellipsis_depth,
                            match_env,
                            &fn_hyg,
                            mdef,
                            use_loc,
                            false,
                            &mut out_hdr,
                        )?;
                        i += 1;
                    }
                    Some(SExpr {
                        kind: SExprKind::List(out_hdr),
                        loc: use_loc.clone(),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let Some(hdr_sexpr) = hdr_sexpr else {
            let fallback =
                self.instantiate_items_raw(items, match_env, hyg, mdef, use_loc, false)?;
            return Ok(SExpr {
                kind: SExprKind::List(fallback),
                loc: use_loc.clone(),
            });
        };

        let mut out = vec![sym_sexpr(head, use_loc), hdr_sexpr];
        let mut idx = 2usize;
        let mut ensures_hyg = fn_hyg.clone();
        ensures_hyg.raw_bound.insert("result".to_string());

        // Optional `-> Ret` (or `-> ([out : T] ...)` for define-view)
        if idx + 1 < items.len()
            && items[idx].ellipsis_depth == 0
            && items[idx + 1].ellipsis_depth == 0
            && matches!(&items[idx].tmpl, Template::Sym(s) if s == "->")
        {
            out.push(sym_sexpr("->", use_loc));
            if head == "define-view" {
                // Keep output names raw and add them to ensures_hyg.raw_bound
                if let Template::List(ol) = &items[idx + 1].tmpl {
                    if ol.len() == 3 && matches!(&ol[1].tmpl, Template::Sym(s) if s == ":") {
                        if let Template::Sym(on) = &ol[0].tmpl {
                            ensures_hyg.raw_bound.insert(on.clone());
                        }
                        let oname = self.instantiate_template(
                            &ol[0].tmpl, match_env, &fn_hyg, mdef, use_loc, true,
                        )?;
                        let oty = self.instantiate_template(
                            &ol[2].tmpl, match_env, &ensures_hyg, mdef, use_loc, false,
                        )?;
                        out.push(SExpr {
                            kind: SExprKind::List(vec![oname, sym_sexpr(":", use_loc), oty]),
                            loc: use_loc.clone(),
                        });
                    } else {
                        let mut outs = Vec::with_capacity(ol.len());
                        for os in ol {
                            if os.ellipsis_depth == 0 {
                                if let Template::List(osl) = &os.tmpl {
                                    if osl.len() == 3
                                        && matches!(&osl[1].tmpl, Template::Sym(s) if s == ":")
                                    {
                                        if let Template::Sym(on) = &osl[0].tmpl {
                                            ensures_hyg.raw_bound.insert(on.clone());
                                        }
                                        let oname = self.instantiate_template(
                                            &osl[0].tmpl, match_env, &fn_hyg, mdef, use_loc, true,
                                        )?;
                                        let oty = self.instantiate_template(
                                            &osl[2].tmpl,
                                            match_env,
                                            &ensures_hyg,
                                            mdef,
                                            use_loc,
                                            false,
                                        )?;
                                        outs.push(SExpr {
                                            kind: SExprKind::List(vec![
                                                oname,
                                                sym_sexpr(":", use_loc),
                                                oty,
                                            ]),
                                            loc: use_loc.clone(),
                                        });
                                        continue;
                                    }
                                }
                            }
                            self.instantiate_item(
                                os,
                                os.ellipsis_depth,
                                match_env,
                                &ensures_hyg,
                                mdef,
                                use_loc,
                                false,
                                &mut outs,
                            )?;
                        }
                        out.push(SExpr {
                            kind: SExprKind::List(outs),
                            loc: use_loc.clone(),
                        });
                    }
                } else {
                    out.push(self.instantiate_template(
                        &items[idx + 1].tmpl,
                        match_env,
                        &fn_hyg,
                        mdef,
                        use_loc,
                        false,
                    )?);
                }
            } else {
                out.push(self.instantiate_template(
                    &items[idx + 1].tmpl,
                    match_env,
                    &fn_hyg,
                    mdef,
                    use_loc,
                    false,
                )?);
            }
            idx += 2;
        }

        // Clauses (`#:effects`, `#:requires`, `#:ensures`, `#:inline`, `#:cold`, `#:cc`, `#:target`, `#:no-suspend`)
        while idx < items.len() && items[idx].ellipsis_depth == 0 {
            let kw = match &items[idx].tmpl {
                Template::Keyword(k) => k.as_str(),
                _ => break,
            };
            out.push(SExpr {
                kind: SExprKind::Keyword(kw.to_string()),
                loc: use_loc.clone(),
            });
            match kw {
                "cold" | "no-suspend" => {
                    idx += 1;
                }
                "inline" | "cc" | "target" => {
                    if let Some(arg) = items.get(idx + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl, match_env, &fn_hyg, mdef, use_loc, true,
                        )?);
                    }
                    idx += 2;
                }
                "effects" | "requires" => {
                    if let Some(arg) = items.get(idx + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl, match_env, &fn_hyg, mdef, use_loc, false,
                        )?);
                    }
                    idx += 2;
                }
                "ensures" => {
                    if let Some(arg) = items.get(idx + 1) {
                        out.push(self.instantiate_template(
                            &arg.tmpl,
                            match_env,
                            &ensures_hyg,
                            mdef,
                            use_loc,
                            false,
                        )?);
                    }
                    idx += 2;
                }
                _ => break,
            }
        }

        self.instantiate_body_seq(&items[idx..], match_env, &fn_hyg, mdef, use_loc, &mut out)?;
        Ok(SExpr {
            kind: SExprKind::List(out),
            loc: use_loc.clone(),
        })
    }
}

fn sym_sexpr(s: &str, loc: &Loc) -> SExpr {
    SExpr {
        kind: SExprKind::Symbol(s.to_string()),
        loc: loc.clone(),
    }
}

/// Returns true if `sym` is a built-in Bedrock kernel keyword, type, special form, or primitive
/// that must never be captured as a definition-site top-level `DefRef`.
pub fn is_bytes_sugar_form(sym: &str) -> bool {
    matches!(
        sym,
        "bytes-lit"
            | "bytes-append-lit!"
            | "bytebuf-append-lit!"
            | "bytes-eq-lit?"
            | "bytes-eq-ci-lit?"
            | "bytes-match"
            | "bytes-match-ci"
            | "slice-eq-lit?"
            | "slice-eq-ci-lit?"
            | "slice-match"
            | "slice-match-ci"
    )
}

pub fn is_kernel_keyword(sym: &str) -> bool {
    matches!(
        sym,
        // Module & macro forms
        "require"
            | "provide"
            | "module"
            | "module+"
            | "module*"
            | "define-syntax"
            | "define-syntax-rule"
            | "define-syntaxes"
            | "syntax-rules"
            | "let-syntax"
            | "begin-for-syntax"
            | "define-for-syntax"
            // Top-level declarations
            | "define-struct"
            | "define-union"
            | "define-effect"
            | "define-const"
            | "define-enum"
            | "define-static"
            | "define-thread-local"
            | "define-dispatch-table"
            | "define-fn"
            | "define-view"
            | "export-c"
            | "import-c"
            | "define-actor"
            | "define-test"
            | "define-dst"
            // Special expression forms & syntax keywords
            | "begin"
            | "void"
            | "let"
            | "let*"
            | "var"
            | "set!"
            | "return"
            | "if"
            | "when"
            | "unless"
            | "cond"
            | "else"
            | "lambda"
            | "let-view"
            | "with-view"
            | "use-view"
            | "for-index"
            | "for-slice"
            | "for-vec"
            | "loop"
            | "while"
            | "recur"
            | "continue"
            | "break"
            | "perform"
            | "handle"
            | "match"
            | "switch"
            | "if-let"
            | "when-let"
            | "let-else"
            | "try?"
            | "try-or"
            | "dispatch"
            | "tail-dispatch"
            | "tail-call"
            | "static-ref"
            | "tls-get"
            | "tls-set!"
            | "cfn-ref"
            | "defer"
            | "assert"
            | "ignore"
            | "with-arena"
            | "with-epoch"
            | "sizeof"
            | "unsafe"
            | "on"
            | "quote"
            | "no-ovf"
            | "true"
            | "false"
            | "result"
            | "yield"
            | "self"
            | "_"
            | ":"
            | "->"
            | "..."
            // Struct, array, slice, view, actor ops
            | "field"
            | "set-field!"
            | "replace-field!"
            | "destruct-struct"
            | "array-make"
            | "array-repeat"
            | "array-ref"
            | "array-set!"
            | "slice-ref"
            | "slice-set!"
            | "slice-at"
            | "sub-slice"
            | "split-at"
            | "array-slice"
            | "slice-lit"
            | "box-deref"
            | "shared-deref"
            | "in-deref"
            | "maybe-uninit-deref"
            | "actor-spawn"
            | "actor-send!"
            | "actor-ask!"
            // Primitive types, modes & built-in effects
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "bool"
            | "f64"
            | "Unit"
            | "Never"
            | "Ref"
            | "Mut"
            | "Array"
            | "Simd"
            | "Slice"
            | "Ptr"
            | "Box"
            | "Shared"
            | "Arena"
            | "In"
            | "AtomicU64"
            | "AtomicPtr"
            | "MaybeUninit"
            | "Actor"
            | "Fn"
            | "CFn"
            | "Suspend"
            | "SuspendWait"
            // Safe & unsafe primitives
            | "+"
            | "-"
            | "*"
            | "+!"
            | "-!"
            | "*!"
            | "/"
            | "rem"
            | "neg"
            | "min"
            | "max"
            | "clamp"
            | "bitand"
            | "bitor"
            | "bitxor"
            | "bitnot"
            | "shl"
            | "shr"
            | "ctz"
            | "clz"
            | "popcnt"
            | "bswap"
            | "rotl"
            | "rotr"
            | "mul-hi"
            | "crc32-ieee"
            | "clmul32"
            | "clmul64"
            | "likely"
            | "unlikely"
            | "prefetch"
            | "prefetch-write"
            | "cpu-has?"
            | "slice-copy!"
            | "slice-move!"
            | "slice-fill!"
            | "slice-equal?"
            | "slice-compare"
            | "simd-splat"
            | "simd-make"
            | "simd-extract"
            | "simd-insert"
            | "simd-shuffle"
            | "simd-load"
            | "simd-store!"
            | "simd-bitcast"
            | "simd-add"
            | "simd-sub"
            | "simd-mul"
            | "simd-div"
            | "simd-neg"
            | "simd-min"
            | "simd-max"
            | "simd-add-sat"
            | "simd-sub-sat"
            | "simd-and"
            | "simd-or"
            | "simd-xor"
            | "simd-not"
            | "simd-shl"
            | "simd-shr"
            | "simd-eq"
            | "simd-ne"
            | "simd-lt"
            | "simd-le"
            | "simd-gt"
            | "simd-ge"
            | "simd-select"
            | "simd-movemask"
            | "simd-any"
            | "simd-all"
            | "simd-mask-count"
            | "simd-reduce-add"
            | "="
            | "!="
            | "<"
            | "<="
            | ">"
            | ">="
            | "and"
            | "or"
            | "not"
            | "f+"
            | "f-"
            | "f*"
            | "f/"
            | "fneg"
            | "f="
            | "f!="
            | "f<"
            | "f<="
            | "f>"
            | "f>="
            | "f-nan?"
            | "i64->f64"
            | "u64->f64"
            | "f64->i64"
            | "f64->u64"
            | "f64->bits"
            | "bits->f64"
            | "zext"
            | "sext"
            | "trunc"
            | "load-le"
            | "load-be"
            | "store-le!"
            | "store-be!"
            | "deref"
            | "mut-set!"
            | "swap!"
            | "box-new"
            | "box-unbox"
            | "maybe-uninit-uninit"
            | "maybe-uninit-new"
            | "maybe-uninit-write!"
            | "maybe-uninit-take!"
            | "maybe-uninit-drop-in-place!"
            | "cfn-null"
            | "cfn-null?"
            | "cfn-call"
            | "share"
            | "shared-clone"
            | "shared-ref-count"
            | "retain"
            | "epoch-load"
            | "epoch-retire"
            | "arena-alloc"
            | "arena-alloc-slice"
            | "atomic-u64-new"
            | "atomic-load"
            | "atomic-store!"
            | "atomic-fetch-add!"
            | "atomic-fetch-sub!"
            | "atomic-fetch-or!"
            | "atomic-fetch-and!"
            | "atomic-fetch-xor!"
            | "atomic-swap!"
            | "atomic-cas!"
            | "atomic-ptr-new"
            | "atomic-ptr-load"
            | "atomic-ptr-store!"
            | "atomic-ptr-cas!"
            | "atomic-ptr-swap!"
            | "atomic-shared-swap!"
            | "null-ptr"
            | "ptr-null?"
            | "ptr-add"
            | "ptr-read"
            | "ptr-atomic-load"
            | "ptr-write!"
            | "ptr-cast"
            | "ptr-to-int"
            | "int-to-ptr"
            | "slice-from-raw-parts"
            | "slice-as-ptr"
            | "ref-as-ptr"
            | "mut-as-ptr"
            | "mut-from-ref"
            | "ptr-alloc"
            | "ptr-try-alloc"
            | "ptr-alloc-uninit"
            | "ptr-copy!"
            | "ptr-realloc!"
            | "ptr-free!"
            | "ptr-drop!"
            // Built-in bytes-sugar forms
            | "bytes-lit"
            | "bytes-append-lit!"
            | "bytebuf-append-lit!"
            | "bytes-eq-lit?"
            | "bytes-eq-ci-lit?"
            | "bytes-match"
            | "bytes-match-ci"
            | "slice-eq-lit?"
            | "slice-eq-ci-lit?"
            | "slice-match"
            | "slice-match-ci"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexpr::parse_file;

    fn parse_one(src: &str) -> SExpr {
        let pf = parse_file("test.rkt", src).expect("parse");
        pf.forms.into_iter().next().expect("form")
    }

    fn fmt_sexpr(x: &SExpr) -> String {
        match &x.kind {
            SExprKind::List(xs) => {
                let parts: Vec<String> = xs.iter().map(fmt_sexpr).collect();
                format!("({})", parts.join(" "))
            }
            SExprKind::Symbol(s) => s.clone(),
            SExprKind::ResolvedSym(s, r) => format!("{}@{:?}", s, r),
            SExprKind::Keyword(k) => format!("#:{}", k),
            SExprKind::Int(n) => n.to_string(),
            SExprKind::Float(f) => f.to_string(),
            SExprKind::Bool(b) => if *b { "#t" } else { "#f" }.to_string(),
            SExprKind::Char(c) => format!("#\\{}", c),
            SExprKind::Str(s) => format!("{:?}", s),
            SExprKind::Bytes(b) => format!("#\"{:?}\"", b),
            SExprKind::Opaque(s) => s.clone(),
        }
    }

    #[test]
    fn native_syntax_def_detection() {
        assert!(is_native_syntax_def(&parse_one(
            "(define-syntax foo (syntax-rules () [(_ x) (+ x 1)]))"
        )));
        assert!(is_native_syntax_def(&parse_one(
            "(define-syntax-rule (bar x y ...) (+ x y ...))"
        )));
        assert!(!is_native_syntax_def(&parse_one(
            "(define-syntax (proc stx) (syntax-case stx () [(_ x) #'x]))"
        )));
        assert!(!is_native_syntax_def(&parse_one(
            "(define-syntax foo (lambda (stx) stx))"
        )));
        assert!(!is_native_syntax_def(&parse_one(
            "(define-syntaxes (a b) (values 1 2))"
        )));
        assert!(!is_native_syntax_def(&parse_one(
            "(define-syntax dotted (syntax-rules () [(_ a . b) a]))"
        )));
    }

    #[test]
    fn pattern_matching_nested_ellipsis_and_literals() {
        let mdef = parse_macro_def(
            &parse_one(
                "(define-syntax my-map
                   (syntax-rules (=>)
                     [(_ [k => v ...] ...) (begin (list k v ...) ...)]
                     [(_ a ... z) z]))",
            ),
            "m.rkt",
        )
        .unwrap();
        let mut exp = MacroExpander::new();
        let out1 = exp
            .expand_once(&mdef, &parse_one("(my-map [a => 1 2] [b =>] [c => 3])"))
            .unwrap();
        assert_eq!(fmt_sexpr(&out1), "(begin (list a 1 2) (list b) (list c 3))");

        let out2 = exp
            .expand_once(&mdef, &parse_one("(my-map 10 20 30)"))
            .unwrap();
        assert_eq!(fmt_sexpr(&out2), "30");
    }

    #[test]
    fn call_site_hygiene_does_not_capture_user_vars() {
        let mdef = parse_macro_def(
            &parse_one("(define-syntax-rule (swap-add a b) (let ([tmp a]) (+ tmp b)))"),
            "m.rkt",
        )
        .unwrap();
        let mut exp = MacroExpander::new();
        let out = exp.expand_once(&mdef, &parse_one("(swap-add 5 tmp)")).unwrap();
        assert_eq!(fmt_sexpr(&out), "(let ((tmp#__m1 5)) (+ tmp#__m1 tmp))");
    }

    #[test]
    fn user_provided_binder_is_not_renamed() {
        let mdef = parse_macro_def(
            &parse_one("(define-syntax-rule (bind x v body) (let ([x v]) body))"),
            "m.rkt",
        )
        .unwrap();
        let mut exp = MacroExpander::new();
        let out = exp
            .expand_once(&mdef, &parse_one("(bind myvar 10 (+ myvar 1))"))
            .unwrap();
        assert_eq!(fmt_sexpr(&out), "(let ((myvar 10)) (+ myvar 1))");
    }

    #[test]
    fn definition_site_hygiene_resolves_free_refs() {
        let mut mdef = parse_macro_def(
            &parse_one(
                "(define-syntax-rule (with-step-clock clk body0 body ...)
                   (handle (begin body0 body ...)
                     [(Clock) (step-clock-next! clk)]))",
            ),
            "sys.rkt",
        )
        .unwrap();
        let mut refs = HashMap::new();
        refs.insert(
            "Clock".to_string(),
            DefRef::Effect(KRef::qualified("sys.rkt", "Clock")),
        );
        refs.insert(
            "step-clock-next!".to_string(),
            DefRef::Fn(KRef::qualified("sys.rkt", "step-clock-next!")),
        );
        populate_macro_def_refs(&mut mdef, &refs);

        let mut exp = MacroExpander::new();
        let out = exp
            .expand_once(&mdef, &parse_one("(with-step-clock my-clk (perform Clock))"))
            .unwrap();
        let s = fmt_sexpr(&out);
        assert!(s.contains("Clock@Effect("), "got {}", s);
        assert!(s.contains("step-clock-next!@Fn("), "got {}", s);
        // Caller's `(perform Clock)` stays untouched (not def_ref'd by macro template)
        assert!(s.contains("(perform Clock)"), "got {}", s);
    }

    #[test]
    fn ellipsis_escape_and_validation_errors() {
        // (... ...) escape works for macro-defining macros
        let mdef = parse_macro_def(
            &parse_one(
                "(define-syntax-rule (def-wrap w target)
                   (define-syntax-rule (w xs (... ...)) (target xs (... ...))))",
            ),
            "m.rkt",
        )
        .unwrap();
        let mut exp = MacroExpander::new();
        let out = exp.expand_once(&mdef, &parse_one("(def-wrap add-all +)")).unwrap();
        assert_eq!(
            fmt_sexpr(&out),
            "(define-syntax-rule (add-all xs ...) (+ xs ...))"
        );

        // Missing ellipsis rejected
        assert!(parse_macro_def(
            &parse_one("(define-syntax-rule (bad x ...) (+ x 1))"),
            "m.rkt"
        )
        .is_err());

        // Too many ellipses rejected
        assert!(parse_macro_def(
            &parse_one("(define-syntax-rule (bad x) (+ x ...))"),
            "m.rkt"
        )
        .is_err());

        // Mismatched parallel ellipsis lengths rejected at expansion time
        let zip = parse_macro_def(
            &parse_one("(define-syntax-rule (zip (a ...) (b ...)) (begin (+ a b) ...))"),
            "m.rkt",
        )
        .unwrap();
        let err = exp
            .expand_once(&zip, &parse_one("(zip (1 2) (3 4 5))"))
            .unwrap_err();
        assert!(err.contains("mismatched ellipsis lengths"), "got {}", err);
    }
}
