//! Compares the index with the kernel, both ways. Every callee, constructor and effect in the
//! parsed program must be a use the index found in the same definition, and every such use the
//! index found must be in the parsed program. The kernel sees code after macro expansion, so uses
//! in definitions that go through a macro are counted apart.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::codedb::{rel_mod_path, walk_expr_signals, ExprSignals};
use crate::explore::index::{Index, Kind};
use crate::explore::walk::{FileUses, Use};
use crate::kernel::parse::load_program_modules;

pub fn run(index: &Index, uses: &[FileUses], entry: &Path) -> Result<(), String> {
    let (_, modules) = load_program_modules(entry)?;
    // (file, definition, used definition) -> whether the kernel's walk would report this use.
    let mut found: BTreeMap<(usize, &str, String), bool> = BTreeMap::new();
    let mut has_macro: BTreeSet<(usize, &str)> = BTreeSet::new();
    for r in uses.iter().flat_map(|u| &u.refs) {
        let Some(within) = r.within else { continue };
        let kind = index.defs[r.def].kind;
        let owner = match kind {
            Kind::Variant => index.defs[r.def].parent.unwrap_or(r.def),
            _ => r.def,
        };
        let name = index.defs[within].name;
        if matches!(kind, Kind::Macro | Kind::Other) || index.defs[within].kind == Kind::Other {
            has_macro.insert((r.file, name));
        }
        let comparable = matches!(r.how, Use::Call | Use::Construct | Use::Perform)
            && matches!(kind, Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC | Kind::Struct | Kind::Variant | Kind::Effect);
        let def = &index.defs[owner];
        *found.entry((r.file, name, format!("{}::{}", index.files[def.file].rel, def.name))).or_default() |= comparable;
    }
    let effects: BTreeSet<String> = (index.defs.iter())
        .filter(|d| d.kind == Kind::Effect)
        .map(|d| format!("{}::{}", index.files[d.file].rel, d.name))
        .collect();
    let (mut checked, mut missing, mut through_macros) = (0usize, Vec::new(), 0usize);
    let (mut claimed, mut extra) = (0usize, Vec::new());
    for m in &modules {
        let rel = rel_mod_path(&m.mod_path, &index.root);
        let Some(file) = index.file_at(Path::new(&m.mod_path)) else { continue };
        let bodies = (m.fns.iter().filter(|f| f.derived_for.is_none()).map(|f| (f.name.as_str(), &f.body)))
            .chain(m.exports_c.iter().map(|f| (f.name.as_str(), &f.body)))
            .chain(m.consts.iter().map(|c| (c.name.as_str(), &c.init)))
            .chain(m.actors.iter().flat_map(|a| a.handlers.iter().map(|h| (h.msg_name.as_str(), &h.body))))
            .chain(m.tests.iter().map(|t| (t.name.as_str(), &t.body)));
        let mut kernel: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for (name, body) in bodies {
            let mut signals = ExprSignals::default();
            walk_expr_signals(body, &rel, &index.root, &mut signals);
            kernel.entry(name).or_default().extend(signals.calls);
        }
        for (name, callees) in &kernel {
            for callee in callees {
                checked += 1;
                let short = callee.rsplit_once("::").map_or(callee.as_str(), |(_, n)| n);
                // The elaborator finds effects that are not imported by name, and has two of its own.
                let effect = || {
                    matches!(short, "Suspend" | "SuspendWait")
                        || found.range((file, *name, String::new())..).take_while(|((f, n, _), _)| (*f, *n) == (file, *name))
                            .any(|((_, _, c), _)| c.ends_with(&format!("::{short}")) && effects.contains(c))
                };
                if found.contains_key(&(file, *name, callee.clone())) || effect() {
                    continue;
                }
                if has_macro.contains(&(file, *name)) || !index.in_file[file].iter().any(|d| index.defs[*d].name == *name && index.defs[*d].kind != Kind::Generated) {
                    through_macros += 1;
                } else {
                    missing.push(format!("{rel}: {name} -> {callee}"));
                }
            }
        }
        for ((_, name, callee), comparable) in found.range((file, "", String::new())..(file + 1, "", String::new())) {
            let Some(callees) = kernel.get(name) else { continue };
            if *comparable && !has_macro.contains(&(file, *name)) {
                claimed += 1;
                let short = callee.rsplit_once("::").map_or(callee.as_str(), |(_, n)| n);
                let by_name = effects.contains(callee) && callees.contains(&format!("{rel}::{short}"));
                if !callees.contains(callee) && !by_name {
                    extra.push(format!("{rel}: {name} -> {callee}"));
                }
            }
        }
    }
    out!("{} modules compared with the kernel's parsed program", modules.len());
    out!("  {checked} uses in the kernel: {} missing from the index, {through_macros} written by a macro", missing.len());
    out!("  {claimed} uses in the index: {} not in the kernel", extra.len());
    for (label, list) in [("missing", &missing), ("not in kernel", &extra)] {
        for line in list.iter().take(40) {
            out!("  {label}: {line}");
        }
    }
    if missing.is_empty() && extra.is_empty() {
        Ok(())
    } else {
        Err(format!("the index and the kernel disagree on {} uses", missing.len() + extra.len()))
    }
}
