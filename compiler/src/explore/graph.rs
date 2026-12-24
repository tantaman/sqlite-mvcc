//! The package graph: what each package declares it depends on, and what it really uses.

use std::collections::{BTreeMap, BTreeSet};

use crate::explore::describe::{clip, count, some};
use crate::explore::index::{DefId, Kind};
use crate::explore::workspace::Workspace;
use crate::package::{shortest_dep_path, UnsafePolicy};

/// Packages a package can use, itself left out.
pub fn cone(ws: &Workspace, package: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut work = vec![package.to_string()];
    while let Some(at) = work.pop() {
        for dep in ws.index.packages.get(&at).map_or(&[][..], |p| &p.deps) {
            if seen.insert(dep.clone()) {
                work.push(dep.clone());
            }
        }
    }
    seen
}

fn dependents(ws: &Workspace, package: &str) -> Vec<String> {
    let mut out: Vec<String> =
        ws.index.packages.values().filter(|p| p.deps.iter().any(|d| d == package)).map(|p| p.name.clone()).collect();
    out.sort();
    out
}

/// Definitions of `to` that code in `from` uses, with how many uses there are.
fn used(ws: &Workspace, from: &str, to: &str) -> BTreeMap<DefId, usize> {
    let mut out = BTreeMap::new();
    for (f, uses) in ws.index.files.iter().zip(&ws.uses) {
        if f.package.as_deref() != Some(from) || f.is_test {
            continue;
        }
        for r in uses.refs.iter().filter(|r| r.within.is_some() && r.certain) {
            let def = &ws.index.defs[r.def];
            if ws.index.files[def.file].package.as_deref() == Some(to) && def.kind != Kind::Field {
                *out.entry(r.def).or_default() += 1;
            }
        }
    }
    out
}

fn by_use(ws: &Workspace, used: &BTreeMap<DefId, usize>) -> Vec<String> {
    let mut order: Vec<_> = used.iter().collect();
    order.sort_by_key(|(id, n)| (std::cmp::Reverse(**n), **id));
    order.into_iter().map(|(id, _)| ws.index.defs[*id].name.to_string()).collect()
}

fn topo_order(ws: &Workspace) -> Vec<&str> {
    let mut depth: BTreeMap<&str, usize> = BTreeMap::new();
    // Dependencies form no cycle once `metadata --check` passes; the bound covers a broken graph.
    for _ in 0..ws.index.packages.len() {
        for p in ws.index.packages.values() {
            let above = p.deps.iter().map(|d| depth.get(d.as_str()).map_or(1, |n| n + 1)).max().unwrap_or(0);
            depth.insert(&p.name, above.min(ws.index.packages.len()));
        }
    }
    let mut order: Vec<_> = depth.into_iter().collect();
    order.sort_by_key(|(name, d)| (*d, *name));
    order.into_iter().map(|(name, _)| name).collect()
}

fn unsafe_policy_text(policy: &UnsafePolicy) -> String {
    match policy {
        UnsafePolicy::None => "no unsafe code".to_string(),
        UnsafePolicy::Any => "unsafe code allowed".to_string(),
        UnsafePolicy::Allow(files) => format!("unsafe code only in {}", files.iter().cloned().collect::<Vec<_>>().join(", ")),
    }
}

/// Every package on a line, lowest first, with its direct dependencies.
pub fn overview(ws: &Workspace) {
    for name in topo_order(ws) {
        let p = &ws.index.packages[name];
        let modules = ws.index.files.iter().filter(|f| f.package.as_deref() == Some(name) && !f.is_test && f.lang != "bedrock/package").count();
        // A dependency that another one brings along goes without saying.
        let through: BTreeSet<String> = p.deps.iter().flat_map(|d| cone(ws, d)).collect();
        let (implied, own): (Vec<&String>, Vec<&String>) = p.deps.iter().partition(|d| through.contains(*d));
        let own: Vec<&str> = own.into_iter().map(String::as_str).collect();
        let rest = if implied.is_empty() { String::new() } else { format!(" (and {} below those)", implied.len()) };
        out!("{name} ({}) -> {}{rest}", count(modules, "module"), if own.is_empty() { "nothing".to_string() } else { own.join(" ") });
    }
}

/// Packages whose manifest permits unsafe code, lowest first.
pub fn unsafe_packages(ws: &Workspace) {
    let mut any = false;
    for name in topo_order(ws) {
        let p = &ws.index.packages[name];
        if !matches!(p.unsafe_policy, UnsafePolicy::None) {
            any = true;
            out!("{name}  {}", unsafe_policy_text(&p.unsafe_policy));
        }
    }
    if !any {
        out!("no packages allow unsafe code");
    }
}

pub fn package(ws: &Workspace, name: &str) {
    let p = &ws.index.packages[name];
    let kind = format!("{:?}", p.kind).to_lowercase();
    out!("{name}  {kind}; {}", unsafe_policy_text(&p.unsafe_policy));
    if let Some(text) = &p.description {
        out!("  {}", clip(text, 300));
    }
    out!("depends on:");
    for dep in &p.deps {
        let used = used(ws, name, dep);
        out!("  {dep}: {} used: {}", count(used.len(), "definition"), some(&by_use(ws, &used), 6));
    }
    let direct: BTreeSet<String> = p.deps.iter().cloned().collect();
    let through: Vec<String> = cone(ws, name).difference(&direct).cloned().collect();
    if !through.is_empty() {
        out!("  through those: {}", through.join(" "));
    }
    if !p.cone_excludes.is_empty() {
        out!("  must never reach: {}", p.cone_excludes.join(" "));
    }
    let above = dependents(ws, name);
    out!("used by: {}", if above.is_empty() { "no package".to_string() } else { above.join(" ") });
}

/// How `from` reaches `to`, and what it uses there.
pub fn between(ws: &Workspace, from: &str, to: &str) {
    match shortest_dep_path(&ws.index.packages, from, to) {
        Some(path) => out!("{}", path.join(" -> ")),
        None => return out!("{from} does not depend on {to}, directly or through other packages"),
    }
    let used = used(ws, from, to);
    out!("{from} uses {} of {to}: {}", count(used.len(), "definition"), some(&by_use(ws, &used), 30));
}
