//! Finds the definitions a name on the command line means.

use crate::explore::index::{DefId, Index, Kind};
use crate::explore::walk::member;
use crate::explore::workspace::Workspace;

/// Accepts `name`, `Struct.field`, `package::name`, `file.rkt:name`, `file.rkt#name` and
/// `file.rkt:LINE`. A file may be given by the end of its path. Definitions outside tests come
/// first.
pub fn find(index: &Index, text: &str) -> Vec<DefId> {
    let (package, text) = match text.split_once("::") {
        Some((p, rest)) if !p.is_empty() && !rest.is_empty() => (Some(p), rest),
        _ => (None, text),
    };
    let (path, name) = match text.find(".rkt:").or_else(|| text.find(".rkt#")) {
        Some(at) => (Some(&text[..at + 4]), &text[at + 5..]),
        None => (None, text),
    };
    let here = |id: &DefId| {
        let f = index.def_file(*id);
        package.is_none_or(|p| f.package.as_deref() == Some(p)) && path.is_none_or(|p| path_matches(&f.rel, p))
    };
    if let (Some(_), Ok(line)) = (path, name.parse::<usize>()) {
        let covers = |id: &DefId| {
            let (f, def) = (index.def_file(*id), &index.defs[*id]);
            def.kind != Kind::Generated && (f.line(def.from)..=f.line(def.to)).contains(&line)
        };
        // The innermost definition: a field rather than its struct.
        let at_line = (0..index.defs.len()).filter(|id| here(id) && covers(id));
        return at_line.min_by_key(|id| index.defs[*id].to - index.defs[*id].from).into_iter().collect();
    }
    let mut found: Vec<DefId> = index.named(name).iter().copied().filter(here).collect();
    if let (true, Some((owner, name))) = (found.is_empty(), name.rsplit_once('.')) {
        let owners = index.named(owner).iter().copied().filter(here);
        found = owners.filter_map(|id| Some(member(index, id, &[], name)?.0)).collect();
    }
    found.sort_by_key(|id| (index.def_file(*id).is_test, index.defs[*id].kind == Kind::Field, *id));
    found
}

/// Whether `rel` is `path`, or ends with it at a directory boundary.
pub fn path_matches(rel: &str, path: &str) -> bool {
    let path = path.trim_start_matches("./");
    rel.strip_suffix(path).is_some_and(|before| before.is_empty() || before.ends_with('/'))
}

/// Names close to one that was not found.
pub fn suggestions(ws: &Workspace, text: &str) -> Vec<String> {
    let name = text.rsplit(['.', ':', '#']).next().unwrap_or(text);
    let limit = (name.chars().count() / 4).clamp(1, 3);
    let mut near: Vec<(usize, &str)> = Vec::new();
    for def in ws.index.defs.iter().filter(|d| d.parent.is_none()) {
        let distance = if name.len() > 2 && def.name.contains(name) { 0 } else { edits(name, def.name, limit) };
        if distance <= limit {
            near.push((distance * 100 + def.name.len().abs_diff(name.len()), def.name));
        }
    }
    near.sort();
    near.dedup();
    near.into_iter().take(8).map(|(_, n)| n.to_string()).collect()
}

/// Single-character edits between two words, or anything above `limit` once it must exceed it.
fn edits(a: &str, b: &str, limit: usize) -> usize {
    if a.len().abs_diff(b.len()) > limit {
        return limit + 1;
    }
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let change = diagonal + (x != *y) as usize;
            diagonal = row[j + 1];
            row[j + 1] = change.min(row[j] + 1).min(diagonal + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_edits_up_to_the_limit() {
        assert_eq!(edits("bytes-eq", "bytes-eq?", 2), 1);
        assert_eq!(edits("kitten", "sitting", 3), 3);
        assert!(edits("short", "much-longer", 2) > 2);
    }

    #[test]
    fn a_path_matches_at_directory_boundaries() {
        assert!(path_matches("sqlite/storage/btree.rkt", "btree.rkt"));
        assert!(path_matches("sqlite/storage/btree.rkt", "./sqlite/storage/btree.rkt"));
        assert!(!path_matches("sqlite/storage/kbtree.rkt", "btree.rkt"));
    }
}
