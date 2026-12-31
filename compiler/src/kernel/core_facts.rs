//! What the rest of a program needs to know about the body of a Core function.
//!
//! Attributes that depend on the whole program, the division into units, and the declarations of
//! a unit are all worked out from these facts, so that a build can keep them for a function that
//! did not change and leave out its body.

use std::collections::HashSet;

use crate::kernel::codec::{codec_struct, Codec, Writer};
use crate::kernel::core_attrs::{CaptureSummary, MemorySummary};
use crate::kernel::core_ir::*;
use crate::kernel::name::Name;
use crate::kernel::saved_module::{short, Digest};
use crate::parallel::in_parallel;
use crate::sha256::Sha256;

/// A constant or variable in static memory. Equal ids mean the same one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageId {
    pub name: Option<String>,
    /// Of its scope, name, contents and alignment.
    pub digest: Digest,
}

impl StorageId {
    pub fn new(scope: &CoreStorageScope, name: Option<&str>, bytes: &[u8], align: usize) -> Self {
        let mut hash = Sha256::new();
        hash.update(&[match scope {
            CoreStorageScope::Static => 0u8,
            CoreStorageScope::ThreadLocal => 1u8,
            CoreStorageScope::Global => 2u8,
        }]);
        hash.update(&[u8::from(name.is_some())]);
        hash.update(name.unwrap_or("").as_bytes());
        hash.update(&[0xff]);
        hash.update(bytes);
        hash.update(&(align.max(1) as u64).to_le_bytes());
        Self { name: name.map(str::to_string), digest: short(hash) }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BodyFacts {
    /// The functions it calls directly.
    pub calls: Vec<Name>,
    /// The dispatch tables it calls through.
    pub tables: Vec<Name>,
    /// The C functions it calls.
    pub c_calls: Vec<Name>,
    /// Functions, in C or not, whose address it takes.
    pub fn_ptrs: Vec<Name>,
    /// The storage it uses that has to be the same everywhere in the program.
    pub storage: Vec<StorageId>,
    /// How many expressions it has.
    pub size: usize,
    pub memory: MemorySummary,
    pub captures: CaptureSummary,
}

codec_struct! {
    StorageId { name, digest }
    BodyFacts { calls, tables, c_calls, fn_ptrs, storage, size, memory, captures }
}

impl BodyFacts {
    /// `imports` are the C functions that the program declares.
    pub fn of(f: &CoreFn, imports: &Imports) -> Self {
        let mut facts = Self::default();
        let mut storage = HashSet::new();
        walk_core_expr(&f.body, &mut |e| {
            facts.size += 1;
            match e {
                CoreExpr::Call { fn_name, .. } => facts.calls.push(Name::new(fn_name)),
                CoreExpr::Dispatch { table, .. } => facts.tables.push(Name::new(table)),
                CoreExpr::CallC { fn_name, .. } => facts.c_calls.push(Name::new(fn_name)),
                CoreExpr::Atom(CoreAtom::FnPtr(name)) => facts.fn_ptrs.push(Name::new(name)),
                CoreExpr::Storage { scope, name, bytes, align, .. } => {
                    // Copies of a constant without a name do no harm.
                    if name.is_some() || !matches!(scope, CoreStorageScope::Static) {
                        storage.insert(StorageId::new(scope, name.as_deref(), bytes, *align));
                    }
                }
                _ => {}
            }
        });
        for names in
            [&mut facts.calls, &mut facts.tables, &mut facts.c_calls, &mut facts.fn_ptrs]
        {
            names.sort_unstable();
            names.dedup();
        }
        facts.storage = storage.into_iter().collect();
        facts
            .storage
            .sort_unstable_by(|a, b| a.digest.cmp(&b.digest).then_with(|| a.name.cmp(&b.name)));
        facts.memory = MemorySummary::of(f, imports);
        facts.captures = CaptureSummary::of(f);
        facts
    }

    /// Of every function of `prog`, in order.
    pub fn of_program(prog: &CoreProg) -> Vec<Self> {
        let imports = imports_by_name(prog);
        in_parallel(&prog.fns, |f| Self::of(f, &imports))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_id_distinguishes_none_and_empty_name() {
        let a = StorageId::new(&CoreStorageScope::Global, None, b"abc", 8);
        let b = StorageId::new(&CoreStorageScope::Global, Some(""), b"abc", 8);
        assert_ne!(a.digest, b.digest);
        assert_ne!(a, b);
    }
}
