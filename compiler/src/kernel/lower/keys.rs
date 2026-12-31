//! Whether a function would be lowered to the same thing as in an earlier build.
//!
//! What a function is lowered to depends on its text, on the declarations that text mentions,
//! and on what lowering asks along the way about other functions. A key covers all three: the
//! questions are recorded, and a key has the answers of the program at hand. If it equals the
//! key of the earlier build, lowering the function again would ask the same questions, get the
//! same answers, and end in the same result.

use std::sync::OnceLock;

use super::program::{Program, Requests, SourceFacts};
use super::*;
use crate::kernel::codec::{codec_struct, Codec, Writer};
use crate::kernel::name::Name;
use crate::kernel::saved_module::{digest, short, Digest};
use crate::sha256::Sha256;

/// Everything declared under one name.
struct Declared {
    own: Digest,
    mentions: Vec<Name>,
    /// Also covers what the declarations mention, and so on.
    all: OnceLock<Digest>,
}

/// What the text of a function says to its callers.
#[derive(Debug, Default)]
pub(super) struct Header {
    own: Digest,
    mentions: Vec<Name>,
}

codec_struct! {
    Header { own, mentions }
}

impl Header {
    pub fn of(f: &SpecFn) -> Self {
        let (own, mentions) = text_of(|w| {
            f.is_export.put(w);
            f.params.put(w);
            f.ret_ty.put(w);
            f.abort_effects.put(w);
            f.attrs.target.put(w);
        });
        Self { own, mentions }
    }
}

pub(super) struct Keys<'a> {
    program: &'a Program<'a>,
    /// Of what applies to every function.
    common: Digest,
    declared: HashMap<Name, Declared>,
    /// What callers can learn about each function.
    callees: HashMap<Name, Digest>,
}

/// Hashes text about a program as it is, wherever it stands.
fn text_of(put: impl FnOnce(&mut Writer)) -> (Digest, Vec<Name>) {
    let mut w = Writer::for_hash();
    put(&mut w);
    (digest(&w.out), names(&w.refs))
}

pub(super) fn names(refs: &[KRef]) -> Vec<Name> {
    let mut names: Vec<Name> = refs.iter().map(|r| r.name).collect();
    names.sort_unstable();
    names.dedup();
    names
}

impl<'a> Keys<'a> {
    /// `facts` are of the functions of the program, in order.
    pub fn new(program: &'a Program<'a>, facts: &[SourceFacts]) -> Self {
        let spec = program.spec;
        // A reference may name a declaration of another module, so they are found by bare name.
        type Decl = (u8, Option<Name>, (Digest, Vec<Name>));
        let mut decls: HashMap<Name, Vec<Decl>> = HashMap::new();
        let mut add = |kind: u8, r: KRef, text| {
            decls.entry(r.name).or_default().push((kind, r.mod_path, text));
        };
        spec.structs.iter().for_each(|(r, d)| add(0, *r, text_of(|w| d.put(w))));
        spec.unions.iter().for_each(|(r, d)| add(1, *r, text_of(|w| d.put(w))));
        spec.effects.iter().for_each(|(r, d)| add(2, *r, text_of(|w| d.put(w))));
        spec.consts.iter().for_each(|(r, d)| add(3, *r, text_of(|w| d.put(w))));
        spec.globals.iter().for_each(|(r, d)| add(4, *r, text_of(|w| d.put(w))));
        program.abort_id_map.iter().for_each(|(r, id)| add(5, *r, text_of(|w| w.uint(*id as u64))));
        let bare = |name: &str| KRef { mod_path: None, name: Name::new(name) };
        for table in &spec.dispatch_tables {
            add(6, bare(&table.name), text_of(|w| table.put(w)));
        }
        for import in &spec.imports_c {
            add(7, bare(&import.name), text_of(|w| import.put(w)));
            add(8, bare(&import.c_name), text_of(|w| import.put(w)));
        }
        let declared = decls.into_iter().map(|(name, mut decls)| {
            decls.sort_unstable_by_key(|(kind, module, _)| (*kind, *module));
            let mut text = name.as_bytes().to_vec();
            let mut mentions = Vec::new();
            for (kind, module, (own, names)) in decls {
                let module = module.map_or("", |m| m.as_str());
                text.push(kind);
                text.extend(module.len().to_le_bytes());
                text.extend(module.as_bytes());
                text.extend(own);
                mentions.extend(names);
            }
            (name, Declared { own: digest(&text), mentions, all: OnceLock::new() })
        });

        let mut packed: Vec<Digest> =
            program.packed_inner_types.iter().map(|ty| text_of(|w| ty.put(w)).0).collect();
        packed.sort_unstable();
        let mut keys = Self {
            program,
            common: digest(&packed.concat()),
            declared: declared.collect(),
            callees: HashMap::new(),
        };
        let headers: Vec<(Name, &Header)> =
            program.fns.names().iter().copied().zip(facts.iter().map(|f| &f.header)).collect();
        let callees = in_parallel(&headers, |(name, header)| (*name, keys.callee(name, header)));
        keys.callees = callees.into_iter().collect();
        keys
    }

    /// Of everything `name` may stand for, and all that mentions in turn. Functions do not count.
    fn declared(&self, name: Name) -> Digest {
        let Some(root) = self.declared.get(&name) else {
            return Digest::default();
        };
        *root.all.get_or_init(|| {
            let mut found: HashMap<Name, Digest> = HashMap::from([(name, root.own)]);
            let mut open: Vec<&Declared> = vec![root];
            while let Some(decl) = open.pop() {
                for mention in &decl.mentions {
                    if let Some(next) = self.declared.get(mention) {
                        if found.insert(*mention, next.own).is_none() {
                            open.push(next);
                        }
                    }
                }
            }
            let mut found: Vec<Digest> = found.into_values().collect();
            found.sort_unstable();
            digest(&[root.own.to_vec(), found.concat()].concat())
        })
    }

    fn callee(&self, name: &str, header: &Header) -> Digest {
        let (_, _, reach) = self.program.fns.find(name).expect("a function of the program");
        let mut hash = Sha256::new();
        hash.update(&header.own);
        hash.update(&[u8::from(reach.may_be_unsafe)]);
        header.mentions.iter().for_each(|name| hash.update(&self.declared(*name)));
        short(hash)
    }

    /// Of a function called `name` with this text, given what was asked while it was lowered.
    pub fn of(&self, name: &str, source: &Digest, facts: &SourceFacts, asked: &Requests) -> Digest {
        let program = self.program;
        let mut hash = Sha256::new();
        hash.update(&self.common);
        hash.update(source);
        if let Some((name, _, reach)) = program.fns.find(name) {
            let is_address_taken = program.fns.is_address_taken(name);
            hash.update(&[u8::from(reach.may_write_refs), u8::from(is_address_taken)]);
        }
        hash.update(&facts.mentions.len().to_le_bytes());
        for name in &facts.mentions {
            hash.update(&self.declared(*name));
        }
        hash.update(&asked.runtime.len().to_le_bytes());
        for name in &asked.runtime {
            hash.update(&self.declared(*name));
        }
        hash.update(&asked.functions.len().to_le_bytes());
        for callee in &asked.functions {
            hash.update(&self.callees.get(callee).copied().unwrap_or_default());
        }
        hash.update(&asked.drops.len().to_le_bytes());
        for instance in &asked.drops {
            let drop_fn = program.spec.drop_fns.get(instance).map_or("", |name| name.as_str());
            hash.update(&drop_fn.len().to_le_bytes());
            hash.update(drop_fn.as_bytes());
        }
        short(hash)
    }
}
