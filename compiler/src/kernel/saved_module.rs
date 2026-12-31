//! Checked modules on disk, in the form specialization reads them.
//!
//! Specializing a program after an edit needs the declarations of every module but the bodies
//! of only a few functions. So the declarations are kept together in one file, and the bodies
//! in another, from which each is decoded when it is first asked for.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::cache::write_file_atomic;
use crate::kernel::ast::*;
use crate::kernel::codec::{codec_struct, encode, read_file, write_file, Codec, Reader, Writer};
use crate::kernel::decls::{actor_signature, export_c_signature, fn_signature, test_signature};
use crate::kernel::specialize::CallSites;
use crate::sha256::Sha256;

/// Half of a SHA-256 hash.
pub type Digest = [u8; 16];

pub fn digest(bytes: &[u8]) -> Digest {
    let mut hash = Sha256::new();
    hash.update(bytes);
    short(hash)
}

/// What is used of a hash of several pieces.
pub fn short(hash: Sha256) -> Digest {
    hash.finalize()[..16].try_into().expect("a hash is longer than 16 bytes")
}

/// The kinds of declaration, each with names of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeclKind {
    Struct,
    Union,
    Effect,
    Const,
    Global,
    DispatchTable,
    ImportC,
    Fn,
    ExportC,
    Actor,
}

/// What a declaration says, wherever it stands in its file, and every name it mentions.
#[derive(Clone, Debug)]
pub struct DeclFacts {
    pub digest: Digest,
    pub refs: Vec<KRef>,
}

codec_struct! { DeclFacts { digest, refs } }

impl DeclFacts {
    fn of(put: impl FnOnce(&mut Writer)) -> Self {
        let mut w = Writer::for_hash();
        put(&mut w);
        let mut seen = HashSet::new();
        w.refs.retain(|r| seen.insert(*r));
        Self {
            digest: digest(&w.out),
            refs: w.refs,
        }
    }
}

/// A function, C export, actor handler or test.
struct SavedBody {
    /// Of the whole function, with its body and the obligations left to specialization.
    facts: DeclFacts,
    /// Like the digest in `facts`, but also covers where in the file everything stands.
    placed: Digest,
    sites: CallSites,
    start: usize,
    end: usize,
}

codec_struct! { SavedBody { facts, placed, sites, start, end } }

struct Contents {
    /// Without bodies.
    decls: ModuleArtifact,
    /// In the order of `decl_names`. Those of functions leave out their bodies.
    facts: Vec<DeclFacts>,
    /// Functions, then C exports, then the handlers of each actor, then tests.
    bodies: Vec<SavedBody>,
    text_digest: Digest,
}

codec_struct! { Contents { decls, facts, bodies, text_digest } }

pub struct SavedModule {
    contents: Contents,
    text: OnceCell<Option<Vec<u8>>>,
    text_file: PathBuf,
    decoded: Vec<OnceCell<Option<Expr>>>,
}

impl SavedModule {
    pub fn new(art: &ModuleArtifact) -> Self {
        let mut left: HashMap<&str, Vec<&Obligation>> = HashMap::new();
        for o in &art.deferred_obls {
            left.entry(&o.fn_name).or_default().push(o);
        }
        let mut text = Vec::new();
        let mut bodies = Vec::new();
        let mut save = |name: &str, body: &Expr, put: &dyn Fn(&mut Writer)| {
            let start = text.len();
            text.extend(encode(body));
            let put = |w: &mut Writer| {
                put(w);
                left.get(name).into_iter().flatten().for_each(|o| o.put(w));
            };
            let mut placed = Writer::default();
            put(&mut placed);
            bodies.push(SavedBody {
                facts: DeclFacts::of(put),
                placed: digest(&placed.out),
                sites: CallSites::of(body),
                start,
                end: text.len(),
            });
        };
        for f in &art.fns {
            save(&f.name, &f.body, &|w| f.put(w));
        }
        for ex in &art.exports_c {
            save(&ex.name, &ex.body, &|w| ex.put(w));
        }
        for actor in &art.actors {
            let signature = actor_signature(actor);
            for h in &actor.handlers {
                save(&format!("{}.{}", actor.name, h.msg_name), &h.body, &|w| {
                    signature.put(w);
                    h.put(w);
                });
            }
        }
        for t in &art.tests {
            save(&t.unit_name(), &t.body, &|w| t.put(w));
        }
        let decls = ModuleArtifact {
            fns: art.fns.iter().map(fn_signature).collect(),
            exports_c: art.exports_c.iter().map(export_c_signature).collect(),
            actors: art.actors.iter().map(actor_signature).collect(),
            tests: art.tests.iter().map(test_signature).collect(),
            checked_obls: Vec::new(),
            ..art.clone()
        };
        let mut facts = Vec::new();
        macro_rules! add_facts {
            ($($decls:ident),*) => {
                $(facts.extend(decls.$decls.iter().map(|d| DeclFacts::of(|w| d.put(w))));)*
            };
        }
        add_facts!(structs, unions, effects);
        for d in &decls.consts {
            let key = format!("const:{}", d.name);
            facts.push(DeclFacts::of(|w| {
                d.put(w);
                left.get(key.as_str()).into_iter().flatten().for_each(|o| o.put(w));
            }));
        }
        for d in &decls.globals {
            let key = format!("global:{}", d.name);
            facts.push(DeclFacts::of(|w| {
                d.put(w);
                left.get(key.as_str()).into_iter().flatten().for_each(|o| o.put(w));
            }));
        }
        add_facts!(
            dispatch_tables,
            imports_c,
            fns,
            exports_c,
            actors
        );
        let contents = Contents {
            decls,
            facts,
            bodies,
            text_digest: digest(&text),
        };
        Self::with_text(contents, OnceCell::from(Some(text)), PathBuf::new())
    }

    fn with_text(contents: Contents, text: OnceCell<Option<Vec<u8>>>, text_file: PathBuf) -> Self {
        let decoded = contents.bodies.iter().map(|_| OnceCell::new()).collect();
        Self {
            contents,
            text,
            text_file,
            decoded,
        }
    }

    pub fn write(&self, decls_file: &Path, bodies_file: &Path) {
        if let Some(Some(text)) = self.text.get() {
            write_file_atomic(bodies_file, text);
            write_file(decls_file, &self.contents);
        }
    }

    pub fn read(decls_file: &Path, bodies_file: &Path) -> Option<Self> {
        let contents: Contents = read_file(decls_file)?;
        let complete = contents.facts.len() == decl_names(&contents.decls).count()
            && contents.bodies.len() == body_count(&contents.decls);
        complete.then(|| Self::with_text(contents, OnceCell::new(), bodies_file.to_path_buf()))
    }

    pub fn decls(&self) -> &ModuleArtifact {
        &self.contents.decls
    }

    pub fn facts(&self) -> impl Iterator<Item = (DeclKind, &str, &DeclFacts)> {
        decl_names(self.decls())
            .zip(&self.contents.facts)
            .map(|((kind, name), facts)| (kind, name, facts))
    }

    /// Of a whole function, by its index as in `body`.
    pub fn body_facts(&self, i: usize) -> &DeclFacts {
        &self.contents.bodies[i].facts
    }

    /// Changes with anything in the function, even if it only moves.
    pub fn placed_digest(&self, i: usize) -> &Digest {
        &self.contents.bodies[i].placed
    }

    pub fn call_sites(&self, i: usize) -> &CallSites {
        &self.contents.bodies[i].sites
    }

    /// The body of a function, C export, actor handler or test, counted in that order.
    pub fn body(&self, i: usize) -> Result<&Expr, String> {
        let decode = || {
            let SavedBody { start, end, .. } = self.contents.bodies[i];
            Expr::get(&mut Reader::new(self.text()?.get(start..end)?))
        };
        self.decoded[i].get_or_init(decode).as_ref().ok_or_else(|| {
            format!(
                "saved bodies of {} are missing or damaged",
                self.decls().mod_path
            )
        })
    }

    /// All bodies. None if they are missing or damaged.
    pub fn text(&self) -> Option<&[u8]> {
        let read = || {
            let text = std::fs::read(&self.text_file).ok()?;
            (digest(&text) == self.contents.text_digest).then_some(text)
        };
        self.text.get_or_init(read).as_deref()
    }
}

fn decl_names(m: &ModuleArtifact) -> impl Iterator<Item = (DeclKind, &str)> {
    macro_rules! names {
        ($first:expr => $first_kind:ident $(, $decls:expr => $kind:ident)*) => {
            $first.iter().map(|d| (DeclKind::$first_kind, d.name.as_str()))
                $(.chain($decls.iter().map(|d| (DeclKind::$kind, d.name.as_str()))))*
        };
    }
    names!(
        m.structs => Struct, m.unions => Union, m.effects => Effect, m.consts => Const,
        m.globals => Global, m.dispatch_tables => DispatchTable, m.imports_c => ImportC,
        m.fns => Fn, m.exports_c => ExportC, m.actors => Actor
    )
}

/// The number of a module's first test, as in `SavedModule::body`.
pub fn first_test_body(m: &ModuleArtifact) -> usize {
    m.fns.len() + m.exports_c.len() + m.actors.iter().map(|a| a.handlers.len()).sum::<usize>()
}

fn body_count(m: &ModuleArtifact) -> usize {
    first_test_body(m) + m.tests.len()
}
