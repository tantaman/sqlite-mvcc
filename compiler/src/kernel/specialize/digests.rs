//! Hashes of everything specialization can read about a program, by where it is mentioned.
//!
//! Code reaches a declaration only by name, so a body's digest covers what the body says and,
//! through every name in it, the declarations that name may stand for: their own text and all
//! they mention in turn. Of a function that is called, that is only the signature. A view is
//! inlined where it is used, so its body counts as well.
//!
//! Whether code is right does not depend on where it stands or what it calls its captures. The
//! functions made of it do, so a run that is to return them needs `placed` digests, which cover
//! that as well.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use super::graph::Request;
use crate::kernel::ast::*;
use crate::kernel::codec::{Codec, Writer};
use crate::kernel::name::Name;
use crate::kernel::saved_module::{digest, DeclFacts, DeclKind, Digest, SavedModule};

struct Node<'a> {
    kind: DeclKind,
    module: Name,
    name: Name,
    facts: &'a DeclFacts,
    /// Used in place of the digest in `facts`, if set.
    placed: Option<Digest>,
    /// Of a function: the `#:call` effects its callers must pass handlers for.
    call_effects: Vec<KRef>,
}

/// Disambiguates units in the same module across separate namespaces (functions, exports,
/// actor handlers, tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum UnitKey {
    Fn(KRef),
    Export(KRef),
    Handler(KRef, usize),
    Test(KRef),
}

pub(super) struct Digests<'a> {
    placed: bool,
    nodes: Vec<Node<'a>>,
    /// Declarations of any kind, in program order.
    by_name: HashMap<Name, Vec<usize>>,
    done: Vec<Option<Digest>>,
    mentions: RefCell<HashMap<KRef, Digest>>,
    /// C exports, functions, tests and, by their number, actor handlers.
    units: HashMap<UnitKey, Digest>,
}

impl<'a> Digests<'a> {
    /// `call_effects` are those each function performs or passes on.
    pub fn new(
        modules: &[&'a SavedModule],
        placed: bool,
        call_effects: impl Fn(&KRef) -> Vec<KRef>,
    ) -> Self {
        let mut nodes = Vec::new();
        for m in modules {
            let views: Vec<bool> = m
                .decls()
                .fns
                .iter()
                .map(|f| f.view_sig().is_some())
                .collect();
            let mut fns = 0;
            for (kind, name, facts) in m.facts() {
                let target = KRef::qualified(&m.decls().mod_path, name);
                let mut node = Node {
                    kind,
                    module: Name::new(&m.decls().mod_path),
                    name: target.name,
                    facts,
                    placed: None,
                    call_effects: Vec::new(),
                };
                if kind == DeclKind::Fn {
                    if views[fns] {
                        node.facts = m.body_facts(fns);
                        node.placed = placed.then(|| *m.placed_digest(fns));
                    }
                    fns += 1;
                }
                if matches!(kind, DeclKind::Fn | DeclKind::ExportC) {
                    node.call_effects = call_effects(&target);
                }
                nodes.push(node);
            }
        }
        let mut by_name: HashMap<Name, Vec<usize>> = HashMap::new();
        for (i, node) in nodes.iter().enumerate() {
            by_name.entry(node.name).or_default().push(i);
        }
        let mut digests = Self {
            placed,
            done: vec![None; nodes.len()],
            nodes,
            by_name,
            mentions: RefCell::default(),
            units: HashMap::new(),
        };
        digests.finish_nodes();
        for m in modules {
            let decls = m.decls();
            let named = |name: &str| KRef::qualified(&decls.mod_path, name);
            let fns = decls.fns.iter().map(|f| UnitKey::Fn(named(&f.name)));
            let exports = decls.exports_c.iter().map(|ex| UnitKey::Export(named(&ex.name)));
            let handlers = decls
                .actors
                .iter()
                .flat_map(|a| (0..a.handlers.len()).map(|i| UnitKey::Handler(named(&a.name), i)));
            let tests = decls.tests.iter().map(|t| UnitKey::Test(named(&t.unit_name())));
            let units = fns.chain(exports).chain(handlers).chain(tests);
            for (body, unit) in units.enumerate() {
                let facts = m.body_facts(body);
                let own = if placed {
                    m.placed_digest(body)
                } else {
                    &facts.digest
                };
                let digest = digests.with_mentions(own.to_vec(), &facts.refs);
                digests.units.insert(unit, digest);
            }
        }
        digests
    }

    /// Every declaration a name may stand for. A qualified name means the one in its module,
    /// but a kind of declaration that has none there is looked up by the bare name.
    fn targets(&self, r: &KRef) -> Vec<usize> {
        let mut found = self.by_name.get(&r.name).cloned().unwrap_or_default();
        if let Some(module) = r.mod_path {
            let exact: Vec<DeclKind> = found
                .iter()
                .map(|&i| &self.nodes[i])
                .filter(|n| n.module == module)
                .map(|n| n.kind)
                .collect();
            found.retain(|&i| {
                self.nodes[i].module == module || !exact.contains(&self.nodes[i].kind)
            });
        }
        found
    }

    /// Tarjan's algorithm: declarations that mention each other get their digests together.
    fn finish_nodes(&mut self) {
        struct Search {
            targets: HashMap<KRef, Rc<[usize]>>,
            /// When each node was first seen, from 1.
            order: Vec<usize>,
            seen: usize,
            stack: Vec<usize>,
        }
        fn visit(d: &mut Digests, s: &mut Search, i: usize) -> usize {
            s.seen += 1;
            s.order[i] = s.seen;
            let mut lowest = s.seen;
            let depth = s.stack.len();
            s.stack.push(i);
            for r in &d.nodes[i].facts.refs {
                let targets = match s.targets.get(r) {
                    Some(known) => known.clone(),
                    None => {
                        let new: Rc<[usize]> = d.targets(r).into();
                        s.targets.insert(*r, new.clone());
                        new
                    }
                };
                for &t in targets.iter() {
                    if s.order[t] == 0 {
                        lowest = lowest.min(visit(d, s, t));
                    } else if d.done[t].is_none() {
                        lowest = lowest.min(s.order[t]);
                    }
                }
            }
            if lowest == s.order[i] {
                let group = s.stack.split_off(depth);
                d.finish_group(&group, &s.targets);
            }
            lowest
        }
        let mut search = Search {
            targets: HashMap::new(),
            order: vec![0; self.nodes.len()],
            seen: 0,
            stack: Vec::new(),
        };
        for i in 0..self.nodes.len() {
            if search.order[i] == 0 {
                visit(self, &mut search, i);
            }
        }
    }

    fn finish_group(&mut self, group: &[usize], targets: &HashMap<KRef, Rc<[usize]>>) {
        let inner: Vec<Digest> = group
            .iter()
            .map(|&i| {
                let node = &self.nodes[i];
                let mut text = node.placed.unwrap_or(node.facts.digest).to_vec();
                for eff in &node.call_effects {
                    text.extend(self.name_digest(eff));
                }
                for r in &node.facts.refs {
                    if targets[r].iter().all(|&t| self.done[t].is_some()) {
                        text.extend(self.mention(r));
                        continue;
                    }
                    for &t in targets[r].iter() {
                        // Those of the group itself all go into the final digests below.
                        self.put_target(t, &self.done[t].unwrap_or_default(), &mut text);
                    }
                }
                digest(&text)
            })
            .collect();
        let mut all = inner.clone();
        all.sort_unstable();
        let all = digest(&all.concat());
        for (&i, inner) in group.iter().zip(inner) {
            self.done[i] = Some(digest(&[inner, all].concat()));
        }
    }

    fn name_digest(&self, r: &KRef) -> Digest {
        let mut w = Writer::for_hash();
        r.put(&mut w);
        digest(&w.out)
    }

    fn put_target(&self, i: usize, done: &Digest, text: &mut Vec<u8>) {
        let node = &self.nodes[i];
        text.push(node.kind as u8);
        text.extend(node.module.len().to_le_bytes());
        text.extend(node.module.as_bytes());
        text.extend(done);
    }

    /// Covers every declaration the name may stand for.
    fn mention(&self, r: &KRef) -> Digest {
        if let Some(&known) = self.mentions.borrow().get(r) {
            return known;
        }
        let mut text = Vec::new();
        for i in self.targets(r) {
            let done = self.done[i].expect("mentioned declarations are finished first");
            self.put_target(i, &done, &mut text);
        }
        let mention = digest(&text);
        self.mentions.borrow_mut().insert(*r, mention);
        mention
    }

    fn with_mentions(&self, mut text: Vec<u8>, refs: &[KRef]) -> Digest {
        for r in refs {
            text.extend(self.mention(r));
        }
        digest(&text)
    }

    /// Of a C export, a test, or an actor handler.
    pub fn entry(&self, key: UnitKey) -> Digest {
        self.units[&key]
    }

    /// Of one instance of a function (or an imported C export called as a function).
    pub fn instance(&self, request: &Request) -> Digest {
        let body = self
            .units
            .get(&UnitKey::Export(request.target))
            .or_else(|| self.units.get(&UnitKey::Fn(request.target)))
            .copied()
            .expect("instance target must exist in Digests::units");
        if request.type_args.is_empty() && request.captures().next().is_none() {
            return body;
        }
        let mut w = Writer::for_hash();
        request.type_args.put(&mut w);
        for p in request.captures() {
            if self.placed {
                p.name.put(&mut w);
            }
            p.mode.put(&mut w);
            p.ty.put(&mut w);
        }
        let refs: BTreeSet<KRef> = w.refs.into_iter().collect();
        let refs: Vec<KRef> = refs.into_iter().collect();
        self.with_mentions([&body[..], &digest(&w.out)].concat(), &refs)
    }
}
