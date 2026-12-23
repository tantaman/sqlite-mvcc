//! Persistent scope environments for the checker and specializer passes.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

/// A `String`-keyed environment with O(1) `clone` and O(1) `insert`.
///
/// The passes walk expression trees and extend the scope at almost every binder. With a
/// `HashMap`, each binder copied every variable in scope (names and types included). Here an
/// extended scope is one new node that shares the rest with its parent.
///
/// Lookup walks from the newest binding outward and compares hashes before names, so it is
/// linear in scope depth with a small constant. Shadowed bindings stay reachable from older
/// scopes only.
pub struct ScopeMap<V> {
    head: Option<Rc<Node<V>>>,
}

struct Node<V> {
    hash: u64,
    key: String,
    /// `None` marks a name removed in this scope.
    val: Option<V>,
    parent: Option<Rc<Node<V>>>,
}

fn hash_key(key: &str) -> u64 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

impl<V> Clone for ScopeMap<V> {
    fn clone(&self) -> Self {
        Self {
            head: self.head.clone(),
        }
    }
}

impl<V> Default for ScopeMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> ScopeMap<V> {
    pub fn new() -> Self {
        Self { head: None }
    }

    /// Bind `key` in this scope, shadowing any earlier binding of the same name.
    pub fn insert(&mut self, key: String, val: V) {
        self.push(key, Some(val));
    }

    /// Unbind `key` in this scope, including any outer binding it shadows.
    pub fn remove(&mut self, key: &str) {
        if self.contains_key(key) {
            self.push(key.to_string(), None);
        }
    }

    fn push(&mut self, key: String, val: Option<V>) {
        self.head = Some(Rc::new(Node {
            hash: hash_key(&key),
            key,
            val,
            parent: self.head.take(),
        }));
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        let mut cur = self.head.as_deref();
        if cur.is_none() {
            return None;
        }
        let hash = hash_key(key);
        while let Some(n) = cur {
            if n.hash == hash && n.key == key {
                return n.val.as_ref();
            }
            cur = n.parent.as_deref();
        }
        None
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// The visible bindings, each name once, newest first.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &V)> {
        let mut seen = HashSet::new();
        std::iter::successors(self.head.as_deref(), |n| n.parent.as_deref())
            .filter(move |n| seen.insert(n.key.as_str()))
            .filter_map(|n| Some((n.key.as_str(), n.val.as_ref()?)))
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }
}

impl<V> std::ops::Index<&str> for ScopeMap<V> {
    type Output = V;

    fn index(&self, key: &str) -> &V {
        self.get(key).expect("name is bound in this scope")
    }
}

impl<V> FromIterator<(String, V)> for ScopeMap<V> {
    fn from_iter<I: IntoIterator<Item = (String, V)>>(iter: I) -> Self {
        let mut m = Self::new();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

impl<V> Drop for ScopeMap<V> {
    /// Unlink uniquely owned nodes in a loop, so dropping a long scope cannot overflow the stack.
    fn drop(&mut self) {
        let mut cur = self.head.take();
        while let Some(rc) = cur {
            match Rc::try_unwrap(rc) {
                Ok(mut n) => cur = n.parent.take(),
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ScopeMap;

    #[test]
    fn inner_scope_shadows_without_changing_outer() {
        let mut outer: ScopeMap<u32> = ScopeMap::new();
        outer.insert("x".into(), 1);
        outer.insert("y".into(), 2);
        let mut inner = outer.clone();
        inner.insert("x".into(), 10);
        inner.insert("z".into(), 3);
        assert_eq!(inner.get("x"), Some(&10));
        assert_eq!(inner.get("y"), Some(&2));
        assert_eq!(inner.get("z"), Some(&3));
        assert_eq!(outer.get("x"), Some(&1));
        assert!(!outer.contains_key("z"));
        drop(outer);
        assert_eq!(inner.get("y"), Some(&2));
    }

    #[test]
    fn remove_hides_outer_binding_only_in_that_scope() {
        let mut outer: ScopeMap<u32> = ScopeMap::new();
        outer.insert("x".into(), 1);
        outer.insert("x".into(), 2);
        outer.insert("y".into(), 3);
        let mut inner = outer.clone();
        inner.remove("x");
        inner.remove("absent");
        assert_eq!(inner.get("x"), None);
        assert_eq!(inner.keys().collect::<Vec<_>>(), ["y"]);
        assert_eq!(outer["x"], 2);
        let mut names: Vec<&str> = outer.keys().collect();
        names.sort_unstable();
        assert_eq!(names, ["x", "y"]);
        inner.insert("x".into(), 4);
        assert_eq!(inner["x"], 4);
    }

    #[test]
    fn dropping_a_long_scope_does_not_recurse() {
        let mut m: ScopeMap<usize> = ScopeMap::new();
        for i in 0..1_000_000 {
            m.insert(format!("v{}", i % 7), i);
        }
        assert_eq!(m.get("v0"), Some(&999_999));
    }
}
