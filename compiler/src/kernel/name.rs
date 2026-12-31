//! Interned names for `KRef`.
//!
//! Module paths and declaration names are copied, compared and hashed wherever a type or a
//! reference is, which is most of what the checker and specializer do. Interning makes each of
//! those a constant-time operation on one pointer.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::{LazyLock, Mutex};

/// A string interned for the life of the process. Equal names share one address.
///
/// Interned text is never freed. It is bounded by the distinct names in the programs compiled,
/// also in the long-running code database.
#[derive(Clone, Copy)]
pub struct Name(&'static str);

/// In several sets, so that threads seldom wait for each other.
static INTERNED: [LazyLock<Mutex<HashSet<&'static str>>>; 64] =
    [const { LazyLock::new(Default::default) }; 64];

/// Which of the sets a string belongs to. Names tend to differ at the end.
fn shard(s: &str) -> usize {
    let end = &s.as_bytes()[s.len().saturating_sub(8)..];
    let mix = |sum: usize, byte: &u8| sum.wrapping_mul(31).wrapping_add(usize::from(*byte));
    end.iter().fold(s.len(), mix) % INTERNED.len()
}

impl Name {
    pub fn new(s: &str) -> Self {
        let mut interned = INTERNED[shard(s)].lock().expect("interner lock");
        if let Some(&known) = interned.get(s) {
            return Self(known);
        }
        let new: &'static str = Box::leak(s.into());
        interned.insert(new);
        Self(new)
    }

    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl Deref for Name {
    type Target = str;

    fn deref(&self) -> &str {
        self.0
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        self.0
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}

impl Eq for Name {}

/// Hashes the address, so hashes differ between runs. `Name` must not implement `Borrow<str>`,
/// which would promise the hash of the text.
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_ptr().hash(state);
    }
}

/// Orders by text, so sorted output does not depend on interning order.
impl Ord for Name {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(other.0)
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0, f)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0, f)
    }
}

impl PartialEq<str> for Name {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Name {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for Name {
    fn eq(&self, other: &String) -> bool {
        self.0 == other.as_str()
    }
}

impl PartialEq<Name> for String {
    fn eq(&self, other: &Name) -> bool {
        self.as_str() == other.0
    }
}

impl From<&str> for Name {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for Name {
    fn from(s: String) -> Self {
        Self::new(&s)
    }
}

impl From<&String> for Name {
    fn from(s: &String) -> Self {
        Self::new(s)
    }
}

impl From<&Name> for Name {
    fn from(n: &Name) -> Self {
        *n
    }
}

impl From<Cow<'_, str>> for Name {
    fn from(s: Cow<'_, str>) -> Self {
        Self::new(&s)
    }
}

impl From<Name> for String {
    fn from(n: Name) -> Self {
        n.0.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_text_is_one_name_and_order_follows_text() {
        let b = Name::new("name-test-b");
        let a = Name::from(String::from("name-test-a"));
        assert_eq!(a, Name::new("name-test-a"));
        assert_ne!(a, b);
        assert!(a < b);
        assert!(std::ptr::eq(a.as_str(), Name::new("name-test-a").as_str()));
        assert_eq!(a, "name-test-a");
        assert_eq!(format!("{a} {a:?}"), "name-test-a \"name-test-a\"");
    }
}
