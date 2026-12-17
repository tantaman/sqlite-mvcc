// Entries live in a node vector linked into a doubly linked recency list (head = most
// recent) and are found through a HashMap from key to node index. Each value is a Box<[u8]>.
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
struct MixHasher(u64);
impl Hasher for MixHasher {
    fn finish(&self) -> u64 {
        let mut x = self.0;
        x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
        x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
        x ^ (x >> 32)
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | b as u64;
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

const NIL: u32 = u32::MAX;

struct Node {
    key: u64,
    val: Box<[u8]>,
    prev: u32,
    next: u32,
}

pub struct Lru {
    capacity: u64,
    bytes: u64,
    index: HashMap<u64, u32, BuildHasherDefault<MixHasher>>,
    nodes: Vec<Node>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
}

impl Lru {
    fn unlink(&mut self, id: u32) {
        let (p, n) = (self.nodes[id as usize].prev, self.nodes[id as usize].next);
        if p != NIL { self.nodes[p as usize].next = n } else { self.head = n }
        if n != NIL { self.nodes[n as usize].prev = p } else { self.tail = p }
    }

    fn push_front(&mut self, id: u32) {
        let h = self.head;
        let node = &mut self.nodes[id as usize];
        node.prev = NIL;
        node.next = h;
        if h != NIL { self.nodes[h as usize].prev = id } else { self.tail = id }
        self.head = id;
    }

    fn drop_node(&mut self, id: u32) {
        self.unlink(id);
        let node = &mut self.nodes[id as usize];
        self.index.remove(&node.key);
        self.bytes -= node.val.len() as u64;
        node.val = Box::new([]);
        self.free.push(id);
    }

    fn put(&mut self, key: u64, val: &[u8]) -> i64 {
        if val.len() as u64 > self.capacity {
            return -1;
        }
        let copy: Box<[u8]> = val.into();
        self.bytes += val.len() as u64;
        match self.index.get(&key) {
            Some(&id) => {
                let old = std::mem::replace(&mut self.nodes[id as usize].val, copy);
                self.bytes -= old.len() as u64;
                self.unlink(id);
                self.push_front(id);
            }
            None => {
                let node = Node { key, val: copy, prev: NIL, next: NIL };
                let id = match self.free.pop() {
                    Some(id) => {
                        self.nodes[id as usize] = node;
                        id
                    }
                    None => {
                        self.nodes.push(node);
                        (self.nodes.len() - 1) as u32
                    }
                };
                self.index.insert(key, id);
                self.push_front(id);
            }
        }
        let mut evicted = 0;
        while self.bytes > self.capacity {
            self.drop_node(self.tail);
            evicted += 1;
        }
        evicted
    }

    fn get(&mut self, key: u64, out: &mut [u8]) -> i64 {
        let id = match self.index.get(&key) {
            Some(&id) => id,
            None => return -1,
        };
        let val = &self.nodes[id as usize].val;
        let k = val.len().min(out.len());
        out[..k].copy_from_slice(&val[..k]);
        let len = val.len() as i64;
        if self.head != id {
            self.unlink(id);
            self.push_front(id);
        }
        len
    }

    fn remove(&mut self, key: u64) -> bool {
        match self.index.get(&key) {
            Some(&id) => {
                self.drop_node(id);
                true
            }
            None => false,
        }
    }
}

#[no_mangle]
pub extern "C" fn lru_new(capacity: u64) -> *mut Lru {
    Box::into_raw(Box::new(Lru {
        capacity,
        bytes: 0,
        index: HashMap::default(),
        nodes: Vec::new(),
        free: Vec::new(),
        head: NIL,
        tail: NIL,
    }))
}

#[no_mangle]
pub extern "C" fn lru_put(c: *mut Lru, key: u64, val: *const u8, len: u64) -> i64 {
    let c: &mut Lru = unsafe { &mut *c };
    let val: &[u8] = unsafe { std::slice::from_raw_parts(val, len as usize) };
    c.put(key, val)
}

#[no_mangle]
pub extern "C" fn lru_get(c: *mut Lru, key: u64, out: *mut u8, cap: u64) -> i64 {
    let c: &mut Lru = unsafe { &mut *c };
    let out: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    c.get(key, out)
}

#[no_mangle]
pub extern "C" fn lru_remove(c: *mut Lru, key: u64) -> bool {
    let c: &mut Lru = unsafe { &mut *c };
    c.remove(key)
}

#[no_mangle]
pub extern "C" fn lru_count(c: *const Lru) -> u64 {
    let c: &Lru = unsafe { &*c };
    c.index.len() as u64
}

#[no_mangle]
pub extern "C" fn lru_bytes(c: *const Lru) -> u64 {
    let c: &Lru = unsafe { &*c };
    c.bytes
}

#[no_mangle]
pub extern "C" fn lru_free(c: *mut Lru) {
    drop(unsafe { Box::from_raw(c) });
}
