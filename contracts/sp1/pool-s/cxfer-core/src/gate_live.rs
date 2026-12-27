//! Pool S: the set of live note outpoints as a crit-bit Merkle tree.
//!
//! Keys are outpoint keys (`keccak(txid || vout)`), values are `(commitment hash, asset, auth key, bound)`. A branch names the
//! bit at which its two children's keys first differ, so the shape, and with it the root, is a function of the set alone: it
//! does not depend on the order of the inserts and removals that produced it.
//!
//!   leaf   = keccak(0x00 || key || commitment hash || asset || auth key || bound)
//!   branch = keccak(0x01 || bit || left || right)        bit 0 is the top bit of key byte 0
//!   empty  = 32 zero bytes
//!
//! The same type serves both sides. The host holds the whole tree and, between [`LiveTree::begin`] and [`LiveTree::witness`],
//! records which nodes its operations read. A guest holds only those nodes ([`LiveTree::from_witness`], checked against the
//! committed root) and runs the same operations on them; an operation that needs a node the witness left closed aborts. So a
//! proof pays for the paths it touches and not for the size of the set.
//!
//! Absence is decided the usual crit-bit way: following the key's bits from the root ends at one leaf, and the key is in the
//! set iff that leaf is the key. This relies on the tree being well formed, which holds by induction: the genesis tree is
//! empty, only these operations produce later roots, and a witness is accepted only if it hashes to such a root.

use crate::keccak_bytes;

pub type LiveValue = ([u8; 32], [u8; 32], [u8; 32], u8);

#[derive(Clone, Debug)]
enum Node {
    /// A subtree the witness did not open.
    Closed,
    Leaf { key: [u8; 32], value: LiveValue },
    Branch { bit: u8, child: [u32; 2] },
}

#[derive(Clone, Debug)]
struct Slot {
    node: Node,
    /// The subtree's hash; `None` while an operation below it has not been hashed yet.
    hash: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Default)]
pub struct LiveTree {
    slots: Vec<Slot>,
    root: Option<u32>,
    count: u64,
    /// Host recording: the root the witness is taken against, the slots below `frozen` belong to that tree and are never
    /// modified (operations copy them), and `seen` marks the ones read.
    base: Option<u32>,
    frozen: u32,
    seen: std::collections::HashSet<u32>,
    free: Vec<u32>,
}

fn bit_of(key: &[u8; 32], bit: u8) -> usize {
    ((key[(bit >> 3) as usize] >> (7 - (bit & 7))) & 1) as usize
}

fn first_difference(a: &[u8; 32], b: &[u8; 32]) -> Option<u8> {
    for i in 0..32 {
        let x = a[i] ^ b[i];
        if x != 0 {
            return Some((i as u8) * 8 + x.leading_zeros() as u8);
        }
    }
    None
}

pub fn leaf_hash(key: &[u8; 32], value: &LiveValue) -> [u8; 32] {
    let mut b = [0u8; 130];
    b[1..33].copy_from_slice(key);
    b[33..65].copy_from_slice(&value.0);
    b[65..97].copy_from_slice(&value.1);
    b[97..129].copy_from_slice(&value.2);
    b[129] = value.3;
    keccak_bytes(&b)
}

pub fn branch_hash(bit: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 66];
    b[0] = 1;
    b[1] = bit;
    b[2..34].copy_from_slice(left);
    b[34..].copy_from_slice(right);
    keccak_bytes(&b)
}

const W_CLOSED: u8 = 1;
const W_LEAF: u8 = 2;
const W_BRANCH: u8 = 3;

impl LiveTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn alloc(&mut self, node: Node, hash: Option<[u8; 32]>) -> u32 {
        if let Some(id) = self.free.pop() {
            self.slots[id as usize] = Slot { node, hash };
            return id;
        }
        let id = u32::try_from(self.slots.len()).expect("live tree size");
        self.slots.push(Slot { node, hash });
        id
    }

    fn release(&mut self, id: u32) {
        if id >= self.frozen {
            self.free.push(id);
        }
    }

    fn read(&mut self, id: u32) -> &Node {
        if id < self.frozen {
            self.seen.insert(id);
        }
        &self.slots[id as usize].node
    }

    /// A slot for `id` that may be modified: `id` itself, or a copy of it when it belongs to the frozen tree.
    fn writable(&mut self, id: u32) -> u32 {
        if id < self.frozen {
            let node = self.slots[id as usize].node.clone();
            self.alloc(node, None)
        } else {
            self.slots[id as usize].hash = None;
            id
        }
    }

    /// The leaf that following `key`'s bits from the root ends at.
    fn descend(&mut self, key: &[u8; 32]) -> Option<([u8; 32], LiveValue)> {
        let mut at = self.root?;
        loop {
            match self.read(at) {
                Node::Branch { bit, child } => at = child[bit_of(key, *bit)],
                Node::Leaf { key, value } => return Some((*key, *value)),
                Node::Closed => panic!("live set witness does not open a path this proof needs"),
            }
        }
    }

    pub fn get(&mut self, key: &[u8; 32]) -> Option<LiveValue> {
        match self.descend(key) {
            Some((k, v)) if k == *key => Some(v),
            _ => None,
        }
    }

    /// Adds an outpoint. Panics if it is already live: outpoints are unique on Bitcoin, so that is a bad batch.
    pub fn insert(&mut self, key: &[u8; 32], value: LiveValue) {
        assert!(value.3 <= 1, "live set: unknown generation tag");
        let Some((found, _)) = self.descend(key) else {
            self.root = Some(self.alloc(Node::Leaf { key: *key, value }, None));
            self.count += 1;
            return;
        };
        let crit = first_difference(&found, key).expect("duplicate outpoint in live set");
        let leaf = self.alloc(Node::Leaf { key: *key, value }, None);
        let side = bit_of(key, crit);
        // walk down the branches above the critical bit; the new branch goes in front of the first node that is not one
        let mut parent: Option<(u32, usize)> = None;
        let mut at = self.root.expect("a leaf was found");
        loop {
            match *self.read(at) {
                Node::Branch { bit, child } if bit < crit => {
                    let w = self.writable(at);
                    self.link(parent, w);
                    let d = bit_of(key, bit);
                    parent = Some((w, d));
                    at = child[d];
                }
                _ => break,
            }
        }
        let mut child = [at, at];
        child[side] = leaf;
        let branch = self.alloc(Node::Branch { bit: crit, child }, None);
        self.link(parent, branch);
        self.count += 1;
    }

    fn link(&mut self, parent: Option<(u32, usize)>, id: u32) {
        match parent {
            None => self.root = Some(id),
            Some((p, d)) => {
                if let Node::Branch { child, .. } = &mut self.slots[p as usize].node {
                    child[d] = id;
                }
            }
        }
    }

    /// Removes an outpoint and returns its value. Panics if it is not live.
    pub fn remove(&mut self, key: &[u8; 32]) -> LiveValue {
        let value = self.get(key).expect("outpoint not live");
        let mut grand: Option<(u32, usize)> = None;
        let mut at = self.root.expect("non-empty");
        loop {
            match *self.read(at) {
                Node::Leaf { .. } => {
                    // the root is the only leaf
                    self.release(at);
                    self.root = None;
                    break;
                }
                Node::Branch { bit, child } => {
                    let d = bit_of(key, bit);
                    let next = child[d];
                    if let Node::Leaf { .. } = self.read(next) {
                        self.release(next);
                        self.release(at);
                        self.link(grand, child[1 - d]);
                        break;
                    }
                    let w = self.writable(at);
                    self.link(grand, w);
                    grand = Some((w, d));
                    at = next;
                }
                Node::Closed => unreachable!("get opened this path"),
            }
        }
        self.count -= 1;
        value
    }

    fn hash_of(&mut self, id: u32) -> [u8; 32] {
        if let Some(h) = self.slots[id as usize].hash {
            return h;
        }
        let h = match self.slots[id as usize].node.clone() {
            Node::Closed => unreachable!("a closed subtree carries its hash"),
            Node::Leaf { key, value } => leaf_hash(&key, &value),
            Node::Branch { bit, child } => {
                let l = self.hash_of(child[0]);
                let r = self.hash_of(child[1]);
                branch_hash(bit, &l, &r)
            }
        };
        self.slots[id as usize].hash = Some(h);
        h
    }

    pub fn root(&mut self) -> [u8; 32] {
        match self.root {
            None => [0u8; 32],
            Some(id) => self.hash_of(id),
        }
    }

    /// Host: starts recording a witness against the tree as it is now.
    pub fn begin(&mut self) {
        self.root();
        self.base = self.root;
        self.frozen = u32::try_from(self.slots.len()).expect("live tree size");
        self.free.clear();
        self.seen.clear();
    }

    /// Host: the witness for everything read since [`Self::begin`], against the tree as it was then. Ends the recording.
    pub fn witness(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(id) = self.base {
            self.write_witness(id, &mut out);
        }
        self.root();
        self.base = None;
        self.frozen = 0;
        self.seen.clear();
        self.compact();
        out
    }

    fn write_witness(&self, id: u32, out: &mut Vec<u8>) {
        let slot = &self.slots[id as usize];
        if !self.seen.contains(&id) {
            out.push(W_CLOSED);
            out.extend_from_slice(&slot.hash.expect("the frozen tree is hashed"));
            return;
        }
        match &slot.node {
            Node::Closed => unreachable!("the host tree is whole"),
            Node::Leaf { key, value } => {
                out.push(W_LEAF);
                out.extend_from_slice(key);
                out.extend_from_slice(&value.0);
                out.extend_from_slice(&value.1);
                out.extend_from_slice(&value.2);
                out.push(value.3);
            }
            Node::Branch { bit, child } => {
                out.push(W_BRANCH);
                out.push(*bit);
                self.write_witness(child[0], out);
                self.write_witness(child[1], out);
            }
        }
    }

    /// Drops the slots the current tree no longer reaches, once they outnumber the ones it does.
    fn compact(&mut self) {
        if (self.slots.len() as u64) < 4 * self.count + 1024 {
            return;
        }
        let mut fresh = Self { count: self.count, ..Self::default() };
        fresh.slots.reserve(2 * self.count as usize);
        fresh.root = self.root.map(|id| self.copy_into(id, &mut fresh));
        *self = fresh;
    }

    fn copy_into(&self, id: u32, to: &mut Self) -> u32 {
        let slot = &self.slots[id as usize];
        let node = match &slot.node {
            Node::Branch { bit, child } => Node::Branch { bit: *bit, child: [self.copy_into(child[0], to), self.copy_into(child[1], to)] },
            other => other.clone(),
        };
        to.alloc(node, slot.hash)
    }

    /// Guest: the partial tree a witness opens, accepted only if it hashes to `root`. An empty witness opens nothing, which is
    /// what a proof that touches no outpoint supplies; for the empty root it is the whole tree.
    pub fn from_witness(root: &[u8; 32], count: u64, witness: &[u8]) -> Self {
        let mut t = Self { count, ..Self::default() };
        if *root == [0u8; 32] {
            assert!(witness.is_empty() && count == 0, "live set witness for an empty set");
            return t;
        }
        assert!(count > 0, "a non-empty live set has a count");
        if witness.is_empty() {
            t.root = Some(t.alloc(Node::Closed, Some(*root)));
            return t;
        }
        let mut pos = 0usize;
        let id = t.parse(witness, &mut pos, 0);
        assert!(pos == witness.len(), "live set witness has trailing bytes");
        t.root = Some(id);
        assert!(t.hash_of(id) == *root, "live set witness does not match the committed root");
        t
    }

    fn parse(&mut self, w: &[u8], pos: &mut usize, min_bit: u16) -> u32 {
        let tag = w[*pos];
        *pos += 1;
        let take = |pos: &mut usize| -> [u8; 32] {
            let v: [u8; 32] = w[*pos..*pos + 32].try_into().unwrap();
            *pos += 32;
            v
        };
        match tag {
            W_CLOSED => {
                let h = take(pos);
                self.alloc(Node::Closed, Some(h))
            }
            W_LEAF => {
                let (key, ch, asset, auth) = (take(pos), take(pos), take(pos), take(pos));
                let bound = w[*pos];
                *pos += 1;
                assert!(bound <= 1, "live set witness: unknown generation tag");
                self.alloc(Node::Leaf { key, value: (ch, asset, auth, bound) }, None)
            }
            W_BRANCH => {
                let bit = w[*pos];
                *pos += 1;
                assert!(bit as u16 >= min_bit, "live set witness: branch bits increase downward");
                let l = self.parse(w, pos, bit as u16 + 1);
                let r = self.parse(w, pos, bit as u16 + 1);
                self.alloc(Node::Branch { bit, child: [l, r] }, None)
            }
            _ => panic!("live set witness: unknown node tag"),
        }
    }

    /// Every entry, in key order. Host and tests.
    pub fn entries(&self) -> Vec<([u8; 32], LiveValue)> {
        let mut out = Vec::new();
        let mut stack: Vec<u32> = self.root.into_iter().collect();
        while let Some(id) = stack.pop() {
            match &self.slots[id as usize].node {
                Node::Closed => panic!("entries of a partial tree"),
                Node::Leaf { key, value } => out.push((*key, *value)),
                Node::Branch { child, .. } => {
                    stack.push(child[1]);
                    stack.push(child[0]);
                }
            }
        }
        out
    }

    /// Bulk build from entries in strictly ascending key order. Host and tests.
    pub fn from_sorted(entries: &[([u8; 32], LiveValue)]) -> Self {
        let mut t = Self { count: entries.len() as u64, ..Self::default() };
        t.slots.reserve(2 * entries.len());
        if !entries.is_empty() {
            assert!(entries.windows(2).all(|p| p[0].0 < p[1].0), "entries ascend");
            t.root = Some(t.build(entries));
        }
        t.root();
        t
    }

    fn build(&mut self, entries: &[([u8; 32], LiveValue)]) -> u32 {
        if entries.len() == 1 {
            return self.alloc(Node::Leaf { key: entries[0].0, value: entries[0].1 }, None);
        }
        let bit = first_difference(&entries[0].0, &entries[entries.len() - 1].0).expect("distinct keys");
        let split = entries.partition_point(|e| bit_of(&e.0, bit) == 0);
        let l = self.build(&entries[..split]);
        let r = self.build(&entries[split..]);
        self.alloc(Node::Branch { bit, child: [l, r] }, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{kn, LiveUtxoSet};
    use std::collections::BTreeMap;

    /// The root written as plainly as it can be: a recursion over the sorted entries.
    fn model_root(entries: &[([u8; 32], LiveValue)]) -> [u8; 32] {
        match entries.len() {
            0 => [0u8; 32],
            1 => leaf_hash(&entries[0].0, &entries[0].1),
            n => {
                let bit = first_difference(&entries[0].0, &entries[n - 1].0).unwrap();
                let split = entries.partition_point(|e| bit_of(&e.0, bit) == 0);
                branch_hash(bit, &model_root(&entries[..split]), &model_root(&entries[split..]))
            }
        }
    }

    fn value(r: &[u8; 32]) -> LiveValue {
        (kn(&[b"v", r]), kn(&[b"a", r]), kn(&[b"ak", r]), r[31] & 1)
    }

    fn key_for(r: &[u8; 32], pick: u64) -> [u8; 32] {
        let mut key = kn(&[b"key", r]);
        match pick % 7 {
            0 => key[..31].fill(0x00),
            1 => key[..31].fill(0xff),
            _ => {}
        }
        key
    }

    /// Over a long mixed run of inserts, lookups and removals the tree agrees with `LiveUtxoSet` (the flat set the gate used
    /// before) on membership, values, tags and size, and its root is the model's root of the same set.
    #[test]
    fn the_tree_agrees_with_the_flat_set_over_a_long_run() {
        let mut tree = LiveTree::new();
        let mut flat = LiveUtxoSet::new();
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for step in 0u64..12_000 {
            let r = kn(&[b"live-tree", &step.to_be_bytes()]);
            let pick = u64::from_be_bytes(r[..8].try_into().unwrap());
            let insert_weight = match step {
                0..=4999 => 7,
                5000..=8999 => 5,
                _ => 2,
            };
            if keys.is_empty() || pick % 10 < insert_weight {
                let key = key_for(&r, pick);
                if flat.get(&key).is_some() {
                    assert!(tree.get(&key).is_some());
                    continue;
                }
                assert_eq!(tree.get(&key), None);
                let v = value(&r);
                flat.insert_tagged(&key, &v.0, &v.1, &v.2, v.3);
                tree.insert(&key, v);
                keys.push(key);
            } else {
                let key = keys.swap_remove((u64::from_be_bytes(r[8..16].try_into().unwrap()) % keys.len() as u64) as usize);
                let (ch, a, ak) = flat.get(&key).unwrap();
                let b = flat.bound_tag(&key).unwrap();
                assert_eq!(tree.remove(&key), (ch, a, ak, b));
                flat.remove(&key);
                assert_eq!(tree.get(&key), None);
            }
            assert_eq!(tree.len(), flat.len() as u64);
            if step % 41 == 0 || keys.len() < 5 {
                let want: Vec<([u8; 32], LiveValue)> = flat.entries().into_iter().map(|(k, v, a, ak, b)| (k, (v, a, ak, b))).collect();
                assert_eq!(tree.entries(), want, "contents at step {step}");
                assert_eq!(tree.root(), model_root(&want), "root at step {step}");
                assert_eq!(LiveTree::from_sorted(&want).root(), tree.root(), "bulk build at step {step}");
            }
        }
    }

    #[test]
    fn the_root_does_not_depend_on_the_history() {
        let mut keys: Vec<[u8; 32]> = (0u32..500).map(|i| kn(&[b"h", &i.to_be_bytes()])).collect();
        let mut a = LiveTree::new();
        for k in &keys {
            a.insert(k, value(k));
        }
        keys.reverse();
        let mut b = LiveTree::new();
        for i in 0u32..200 {
            let k = kn(&[b"other", &i.to_be_bytes()]);
            b.insert(&k, value(&k));
        }
        for k in &keys {
            b.insert(k, value(k));
        }
        for i in 0u32..200 {
            b.remove(&kn(&[b"other", &i.to_be_bytes()]));
        }
        assert_eq!(a.root(), b.root());
    }

    /// Batches of operations run on a partial tree built from the recorded witness end at the host's root, with the host's answers.
    #[test]
    fn a_partial_tree_from_the_witness_computes_what_the_whole_tree_does() {
        let mut host = LiveTree::new();
        let mut live: BTreeMap<[u8; 32], LiveValue> = BTreeMap::new();
        let mut n = 0u64;
        for batch in 0u64..400 {
            let before = host.root();
            let before_count = host.len();
            host.begin();
            let mut ops: Vec<(u8, [u8; 32], LiveValue)> = Vec::new();
            for _ in 0..(1 + batch % 23) {
                n += 1;
                let r = kn(&[b"partial", &n.to_be_bytes()]);
                let pick = u64::from_be_bytes(r[..8].try_into().unwrap());
                let existing = if live.is_empty() { None } else { live.keys().nth((pick / 11 % live.len() as u64) as usize).copied() };
                match (pick % 5, existing) {
                    (0, Some(k)) => {
                        ops.push((2, k, host.remove(&k)));
                        live.remove(&k);
                    }
                    (1, Some(k)) => ops.push((3, k, host.get(&k).unwrap())),
                    (2, _) => {
                        let k = kn(&[b"absent", &r]);
                        assert_eq!(host.get(&k), None);
                        ops.push((4, k, value(&r)));
                    }
                    _ => {
                        let k = key_for(&r, pick);
                        if live.contains_key(&k) {
                            continue;
                        }
                        host.insert(&k, value(&r));
                        live.insert(k, value(&r));
                        ops.push((1, k, value(&r)));
                    }
                }
            }
            let w = host.witness();
            let mut guest = LiveTree::from_witness(&before, before_count, &w);
            for (op, k, v) in &ops {
                match op {
                    1 => guest.insert(k, *v),
                    2 => assert_eq!(guest.remove(k), *v),
                    3 => assert_eq!(guest.get(k), Some(*v)),
                    _ => assert_eq!(guest.get(k), None),
                }
            }
            assert_eq!(guest.root(), host.root(), "batch {batch}");
            assert_eq!(guest.len(), host.len());
            let want: Vec<([u8; 32], LiveValue)> = live.iter().map(|(k, v)| (*k, *v)).collect();
            assert_eq!(host.root(), model_root(&want), "batch {batch}");
        }
    }

    fn some_tree() -> (LiveTree, [u8; 32], Vec<[u8; 32]>) {
        let mut t = LiveTree::new();
        let keys: Vec<[u8; 32]> = (0u32..300).map(|i| kn(&[b"w", &i.to_be_bytes()])).collect();
        for k in &keys {
            t.insert(k, value(k));
        }
        let root = t.root();
        (t, root, keys)
    }

    #[test]
    #[should_panic(expected = "does not open a path")]
    fn a_lookup_outside_the_witness_aborts() {
        let (mut t, root, keys) = some_tree();
        t.begin();
        t.get(&keys[0]);
        let w = t.witness();
        let mut g = LiveTree::from_witness(&root, 300, &w);
        for k in &keys {
            g.get(k);
        }
    }

    #[test]
    #[should_panic(expected = "does not match the committed root")]
    fn a_witness_for_another_tree_is_refused() {
        let (mut t, root, keys) = some_tree();
        t.begin();
        t.get(&keys[0]);
        let mut w = t.witness();
        let at = w.len() - 1;
        w[at] ^= 1;
        LiveTree::from_witness(&root, 300, &w);
    }

    #[test]
    #[should_panic(expected = "does not open a path")]
    fn an_unopened_tree_answers_nothing() {
        let (_, root, keys) = some_tree();
        LiveTree::from_witness(&root, 300, &[]).get(&keys[0]);
    }

    #[test]
    #[should_panic(expected = "duplicate outpoint in live set")]
    fn an_outpoint_cannot_be_inserted_twice() {
        let (mut t, _, keys) = some_tree();
        t.insert(&keys[7], value(&keys[7]));
    }

    #[test]
    #[should_panic(expected = "outpoint not live")]
    fn an_outpoint_that_is_not_live_cannot_be_removed() {
        LiveTree::new().remove(&[1; 32]);
    }
}
