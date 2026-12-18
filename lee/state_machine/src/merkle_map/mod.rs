//! A map that is a compact sparse Merkle tree: an empty subtree hashes to zero, a subtree with one
//! entry is that entry's leaf, and any other hashes its two children.

use std::{
    collections::BTreeMap,
    io::{Error, ErrorKind, Read, Result, Write},
    sync::{Arc, OnceLock},
};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest as _, Sha256};

const EMPTY_DIGEST: Digest = [0; 32];

pub type Digest = [u8; 32];

/// Where an entry is in the tree: its path from the root, one bit per level.
pub type Position = [u8; 32];

pub trait MerkleKey {
    /// Must be hard to choose, or whoever picks keys can make paths as deep as the position is
    /// long.
    fn position(&self) -> Position;
}

pub trait MerkleValue {
    fn digest(&self) -> Digest;
}

/// The value of a map used as a set.
impl MerkleValue for () {
    fn digest(&self) -> Digest {
        [0; 32]
    }
}

/// `None` is an empty subtree.
type Link<K, V> = Option<Arc<Node<K, V>>>;

/// Its nodes are shared between clones, and hashed when the root is asked for. Entries are never
/// removed.
#[cfg_attr(test, derive(Debug))]
pub struct MerkleMap<K, V> {
    root: Link<K, V>,
}

#[cfg_attr(test, derive(Debug))]
enum Node<K, V> {
    Leaf(Leaf<K, V>),
    Branch {
        left: Link<K, V>,
        right: Link<K, V>,
        digest: OnceLock<Digest>,
    },
}

#[cfg_attr(test, derive(Debug))]
struct Leaf<K, V> {
    position: Position,
    key: K,
    value: V,
    digest: OnceLock<Digest>,
}

impl<K, V> Node<K, V> {
    const fn branch(left: Link<K, V>, right: Link<K, V>) -> Self {
        Self::Branch {
            left,
            right,
            digest: OnceLock::new(),
        }
    }
}

impl<K: MerkleKey, V> Leaf<K, V> {
    fn new(key: K, value: V) -> Self {
        Self {
            position: key.position(),
            key,
            value,
            digest: OnceLock::new(),
        }
    }
}

impl<K, V> MerkleMap<K, V> {
    pub const fn new() -> Self {
        Self { root: None }
    }

    pub fn entries(&self) -> Vec<(&K, &V)> {
        let mut entries = Vec::new();
        let mut links = vec![&self.root];
        while let Some(link) = links.pop() {
            match link.as_deref() {
                None => {}
                Some(Node::Leaf(leaf)) => entries.push((&leaf.key, &leaf.value)),
                Some(Node::Branch { left, right, .. }) => links.extend([right, left]),
            }
        }
        entries
    }
}

impl<K: MerkleKey, V> MerkleMap<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        let position = key.position();
        let mut link = &self.root;
        let mut depth = 0_usize;
        loop {
            match link.as_deref()? {
                Node::Leaf(leaf) => return (leaf.position == position).then_some(&leaf.value),
                Node::Branch { left, right, .. } => {
                    link = if is_right(&position, depth) {
                        right
                    } else {
                        left
                    };
                    depth = depth.checked_add(1).expect("a path has 256 bits");
                }
            }
        }
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.root = Some(with_leaf(&self.root, 0, Leaf::new(key, value)));
    }
}

impl<K, V: MerkleValue> MerkleMap<K, V> {
    pub fn root(&self) -> Digest {
        digest(&self.root)
    }
}

impl<K, V> Clone for MerkleMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
        }
    }
}

impl<K, V: MerkleValue> PartialEq for MerkleMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.root() == other.root()
    }
}

impl<K, V: MerkleValue> Eq for MerkleMap<K, V> {}

/// The last value of a repeated key is kept.
impl<K: MerkleKey, V> FromIterator<(K, V)> for MerkleMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let leaves: BTreeMap<Position, Arc<Node<K, V>>> = iter
            .into_iter()
            .map(|(key, value)| {
                let leaf = Leaf::new(key, value);
                (leaf.position, Arc::new(Node::Leaf(leaf)))
            })
            .collect();
        let leaves: Vec<_> = leaves.into_iter().collect();
        Self {
            root: subtree(&leaves, 0),
        }
    }
}

/// The entries in key order, as a `BTreeMap` encodes.
impl<K: BorshSerialize + Ord, V: BorshSerialize> BorshSerialize for MerkleMap<K, V> {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        let mut entries = self.entries();
        entries.sort_unstable_by_key(|&(key, _)| key);
        entries.serialize(writer)
    }
}

impl<K: BorshDeserialize + MerkleKey + Ord, V: BorshDeserialize> BorshDeserialize
    for MerkleMap<K, V>
{
    fn deserialize_reader<R: Read>(reader: &mut R) -> Result<Self> {
        let entries = Vec::<(K, V)>::deserialize_reader(reader)?;
        if !entries.is_sorted_by(|(first, _), (second, _)| first < second) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "repeated or unordered keys in a Merkle map",
            ));
        }
        Ok(entries.into_iter().collect())
    }
}

/// The bit of `position` that picks the child at `depth`, the most significant first.
const fn is_right(position: &Position, depth: usize) -> bool {
    position[depth >> 3] & (0x80 >> (depth & 7)) != 0
}

fn digest<K, V: MerkleValue>(link: &Link<K, V>) -> Digest {
    match link.as_deref() {
        None => EMPTY_DIGEST,
        Some(Node::Leaf(leaf)) => *leaf
            .digest
            .get_or_init(|| hash_leaf(&leaf.position, &leaf.value.digest())),
        Some(Node::Branch {
            left,
            right,
            digest: cached,
        }) => *cached.get_or_init(|| hash_branch(&digest(left), &digest(right))),
    }
}

/// The subtree at `depth` with `leaf` in it, sharing what it keeps.
fn with_leaf<K, V>(link: &Link<K, V>, depth: usize, leaf: Leaf<K, V>) -> Arc<Node<K, V>> {
    let Some(node) = link else {
        return Arc::new(Node::Leaf(leaf));
    };
    let position = leaf.position;
    let (left, right) = match node.as_ref() {
        Node::Leaf(held) if held.position == position => return Arc::new(Node::Leaf(leaf)),
        // Two entries now share this subtree, so the one it held moves down a level.
        Node::Leaf(held) if is_right(&held.position, depth) => (None, Some(Arc::clone(node))),
        Node::Leaf(_) => (Some(Arc::clone(node)), None),
        Node::Branch { left, right, .. } => (left.clone(), right.clone()),
    };
    let below = depth.checked_add(1).expect("a path has 256 bits");
    Arc::new(if is_right(&position, depth) {
        Node::branch(left, Some(with_leaf(&right, below, leaf)))
    } else {
        Node::branch(Some(with_leaf(&left, below, leaf)), right)
    })
}

/// The subtree at `depth` over `leaves`, which are all in it and sorted by position.
fn subtree<K, V>(leaves: &[(Position, Arc<Node<K, V>>)], depth: usize) -> Link<K, V> {
    match leaves {
        [] => None,
        [(_, leaf)] => Some(Arc::clone(leaf)),
        _ => {
            let (left, right) =
                leaves.split_at(leaves.partition_point(|(position, _)| !is_right(position, depth)));
            let below = depth.checked_add(1).expect("a path has 256 bits");
            Some(Arc::new(Node::branch(
                subtree(left, below),
                subtree(right, below),
            )))
        }
    }
}

/// The leading byte keeps a leaf from passing as a branch.
fn hash_leaf(position: &Position, value: &Digest) -> Digest {
    hash_tagged(0, position, value)
}

fn hash_branch(left: &Digest, right: &Digest) -> Digest {
    hash_tagged(1, left, right)
}

fn hash_tagged(tag: u8, first: &[u8; 32], second: &[u8; 32]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update(first);
    hasher.update(second);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests;
