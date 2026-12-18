//! The append-only Merkle tree of the commitments and of the past commitment roots.

use std::{
    io::{Read, Result, Write},
    sync::{Arc, OnceLock},
};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest as _, Sha256};

mod default_values;

type Value = [u8; 32];
type Digest = [u8; 32];

/// `None` is an empty subtree.
type Link = Option<Arc<Node>>;

/// The tree is padded on the right to a power of two. Its nodes are shared between clones, and
/// hashed when a root or a path is asked for.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Default)]
pub struct MerkleTree {
    root: Link,
    length: usize,
}

#[cfg_attr(test, derive(Debug))]
enum Node {
    Leaf {
        value: Value,
        digest: OnceLock<Digest>,
    },
    Branch {
        left: Link,
        right: Link,
        digest: OnceLock<Digest>,
    },
}

impl Node {
    const fn leaf(value: Value) -> Self {
        Self::Leaf {
            value,
            digest: OnceLock::new(),
        }
    }

    const fn branch(left: Link, right: Link) -> Self {
        Self::Branch {
            left,
            right,
            digest: OnceLock::new(),
        }
    }
}

impl MerkleTree {
    /// The number of leaves.
    pub const fn len(&self) -> usize {
        self.length
    }

    pub fn root(&self) -> Digest {
        digest(&self.root, self.depth())
    }

    /// Number of levels above the leaves.
    const fn depth(&self) -> u32 {
        self.length.next_power_of_two().trailing_zeros()
    }

    /// Appends a leaf and returns its index.
    pub fn insert(&mut self, value: Value) -> usize {
        let index = self.length;
        let depth_before = self.depth();
        self.length = index.checked_add(1).expect("a leaf count fits in usize");
        let depth = self.depth();

        let root = self.root.take();
        let root = if depth > depth_before {
            Some(Arc::new(Node::branch(root, None)))
        } else {
            root
        };
        self.root = Some(with_leaf(&root, depth, index, value));
        index
    }

    /// The siblings of the leaf at `index` and of its ancestors, from the leaf up. `None` when the
    /// tree has no such leaf.
    pub fn get_authentication_path_for(&self, index: usize) -> Option<Vec<Digest>> {
        if index >= self.length {
            return None;
        }
        let mut path = Vec::new();
        let mut node = self.root.as_deref()?;
        for level in (0..self.depth()).rev() {
            let Node::Branch { left, right, .. } = node else {
                unreachable!("every leaf is at level 0");
            };
            let (next, sibling) = if is_right(index, level) {
                (right, left)
            } else {
                (left, right)
            };
            path.push(digest(sibling, level));
            node = next.as_deref()?;
        }
        path.reverse();
        Some(path)
    }

    pub fn leaves(&self) -> Vec<Value> {
        let mut leaves = Vec::with_capacity(self.length);
        let mut links = vec![&self.root];
        while let Some(link) = links.pop() {
            match link.as_deref() {
                None => {}
                Some(Node::Leaf { value, .. }) => leaves.push(*value),
                Some(Node::Branch { left, right, .. }) => links.extend([right, left]),
            }
        }
        leaves
    }
}

impl FromIterator<Value> for MerkleTree {
    fn from_iter<I: IntoIterator<Item = Value>>(iter: I) -> Self {
        let values: Vec<Value> = iter.into_iter().collect();
        let mut tree = Self {
            root: None,
            length: values.len(),
        };
        tree.root = subtree(&values, tree.depth());
        tree
    }
}

impl PartialEq for MerkleTree {
    fn eq(&self, other: &Self) -> bool {
        self.length == other.length && self.root() == other.root()
    }
}

impl Eq for MerkleTree {}

/// The leaves in order.
impl BorshSerialize for MerkleTree {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        self.leaves().serialize(writer)
    }
}

impl BorshDeserialize for MerkleTree {
    fn deserialize_reader<R: Read>(reader: &mut R) -> Result<Self> {
        Ok(Vec::<Value>::deserialize_reader(reader)?
            .into_iter()
            .collect())
    }
}

/// Whether the leaf at `index` is under the right child of its ancestor at `level + 1`.
const fn is_right(index: usize, level: u32) -> bool {
    (index >> level) & 1 == 1
}

fn digest(link: &Link, level: u32) -> Digest {
    let Some(node) = link else {
        let level = usize::try_from(level).expect("u32 fits in usize");
        return default_values::DEFAULT_VALUES[level];
    };
    match node.as_ref() {
        Node::Leaf { value, digest } => *digest.get_or_init(|| hash_leaf(value)),
        Node::Branch {
            left,
            right,
            digest: cached,
        } => *cached.get_or_init(|| {
            let below = level.checked_sub(1).expect("a branch is above the leaves");
            hash_branch(&digest(left, below), &digest(right, below))
        }),
    }
}

/// The subtree of height `level` at `link` with `value` at `index`, sharing what it keeps.
fn with_leaf(link: &Link, level: u32, index: usize, value: Value) -> Arc<Node> {
    let Some(below) = level.checked_sub(1) else {
        return Arc::new(Node::leaf(value));
    };
    let (left, right) = match link.as_deref() {
        None => (&None, &None),
        Some(Node::Branch { left, right, .. }) => (left, right),
        Some(Node::Leaf { .. }) => unreachable!("every leaf is at level 0"),
    };
    Arc::new(if is_right(index, below) {
        Node::branch(left.clone(), Some(with_leaf(right, below, index, value)))
    } else {
        Node::branch(Some(with_leaf(left, below, index, value)), right.clone())
    })
}

/// The subtree of height `level` over `values`, its leftmost leaves.
fn subtree(values: &[Value], level: u32) -> Link {
    let first = values.first()?;
    let Some(below) = level.checked_sub(1) else {
        return Some(Arc::new(Node::leaf(*first)));
    };
    let (left, right) = values.split_at(values.len().min(1 << below));
    Some(Arc::new(Node::branch(
        subtree(left, below),
        subtree(right, below),
    )))
}

fn hash_branch(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn hash_leaf(value: &Value) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(value);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests;
