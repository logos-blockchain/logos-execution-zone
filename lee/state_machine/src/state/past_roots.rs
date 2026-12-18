use std::io::{Read, Result, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::CommitmentSetDigest;
use rpds::HashTrieSetSync;

use crate::merkle_tree::MerkleTree;

/// The roots the commitment tree has had, which proofs can anchor to.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PastRoots {
    /// One leaf per root, in the order they were recorded.
    pub(super) merkle_tree: MerkleTree,
    /// The same roots, to look one up.
    roots: HashTrieSetSync<CommitmentSetDigest>,
}

impl PastRoots {
    pub fn push(&mut self, root: CommitmentSetDigest) {
        self.merkle_tree.insert(root);
        self.roots.insert_mut(root);
    }

    pub fn contains(&self, root: &CommitmentSetDigest) -> bool {
        self.roots.contains(root)
    }
}

impl BorshSerialize for PastRoots {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        self.merkle_tree.serialize(writer)
    }
}

impl BorshDeserialize for PastRoots {
    fn deserialize_reader<R: Read>(reader: &mut R) -> Result<Self> {
        let merkle_tree = MerkleTree::deserialize_reader(reader)?;
        Ok(Self {
            roots: merkle_tree.leaves().into_iter().collect(),
            merkle_tree,
        })
    }
}
