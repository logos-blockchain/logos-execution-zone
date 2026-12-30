//! Proof for finding 20261228T234452-7ed8d5/1.
//!
//! Spec (LEE state / Commitment tree): "The tree holds at most 2^31 leaves."
//! The commitment tree has no bounded-insert path: inserting past the limit is not rejected,
//! `MerkleTree::insert` (which has no error return) tries to reallocate to 2^32 capacity and
//! panics slicing `DEFAULT_VALUES[..=32]` out of a 32-entry table. Nothing upstream
//! (`apply_state_diff` -> `CommitmentSet::append`) checks the limit either, so the node panics
//! after validation instead of refusing the batch.
//!
//! Staging a real 2^31-leaf tree needs ~128 GiB of nodes, so this test crafts a tree at the limit
//! through the tree's own borsh encoding (capacity = length = 2^31, empty node vector) and
//! inserts one more leaf.
#![allow(warnings, clippy::all, clippy::pedantic, clippy::restriction, clippy::nursery)]

#[path = "../src/encoding/persistent.rs"]
#[allow(dead_code)]
pub mod persistent;

pub mod encoding {
    pub use super::persistent;
}

#[path = "../src/merkle_tree/mod.rs"]
#[allow(dead_code)]
mod merkle_tree;

use merkle_tree::MerkleTree;

#[test]
fn inserting_past_the_2_pow_31_leaf_limit_is_refused_not_a_panic() {
    const LIMIT: u64 = 1 << 31;
    // Borsh layout of MerkleTree: nodes (u32 len + items), capacity (usize as u64), length.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&LIMIT.to_le_bytes());
    bytes.extend_from_slice(&LIMIT.to_le_bytes());
    let mut tree: MerkleTree = borsh::from_slice(&bytes).expect("decodes a full 2^31-leaf tree");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        tree.insert([7; 32]);
    }));
    match result {
        Ok(()) => panic!("insert past 2^31 leaves was accepted"),
        Err(payload) => {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            println!("insert past the 2^31 leaf limit panicked: {msg}");
            assert!(
                false,
                "spec: the tree holds at most 2^31 leaves, but the over-limit insert has no \
                 refusal path and panicked instead: {msg}"
            );
        }
    }
}
