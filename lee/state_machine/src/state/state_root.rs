use sha2::{Digest as _, Sha256};

use super::{CommitmentSet, V03State};

impl V03State {
    /// A hash that commits to every part of the state that a block's outcome depends on.
    #[must_use]
    pub fn state_root(&self) -> [u8; 32] {
        const PREFIX: &[u8; 32] =
            b"/LEE/v0.3/StateRoot/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

        // Destructured so that a new field forces a decision on whether the root commits to it.
        let Self {
            public_state,
            private_state:
                (
                    CommitmentSet {
                        merkle_tree: commitment_tree,
                        // Where each leaf of the commitment tree is.
                        commitments: _,
                        past_roots,
                    },
                    nullifiers,
                ),
            // Only served to wallets: the commitment tree has a leaf for each.
            publications: _,
            recovery_bindings,
            zone,
        } = self;

        let mut hasher = Sha256::new();
        hasher.update(PREFIX);
        hasher.update(public_state.root());
        hasher.update(nullifiers.root());
        hasher.update(recovery_bindings.root());
        for tree in [commitment_tree, &past_roots.merkle_tree] {
            let leaf_count = u64::try_from(tree.len()).expect("a leaf count fits in u64");
            hasher.update(tree.root());
            hasher.update(leaf_count.to_le_bytes());
        }
        hasher.update(zone);
        hasher.finalize().into()
    }
}
