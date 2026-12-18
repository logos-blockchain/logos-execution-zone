//! Where each kind of key the state holds is in its tree, and how its value is hashed.

use borsh::BorshSerialize;
use lee_core::{
    EncryptedNote, Nullifier,
    account::{Account, AccountId},
};
use sha2::{Digest as _, Sha256};

use crate::merkle_map::{Digest, MerkleKey, MerkleValue, Position};

/// Hashed, as anyone can send to an account ID of their choice.
impl MerkleKey for AccountId {
    fn position(&self) -> Position {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/StateTree/AccountId/\x00\x00";

        let mut hasher = Sha256::new();
        hasher.update(PREFIX);
        hasher.update(self.value());
        hasher.finalize().into()
    }
}

/// Already a hash.
impl MerkleKey for Nullifier {
    fn position(&self) -> Position {
        self.to_byte_array()
    }
}

impl MerkleValue for Account {
    fn digest(&self) -> Digest {
        hash_encoded(self)
    }
}

impl MerkleValue for EncryptedNote {
    fn digest(&self) -> Digest {
        hash_encoded(self)
    }
}

fn hash_encoded(value: &impl BorshSerialize) -> Digest {
    let encoded = borsh::to_vec(value).expect("borsh serialization is infallible");
    Sha256::digest(encoded).into()
}
