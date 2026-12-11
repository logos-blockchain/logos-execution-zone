use lee_core::{NullifierPublicKey, PrivateAccountKind, Recipient, account::AccountId};
use secret_holders::{PrivateKeyHolder, SecretSpendingKey};
use serde::{Deserialize, Serialize};
use viewing::ViewingKeyPair;

pub mod group_key_holder;
pub mod key_tree;
pub mod secret_holders;
pub mod viewing;

pub type PublicAccountSigningKey = [u8; 32];

/// Private account keychain.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyChain {
    pub secret_spending_key: SecretSpendingKey,
    pub private_key_holder: PrivateKeyHolder,
    pub nullifier_public_key: NullifierPublicKey,
    pub viewing: ViewingKeyPair,
}

impl KeyChain {
    /// Keys of the HD root of a fresh random mnemonic, which is dropped.
    #[cfg(any(test, feature = "test_utils"))]
    #[must_use]
    pub fn new_os_random() -> Self {
        Self::from_seed_holder(&secret_holders::SeedHolder::new_os_random())
    }

    /// Keys of the HD root of `mnemonic`: the root of the wallet's private key tree.
    #[cfg(any(test, feature = "test_utils"))]
    #[must_use]
    pub fn from_mnemonic(mnemonic: &bip39::Mnemonic, passphrase: &str) -> Self {
        Self::from_seed_holder(&secret_holders::SeedHolder::from_mnemonic(
            mnemonic, passphrase,
        ))
    }

    #[cfg(any(test, feature = "test_utils"))]
    fn from_seed_holder(seed_holder: &secret_holders::SeedHolder) -> Self {
        key_tree::keys_private::ChildKeysPrivate::root(seed_holder.seed_bytes())
            .value
            .0
    }

    #[must_use]
    pub fn from_ssk(secret_spending_key: SecretSpendingKey, index: Option<u32>) -> Self {
        let private_key_holder = secret_spending_key.produce_private_key_holder(index);
        let nullifier_public_key = private_key_holder.generate_nullifier_public_key();
        let viewing = ViewingKeyPair::derive(&secret_spending_key, index);

        Self {
            secret_spending_key,
            private_key_holder,
            nullifier_public_key,
            viewing,
        }
    }

    /// The id of the private account of `kind` these keys hold.
    #[must_use]
    pub fn account_id(&self, kind: &PrivateAccountKind) -> AccountId {
        AccountId::for_private_account(&self.nullifier_public_key, &self.viewing.public_key, kind)
    }

    /// What a sender seals to, or binds, for the account of `kind` at `opening`.
    #[must_use]
    pub fn recipient(&self, kind: PrivateAccountKind, opening: Option<[u8; 32]>) -> Recipient {
        Recipient {
            npk: self.nullifier_public_key,
            vpk: self.viewing.public_key.clone(),
            kind,
            opening,
        }
    }
}

#[cfg(test)]
mod tests {
    use base58::ToBase58 as _;
    use lee_core::{SharedSecretKey, encryption::EphemeralPublicKey};

    use super::*;
    use crate::key_management::{
        key_tree::KeyTreePrivate, secret_holders::SeedHolder, viewing::EphemeralKeyHolder,
    };

    #[test]
    fn new_os_random() {
        // Ensure that a new KeyChain instance can be created without errors.
        let account_id_key_holder = KeyChain::new_os_random();

        // Check that key holder fields are initialized with expected types
        assert_ne!(
            account_id_key_holder.nullifier_public_key.as_ref(),
            &[0_u8; 32]
        );
    }

    #[test]
    fn viewing_key_decapsulates() {
        let account_id_key_holder = KeyChain::new_os_random();

        // Create a proper KEM ciphertext by encapsulating toward this key chain's VPK.
        let (_, epk) = SharedSecretKey::encapsulate(&account_id_key_holder.viewing.public_key);

        let _shared_secret = account_id_key_holder.viewing.decapsulate(&epk);
    }

    #[test]
    fn viewing_key_decapsulate_returns_none_for_malformed_epk() {
        let key_chain = KeyChain::new_os_random();

        let short_epk = EphemeralPublicKey(vec![42_u8; 100]);
        assert!(
            key_chain.viewing.decapsulate(&short_epk).is_none(),
            "short EphemeralPublicKey must return None"
        );

        let long_epk = EphemeralPublicKey(vec![42_u8; 1089]);
        assert!(
            key_chain.viewing.decapsulate(&long_epk).is_none(),
            "long EphemeralPublicKey must return None"
        );
    }

    #[test]
    fn key_generation_test() {
        let key_chain = KeyChain::new_os_random();
        let top_secret_key_holder = &key_chain.secret_spending_key;
        let utxo_secret_key_holder = &key_chain.private_key_holder;
        let nullifier_public_key = key_chain.nullifier_public_key;
        let viewing_public_key = &key_chain.viewing.public_key;

        let account = lee::signature::public_account_id(
            &lee::signature::PublicAccountSecret::new_os_random(),
        );

        println!("======Prerequisites======");
        println!();

        println!("======Holders======");
        println!();

        println!("{top_secret_key_holder:?}");
        println!("{utxo_secret_key_holder:?}");
        println!();

        println!("======Public data======");
        println!();
        println!("Account {:?}", account.value().to_base58());
        println!(
            "Nulifier public key {:?}",
            hex::encode(nullifier_public_key.to_byte_array())
        );
        println!(
            "Viewing public key {:?}",
            hex::encode(viewing_public_key.to_bytes())
        );
    }

    fn account_with_chain_index_2_for_tests() -> KeyChain {
        let seed = SeedHolder::new_os_random();
        let mut key_tree_private = KeyTreePrivate::new(&seed);

        // /0
        key_tree_private.generate_new_node_layered().unwrap();
        // /1
        key_tree_private.generate_new_node_layered().unwrap();
        // /0/0
        key_tree_private.generate_new_node_layered().unwrap();
        // /2
        let second_chain_index = key_tree_private.generate_new_node_layered().unwrap();

        key_tree_private
            .key_map
            .get(&second_chain_index)
            .expect("Node was just inserted")
            .value
            .0
            .clone()
    }

    #[test]
    fn non_trivial_chain_index() {
        let keys = account_with_chain_index_2_for_tests();

        let eph_key_holder = EphemeralKeyHolder::new(&keys.viewing.public_key);

        let key_sender = eph_key_holder.calculate_shared_secret_sender();
        let key_receiver = keys
            .viewing
            .decapsulate(eph_key_holder.ephemeral_public_key());

        assert_eq!(key_sender.0, key_receiver.unwrap().0);
    }
}
