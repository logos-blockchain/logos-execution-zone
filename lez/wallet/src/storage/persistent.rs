use std::collections::{BTreeMap, BTreeSet};

use key_protocol::key_management::{
    group_key_holder::GroupKeyHolder,
    key_tree::{
        chain_index::ChainIndex, keys_private::ChildKeysPrivate, keys_public::ChildKeysPublic,
    },
    secret_holders::ViewingSecretKey,
};
use serde::{Deserialize, Deserializer, Serialize};
use testnet_initial_state::{PrivateAccountPrivateInitialData, PublicAccountPrivateInitialData};
use tracing::warn;

use crate::{
    account::{AccountIdWithPrivacy, Label},
    storage::key_chain::SharedAccountEntry,
};

#[derive(Serialize, Deserialize)]
pub struct PersistentStorage {
    pub key_chain: KeyChainPersistentData,
    pub last_synced_block: u64,
    #[serde(default)]
    pub synced_from_block: u64,
    #[serde(default)]
    pub labels: BTreeMap<Label, AccountIdWithPrivacy>,
}

#[derive(Serialize, Deserialize)]
pub struct KeyChainPersistentData {
    pub accounts: Vec<PersistentAccountData>,
    #[serde(default)]
    pub sealing_secret_key: Option<ViewingSecretKey>,
    #[serde(default)]
    pub group_key_holders: BTreeMap<Label, GroupKeyHolder>,
    #[serde(default, deserialize_with = "deserialize_shared_private_accounts")]
    pub shared_private_accounts: BTreeMap<lee::AccountId, SharedAccountEntry>,
    #[serde(default)]
    pub locally_created_groups: BTreeSet<Label>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PersistentAccountData {
    Public(PersistentAccountDataPublic),
    Private(Box<PersistentAccountDataPrivate>),
    ImportedPublic(PublicAccountPrivateInitialData),
    ImportedPrivate(Box<PrivateAccountPrivateInitialData>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentAccountDataPublic {
    pub account_id: lee::AccountId,
    pub chain_index: ChainIndex,
    pub data: ChildKeysPublic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentAccountDataPrivate {
    pub account_id: lee::AccountId,
    pub chain_index: ChainIndex,
    pub data: ChildKeysPrivatePersistent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildKeysPrivatePersistent {
    pub value: (
        key_protocol::key_management::KeyChain,
        Vec<(lee_core::PrivateAccountKind, lee::Account)>,
    ),
    pub ccc: [u8; 32],
    pub cci: Option<u32>,
}

impl From<ChildKeysPrivate> for ChildKeysPrivatePersistent {
    fn from(value: ChildKeysPrivate) -> Self {
        let ChildKeysPrivate { value, ccc, cci } = value;

        Self {
            value: (value.0, Vec::from_iter(value.1)),
            ccc,
            cci,
        }
    }
}

impl From<ChildKeysPrivatePersistent> for ChildKeysPrivate {
    fn from(value: ChildKeysPrivatePersistent) -> Self {
        let ChildKeysPrivatePersistent { value, ccc, cci } = value;

        Self {
            value: (value.0, BTreeMap::from_iter(value.1)),
            ccc,
            cci,
        }
    }
}

/// Drops entries that no longer parse, so the rest of the storage still loads.
fn deserialize_shared_private_accounts<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<lee::AccountId, SharedAccountEntry>, D::Error> {
    let raw = BTreeMap::<lee::AccountId, serde_json::Value>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .filter_map(|(account_id, value)| match serde_json::from_value(value) {
            Ok(entry) => Some((account_id, entry)),
            Err(err) => {
                warn!("Dropping unreadable shared account {account_id}: {err}");
                None
            }
        })
        .collect())
}
