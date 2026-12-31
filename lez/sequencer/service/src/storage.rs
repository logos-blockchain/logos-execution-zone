//! What the sequencer stores, and how it is brought up to date.

use sequencer_storage_actor::{MigrationStep, Schema};

/// Every type the sequencer stores.
pub const SCHEMA: Schema = Schema::merge(&[
    sequencer_core::storage::SCHEMA,
    sequencer_bedrock_actor::storage::SCHEMA,
    sequencer_slasher_actor::storage::SCHEMA,
]);

/// Every migration since the first release, oldest first.
///
/// Only ever add to its end. A step is named after the date and what it does, e.g.
/// `2026_12_10_deposit_slot`.
pub const MIGRATIONS: &[MigrationStep] = &[
    MigrationStep::each::<sequencer_bedrock_actor::storage::final_configs::DropV1>(
        "2026_12_28_final_configs_read_again",
    ),
    MigrationStep::each::<sequencer_bedrock_actor::storage::final_configs::DropV2>(
        "2026_12_29_final_configs_linked",
    ),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kameo::actor::Spawn as _;
    use sequencer_bedrock_actor::storage::{
        FinalConfigs,
        final_configs::{v1, v2},
    };
    use sequencer_storage_actor::{
        Storable, StorageActor, StoredType,
        encoding::SingletonKey,
        protocol::{Get, Store},
    };

    use super::*;

    /// A store opened with only `value`, of a type the schema had before.
    async fn store_with<T: Storable<Key = SingletonKey>>(
        schema: Schema,
        value: T,
    ) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("a temp dir");
        let storage = StorageActor::new(dir.path(), schema, &[]).expect("opens");
        let storage_ref = StorageActor::spawn(storage);
        let stored = storage_ref.ask(Store::from_value(value)).await;
        stored.expect("stores");
        storage_ref.stop_gracefully().await.expect("stops");
        storage_ref.wait_for_shutdown().await;
        dir
    }

    #[tokio::test]
    async fn a_store_with_an_unlinked_config_index_opens_without_it() {
        const UNCHECKED: Schema = Schema::new(&[StoredType::of::<v1::FinalConfigs>()]);
        const UNLINKED: Schema = Schema::new(&[StoredType::of::<v2::FinalConfigs>()]);

        let config_keys: BTreeMap<_, _> = [(3, vec![[1; 32]])].into();
        let unchecked = v1::FinalConfigs {
            covered: 0..10,
            config_keys: config_keys.clone(),
        };
        let unlinked = v2::FinalConfigs {
            covered: 0..10,
            config_keys,
            newest: Some((9, [2; 32])),
        };
        for dir in [
            store_with(UNCHECKED, unchecked).await,
            store_with(UNLINKED, unlinked).await,
        ] {
            assert!(
                StorageActor::new(dir.path(), SCHEMA, &[]).is_err(),
                "the old index is not of the schema"
            );
            for _ in 0..2 {
                let storage = StorageActor::new(dir.path(), SCHEMA, MIGRATIONS).expect("migrates");
                let storage_ref = StorageActor::spawn(storage);
                let index = storage_ref.ask(Get::<FinalConfigs>::default()).await;
                assert!(index.expect("reads").is_none());
                storage_ref.stop_gracefully().await.expect("stops");
                storage_ref.wait_for_shutdown().await;
            }
        }
    }
}
