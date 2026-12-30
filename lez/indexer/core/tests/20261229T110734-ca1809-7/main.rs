//! Proof for finding 20261229T110734-ca1809/7.
//!
//! Spec (Indexer flow / Block consumption): the indexer reads "starting at its
//! stored cursor ... waiting `consensus_info_polling_interval` between passes
//! and after errors", and "a store error is retried from the same cursor".
//!
//! `subscribe_parse_block_stream` loads the stored cursor with `expect` before
//! the ingest loop exists. A store error on that one read is not an error the
//! loop reports and retries: it panics the task that owns ingestion (the
//! service's subscription loop), which nothing restarts until a client
//! subscribes, and `getStatus` keeps the `Starting` it was seeded with.
//!
//! The test makes the cursor read fail by storing bytes that are not a slot,
//! then asks the indexer to start ingesting. It panics at lib.rs:272.

include!("../../src/lib.rs");

fn config() -> IndexerConfig {
    IndexerConfig {
        consensus_info_polling_interval: std::time::Duration::from_millis(1),
        bedrock_config: config::ClientConfig {
            addr: "http://localhost:1".parse().expect("url"),
            auth: None,
        },
        channel_id: config::ChannelId::from([1; 32]),
        allow_chain_reset: false,
        backfill_batch_slots: config::default_backfill_batch_slots(),
        event_filter: config::EventFilterConfig::default(),
    }
}

#[tokio::test]
async fn audit_7_a_failed_cursor_read_is_reported_and_retried_not_a_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config();
    let home = dir.path().join(format!("rocksdb-{}", config.channel_id));
    {
        let db = storage::indexer::RocksDBIO::open_or_create(
            &home,
            &testnet_initial_state::initial_state().with_zone([1; 32]),
        )
        .expect("create db");
        db.put_zone_sdk_indexer_cursor_bytes(b"not a slot")
            .expect("write cursor");
    }

    // Startup itself succeeds: the store opens and the chain check is skipped
    // on an empty store.
    let core = IndexerCore::open(config, dir.path()).expect("open core");
    assert!(core.store.get_zone_cursor().is_err(), "the cursor read fails");
    assert_eq!(core.status().sync.state, status::IndexerSyncState::Starting);

    // The ingest loop: expected to report the store error and retry.
    let mut stream = std::pin::pin!(core.subscribe_parse_block_stream());
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), stream.next()).await;
    assert_eq!(
        core.status().sync.state,
        status::IndexerSyncState::Error,
        "a store error is reported through the status and retried"
    );
}
