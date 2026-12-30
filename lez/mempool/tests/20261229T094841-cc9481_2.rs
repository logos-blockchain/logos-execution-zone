//! Finding 20261229T094841-cc9481/2.
//!
//! Spec (Mempool): "In-memory bounded queue with configurable max size (`mempool_max_size`)".
//!
//! `SequencerConfig` accepts `mempool_max_size: 0` with no validation, and the executor passes it
//! straight to `MemPool::new`, which hands it to `tokio::sync::mpsc::channel` — which panics on a
//! zero buffer. The node aborts while bringing the executor online instead of refusing the config
//! (or running a zero-capacity mempool that rejects every submission with -31900).

use mempool::MemPool;

#[test]
fn a_zero_max_size_does_not_panic() {
    let built = std::panic::catch_unwind(|| MemPool::<u64>::new(0));
    assert!(
        built.is_ok(),
        "MemPool::new(0) panicked instead of building a mempool that is always full"
    );
}
