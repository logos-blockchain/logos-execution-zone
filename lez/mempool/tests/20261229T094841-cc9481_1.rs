//! Finding 20261229T094841-cc9481/1.
//!
//! Spec (Mempool): "In-memory bounded queue with configurable max size (`mempool_max_size`)".
//!
//! `MemPool::push_front` writes to an unbounded `front_buffer` beside the bounded channel. The
//! sequencer pops a transaction (freeing a channel slot), and re-queues it with `push_front` when
//! it defers it or when publishing fails; between turns `try_push` (RPC / gossip ingest) refills
//! the freed channel slot. The queue then holds more than `mempool_max_size` entries.

use mempool::MemPool;

#[test]
fn the_mempool_never_holds_more_than_its_max_size() {
    const MAX_SIZE: usize = 2;
    let mut pool = MemPool::<u64>::new(MAX_SIZE);

    // A full mempool.
    pool.handle().try_push(1).unwrap();
    pool.handle().try_push(2).unwrap();

    // A production turn pops both and defers them (or its publish fails): they go back in front,
    // in their original order, as `build_block_from` / `run_production_turn` do.
    let popped = [pool.pop().unwrap(), pool.pop().unwrap()];
    for item in popped.into_iter().rev() {
        pool.push_front(item);
    }

    // Between turns, RPC submissions see free channel capacity and are accepted.
    let accepted_after_requeue = [3, 4]
        .into_iter()
        .filter(|item| pool.handle().try_push(*item).is_ok())
        .count();

    assert!(
        pool.len() <= MAX_SIZE,
        "bounded queue of max size {MAX_SIZE} holds {} entries ({} submissions accepted after the \
         re-queue)",
        pool.len(),
        accepted_after_requeue
    );
}
