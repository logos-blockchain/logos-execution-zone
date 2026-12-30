//! Finding 20261229T094841-cc9481/3.
//!
//! Spec (Mempool): "deferred transactions ... are re-queued at the front in their original order".
//!
//! `MemPool::push_front` is LIFO. Every re-queue in `build_block_from` that preserves order walks
//! its list in reverse first (`deferred_withdrawals.into_iter().rev()`, `included...rev()`), but
//! the `system_upgrader` candidates taken from the mempool (approved changes a reorg returned)
//! are pushed front in forward order: in the size-deferral branch of the candidate loop
//! (`push_front` then `continue`, once per candidate) and in the trailing
//! `for (origin, tx, _) in candidates { push_front }`. Two or more returned changes come back
//! reversed.
//!
//! This test replays those exact call sequences against `MemPool` (the order is decided by the
//! mempool's LIFO front buffer together with the forward loop), since `build_block_from` is
//! private and needs approved system changes to stage end to end.

use mempool::MemPool;

#[test]
fn deferred_system_upgrader_candidates_return_in_their_original_order() {
    let mut pool = MemPool::<&'static str>::new(16);
    pool.handle().try_push("upgrade-1").unwrap();
    pool.handle().try_push("upgrade-2").unwrap();
    pool.handle().try_push("user").unwrap();

    // The mempool loop pops every `system_upgrader` tx into `upgrade_candidates`, in order.
    let mut upgrade_candidates = Vec::new();
    while let Some(tx) = pool.pop() {
        if tx.starts_with("upgrade") {
            upgrade_candidates.push(tx);
        } else {
            // the user tx is deferred (block full): pushed front, then `break`
            pool.push_front(tx);
            break;
        }
    }

    // Candidate loop: each one that does not fit is pushed front and the loop `continue`s;
    // leftovers are pushed front by `for (origin, tx, _) in candidates`. Both walk forward.
    for tx in upgrade_candidates {
        pool.push_front(tx);
    }

    let order: Vec<_> = std::iter::from_fn(|| pool.pop()).collect();
    let upgrades: Vec<_> = order
        .iter()
        .copied()
        .filter(|tx| tx.starts_with("upgrade"))
        .collect();
    assert_eq!(
        upgrades,
        vec!["upgrade-1", "upgrade-2"],
        "re-queued system_upgrader changes lost their original order (queue now {order:?})"
    );
}
