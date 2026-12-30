//! Proof for finding 20261229T112752-12820a/3.
//!
//! Spec (Indexer RPC): for `getBlocks` and `getTransactionsByAccount`, "`limit` is not
//! capped; a page whose response exceeds 10 MiB fails (`-32008`)". The response size is
//! the stated bound on a page. A request whose page is EMPTY (nothing to return) must
//! therefore not cost more than that bound; here the server-side heap use is measured
//! while serving such requests and compared to the 10 MiB response cap.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use indexer_core::{block_store::IndexerStore, event_filter::EventFilter};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const RESPONSE_CAP: usize = 10 * 1024 * 1024;
const LIMIT: u64 = 200_000;

fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CURRENT.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let out = f();
    (out, PEAK.load(Ordering::SeqCst).saturating_sub(base))
}

#[test]
fn an_empty_page_costs_no_more_than_the_response_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = IndexerStore::open_db(dir.path(), [0; 32], Vec::new(), EventFilter::default())
        .expect("open store");

    // getTransactionsByAccount(unknown account, offset 0, limit 2e6): no history.
    let (txs, tx_peak) =
        peak_during(|| store.get_transactions_by_account([7_u8; 32], 0, LIMIT).unwrap());
    assert!(txs.is_empty());

    // getBlocks(before = u64::MAX, limit 2e6) on an empty store: no blocks.
    let (blocks, block_peak) = peak_during(|| store.get_block_batch(Some(u64::MAX), LIMIT).unwrap());
    assert!(blocks.is_empty());

    println!(
        "empty getTransactionsByAccount page peaked at {tx_peak} heap bytes; \
         empty getBlocks page peaked at {block_peak} heap bytes (cap {RESPONSE_CAP})"
    );
    assert!(
        tx_peak <= RESPONSE_CAP,
        "an empty getTransactionsByAccount page allocated {tx_peak} bytes, sized by `limit`"
    );
    assert!(
        block_peak <= RESPONSE_CAP,
        "an empty getBlocks page allocated {block_peak} bytes, sized by `limit`"
    );
}
