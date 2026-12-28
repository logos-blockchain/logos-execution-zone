use metrics::{Counter, Unit, counter, gauge};

use crate::names;

/// Initialize metrics.
pub fn init(admission_queue_capacity: usize) {
    record_connected_peers(0);
    record_mesh_peers(0);
    record_admission_queue_size(0);
    record_admission_queue_capacity(admission_queue_capacity);
    admission_queue_overflow_total_counter().increment(0);
}

pub fn record_connected_peers(count: usize) {
    gauge!(
        description: "Peers with an open gossip connection",
        unit: Unit::Count,
        names::GOSSIP_CONNECTED_PEERS
    )
    .set(f64::from(u32::try_from(count).unwrap_or(u32::MAX)));
}

pub fn record_mesh_peers(count: usize) {
    gauge!(
        description: "Peers in the gossip mesh of the transaction topic",
        unit: Unit::Count,
        names::GOSSIP_MESH_PEERS
    )
    .set(f64::from(u32::try_from(count).unwrap_or(u32::MAX)));
}

/// Gossiped transactions sent to the node and awaiting its verdict.
pub fn record_admission_queue_size(size: usize) {
    gauge!(
        description: "Gossiped transactions awaiting the node's verdict",
        unit: Unit::Count,
        names::GOSSIP_ADMISSION_QUEUE_SIZE
    )
    .set(f64::from(u32::try_from(size).unwrap_or(u32::MAX)));
}

fn record_admission_queue_capacity(capacity: usize) {
    gauge!(
        description: "Gossiped transactions that may await the node's verdict at once",
        unit: Unit::Count,
        names::GOSSIP_ADMISSION_QUEUE_CAPACITY
    )
    .set(f64::from(u32::try_from(capacity).unwrap_or(u32::MAX)));
}

fn admission_queue_overflow_total_counter() -> Counter {
    counter!(
        description: "Gossiped transactions ignored because the admission queue was full",
        unit: Unit::Count,
        names::GOSSIP_ADMISSION_QUEUE_OVERFLOW_TOTAL
    )
}

pub fn increment_admission_queue_overflow_total() {
    admission_queue_overflow_total_counter().increment(1);
}
