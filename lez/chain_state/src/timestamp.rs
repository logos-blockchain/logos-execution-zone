//! Bounds on a block's timestamp, in milliseconds since the Unix epoch.
//!
//! A block's timestamp is its producer's wall clock, and programs act on it through validity
//! windows and clock reads. Two consensus rules keep it near real time:
//!
//! 1. It is strictly greater than its parent's timestamp (checked in
//!    [`crate::apply::apply_judged_block_to_state`] on every tier).
//! 2. Once final, it lies within [`MAX_LAG_OF_L1_SLOT_MS`] before and [`MAX_LEAD_OF_L1_SLOT_MS`]
//!    after the start of the L1 slot its inscription finalized in (checked by the final tier).
//!
//! Both read only chain data, so every node, one syncing much later included, reaches the same
//! verdict. A block breaking either is invalid and skipped, but its producer is not blamed: an
//! honest sequencer with a bad clock produces such blocks, and no malice is assumed.

use std::{num::NonZero, time::Duration};

use lee::GENESIS_BLOCK_ID;
use lee_core::Timestamp;
use logos_blockchain_zone_sdk::node_types::TimeInfo;

use crate::ingest_error::BlockIngestError;

/// How far a block's timestamp may be ahead of the start of the L1 slot it finalized in.
///
/// The block is built before it lands, so this only has to cover the producer's clock skew and the
/// slot's own length.
pub const MAX_LEAD_OF_L1_SLOT_MS: u64 = 30_000;

/// How far a block's timestamp may be behind the start of the L1 slot it finalized in.
///
/// It covers the time from building the block to landing it, resubmissions included.
pub const MAX_LAG_OF_L1_SLOT_MS: u64 = 3_600_000;

/// How far ahead of this node's clock a parent's timestamp may be before the producer warns.
///
/// Either its clock or the parent's is off. Local only: no block is refused for it.
pub const MAX_LEAD_OF_LOCAL_CLOCK_MS: u64 = 30_000;

const NANOS_PER_MILLI: u128 = 1_000_000;

/// When each L1 slot starts, from the L1's genesis time and era schedule.
///
/// Mirrors the L1's own `EraSchedule::checked_time_of`: an era after genesis starts where the slots
/// of the era before it, at that era's epoch length and slot duration, run out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotClock {
    /// Oldest first; the first starts at slot 0.
    eras: Vec<EraStart>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EraStart {
    first_slot: u64,
    /// Nanoseconds since the Unix epoch.
    start_ns: u128,
    slot_ns: u128,
}

/// Why an L1 era schedule gives no [`SlotClock`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SlotClockError {
    #[error("The L1 era schedule has no era starting at epoch 0")]
    NoGenesisEra,
    #[error("The L1 genesis time is before the Unix epoch")]
    GenesisBeforeUnixEpoch,
    #[error("An L1 era has a zero slot duration")]
    ZeroSlotDuration,
    #[error("The L1 era schedule overflows")]
    Overflow,
}

impl SlotClock {
    /// The clock of an L1 starting at `genesis_ms`, whose eras each start at an epoch, given with
    /// their slot duration and epoch length. The first must start at epoch 0.
    pub fn from_eras(
        genesis_ms: u64,
        eras: impl IntoIterator<Item = (u32, Duration, NonZero<u64>)>,
    ) -> Result<Self, SlotClockError> {
        let mut eras = eras.into_iter();
        let (first_epoch, slot_duration, mut slots_per_epoch) =
            eras.next().ok_or(SlotClockError::NoGenesisEra)?;
        if first_epoch != 0 {
            return Err(SlotClockError::NoGenesisEra);
        }
        let mut era_first_epoch = first_epoch;
        let mut starts = vec![EraStart {
            first_slot: 0,
            start_ns: u128::from(genesis_ms)
                .checked_mul(NANOS_PER_MILLI)
                .ok_or(SlotClockError::Overflow)?,
            slot_ns: slot_nanos(slot_duration)?,
        }];
        for (next_first_epoch, next_slot_duration, next_slots_per_epoch) in eras {
            let era = *starts.last().expect("a clock has its genesis era");
            let slots_in_era = u64::from(
                next_first_epoch
                    .checked_sub(era_first_epoch)
                    .filter(|epochs| *epochs > 0)
                    .ok_or(SlotClockError::Overflow)?,
            )
            .checked_mul(slots_per_epoch.get())
            .ok_or(SlotClockError::Overflow)?;
            starts.push(EraStart {
                first_slot: era
                    .first_slot
                    .checked_add(slots_in_era)
                    .ok_or(SlotClockError::Overflow)?,
                start_ns: era
                    .slot_ns
                    .checked_mul(u128::from(slots_in_era))
                    .and_then(|span| era.start_ns.checked_add(span))
                    .ok_or(SlotClockError::Overflow)?,
                slot_ns: slot_nanos(next_slot_duration)?,
            });
            era_first_epoch = next_first_epoch;
            slots_per_epoch = next_slots_per_epoch;
        }
        Ok(Self { eras: starts })
    }

    /// When `slot` starts, in milliseconds since the Unix epoch, rounded down. `None` if it does
    /// not fit.
    #[must_use]
    pub fn slot_start_ms(&self, slot: u64) -> Option<u64> {
        let era = self
            .eras
            .iter()
            .rev()
            .find(|era| era.first_slot <= slot)
            .expect("the genesis era starts at slot 0");
        let into_era = u128::from(slot.checked_sub(era.first_slot)?);
        let start_ns = era
            .start_ns
            .checked_add(era.slot_ns.checked_mul(into_era)?)?;
        u64::try_from(start_ns.checked_div(NANOS_PER_MILLI)?).ok()
    }
}

impl TryFrom<&TimeInfo> for SlotClock {
    type Error = SlotClockError;

    fn try_from(info: &TimeInfo) -> Result<Self, Self::Error> {
        let genesis_ns = info.genesis_time.unix_timestamp_nanos();
        let genesis_ms = genesis_ns
            .checked_div(1_000_000)
            .and_then(|ms| u64::try_from(ms).ok())
            .ok_or(SlotClockError::GenesisBeforeUnixEpoch)?;
        Self::from_eras(
            genesis_ms,
            info.era_timings
                .iter()
                .map(|(epoch, timing)| (*epoch, timing.slot_duration, timing.slots_per_epoch)),
        )
    }
}

const fn slot_nanos(slot_duration: Duration) -> Result<u128, SlotClockError> {
    let nanos = slot_duration.as_nanos();
    if nanos == 0 {
        return Err(SlotClockError::ZeroSlotDuration);
    }
    Ok(nanos)
}

/// Rule 1: a block's timestamp is strictly greater than its parent's. Genesis has no parent.
pub const fn check_follows_parent(
    block_id: u64,
    timestamp: Timestamp,
    parent: Timestamp,
) -> Result<(), BlockIngestError> {
    if block_id == GENESIS_BLOCK_ID || timestamp > parent {
        return Ok(());
    }
    Err(BlockIngestError::TimestampNotIncreasing {
        parent,
        got: timestamp,
    })
}

/// Rule 2: a final block's timestamp is near the start of the L1 slot its inscription finalized
/// in. Genesis is exempt: it can be inscribed long after it is built.
pub fn check_near_l1_slot(
    block_id: u64,
    timestamp: Timestamp,
    slot: u64,
    slot_start_ms: u64,
) -> Result<(), BlockIngestError> {
    let earliest = slot_start_ms.saturating_sub(MAX_LAG_OF_L1_SLOT_MS);
    let latest = slot_start_ms.saturating_add(MAX_LEAD_OF_L1_SLOT_MS);
    if block_id == GENESIS_BLOCK_ID || (earliest..=latest).contains(&timestamp) {
        return Ok(());
    }
    Err(BlockIngestError::TimestampOffL1Slot {
        timestamp,
        slot,
        slot_start: slot_start_ms,
    })
}

/// The timestamp for a block on a parent stamped `parent`, from this node's clock reading
/// `now_ms`: never at or below the parent's, so a clock that stepped back still passes rule 1.
#[must_use]
pub fn next_block_timestamp(now_ms: Timestamp, parent: Timestamp) -> Timestamp {
    now_ms.max(parent.saturating_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn per_epoch(slots: u64) -> NonZero<u64> {
        NonZero::new(slots).unwrap()
    }

    #[test]
    fn a_single_era_counts_slots_from_genesis() {
        let clock =
            SlotClock::from_eras(1_000, [(0, Duration::from_secs(2), per_epoch(10))]).unwrap();

        assert_eq!(clock.slot_start_ms(0), Some(1_000));
        assert_eq!(clock.slot_start_ms(1), Some(3_000));
        assert_eq!(clock.slot_start_ms(25), Some(51_000));
    }

    #[test]
    fn a_later_era_starts_where_the_slots_of_the_one_before_run_out() {
        // Era 0: epochs 0..3 of 10 two-second slots, so slots 0..30 over 60 s.
        // Era 1: from epoch 3, so slot 30 at 61 s, in 500 ms slots.
        let clock = SlotClock::from_eras(
            1_000,
            [
                (0, Duration::from_secs(2), per_epoch(10)),
                (3, Duration::from_millis(500), per_epoch(4)),
            ],
        )
        .unwrap();

        assert_eq!(clock.slot_start_ms(29), Some(59_000));
        assert_eq!(clock.slot_start_ms(30), Some(61_000));
        assert_eq!(clock.slot_start_ms(32), Some(62_000));
    }

    #[test]
    fn sub_millisecond_slots_accumulate_exactly() {
        let clock =
            SlotClock::from_eras(0, [(0, Duration::from_micros(1_500), per_epoch(1))]).unwrap();

        assert_eq!(clock.slot_start_ms(1), Some(1));
        assert_eq!(clock.slot_start_ms(2), Some(3));
    }

    #[test]
    fn a_schedule_without_a_genesis_era_is_refused() {
        assert_eq!(
            SlotClock::from_eras(0, []),
            Err(SlotClockError::NoGenesisEra)
        );
        assert_eq!(
            SlotClock::from_eras(0, [(1, Duration::from_secs(1), per_epoch(1))]),
            Err(SlotClockError::NoGenesisEra)
        );
        assert_eq!(
            SlotClock::from_eras(0, [(0, Duration::ZERO, per_epoch(1))]),
            Err(SlotClockError::ZeroSlotDuration)
        );
    }

    #[test]
    fn a_timestamp_must_exceed_its_parents() {
        assert!(check_follows_parent(5, 101, 100).is_ok());
        for got in [100, 99] {
            assert!(matches!(
                check_follows_parent(5, got, 100),
                Err(BlockIngestError::TimestampNotIncreasing { parent: 100, .. })
            ));
        }
        assert!(check_follows_parent(GENESIS_BLOCK_ID, 0, 0).is_ok());
    }

    #[test]
    fn a_final_timestamp_must_be_near_its_slot() {
        let start = 10_000_000;
        for ok in [
            start - MAX_LAG_OF_L1_SLOT_MS,
            start,
            start + MAX_LEAD_OF_L1_SLOT_MS,
        ] {
            assert!(check_near_l1_slot(5, ok, 7, start).is_ok(), "{ok}");
        }
        for off in [
            start - MAX_LAG_OF_L1_SLOT_MS - 1,
            start + MAX_LEAD_OF_L1_SLOT_MS + 1,
        ] {
            assert!(
                matches!(
                    check_near_l1_slot(5, off, 7, start),
                    Err(BlockIngestError::TimestampOffL1Slot { slot: 7, .. })
                ),
                "{off}"
            );
        }
        assert!(check_near_l1_slot(GENESIS_BLOCK_ID, 0, 7, start).is_ok());
    }

    #[test]
    fn the_next_timestamp_never_falls_to_the_parents() {
        assert_eq!(next_block_timestamp(500, 100), 500);
        assert_eq!(next_block_timestamp(100, 100), 101);
        assert_eq!(next_block_timestamp(50, 100), 101);
    }
}
