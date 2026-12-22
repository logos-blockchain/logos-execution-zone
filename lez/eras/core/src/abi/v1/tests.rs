use std::{any::type_name, fmt::Debug};

use super::*;

/// Bytes on a line of hex.
const LINE_BYTES: usize = 32;

/// Pins ABI version 1. Libraries of past eras speak it: once one ships, never accept a change to
/// this snapshot, and add a new version instead.
#[test]
fn abi_v1_never_changes() {
    let tip = Tip {
        block_id: 0x0102_0304_0506_0708,
        hash: [0xaa; 32],
    };
    let mut text = vec![
        format!("VERSION: {VERSION}"),
        format!("OK: {OK}, FAILED: {FAILED}, RETRYABLE: {RETRYABLE}"),
        symbol::<OpenPreGenesisFn>(OPEN_PRE_GENESIS_SYMBOL),
        symbol::<ImportStateFn>(IMPORT_STATE_SYMBOL),
        symbol::<MigrateFromPreviousFn>(MIGRATE_FROM_PREVIOUS_SYMBOL),
        symbol::<StateCloneFn>(STATE_CLONE_SYMBOL),
        symbol::<StateFreeFn>(STATE_FREE_SYMBOL),
        symbol::<StateSummaryFn>(STATE_SUMMARY_SYMBOL),
        symbol::<BlockSummaryFn>(BLOCK_SUMMARY_SYMBOL),
        symbol::<ApplyBlockFn>(APPLY_BLOCK_SYMBOL),
        symbol::<ExportStateFn>(EXPORT_STATE_SYMBOL),
    ];
    text.extend([
        payload("Tip", &tip),
        payload(
            "StateSummary before genesis",
            &StateSummary {
                finality_depth: None,
            },
        ),
        payload(
            "StateSummary",
            &StateSummary {
                finality_depth: Some(0x0102_0304_0506_0708),
            },
        ),
        payload(
            "BlockSummary",
            &BlockSummary {
                block_id: 0x0102_0304_0506_0708,
                hash: [0xaa; 32],
                prev_block_hash: [0xbb; 32],
                deposit_op_ids: vec![[0x11; 32], [0x22; 32]],
                release_keys: vec![[0x33; 32]],
            },
        ),
        payload(
            "ApplyInput before genesis",
            &ApplyInput {
                tip: None,
                block: vec![1, 2, 3],
                deposits: Vec::new(),
                finally_absent_keys: None,
            },
        ),
        payload(
            "ApplyInput on a tip",
            &ApplyInput {
                tip: Some(tip),
                block: vec![1, 2, 3],
                deposits: vec![Deposit {
                    op_id: [0x11; 32],
                    source_tx_hash: [0x44; 32],
                    amount: 0x0102_0304_0506_0708,
                    metadata: vec![4, 5],
                }],
                finally_absent_keys: Some(vec![[0x33; 32]]),
            },
        ),
    ]);

    insta::with_settings!({
        snapshot_path => "../snapshots",
        prepend_module_to_snapshot => false,
        omit_expression => true,
    }, {
        insta::assert_snapshot!("abi_v1", text.join("\n"));
    });
}

fn symbol<T>(name: &[u8]) -> String {
    format!("{}: {}", String::from_utf8_lossy(name), type_name::<T>())
}

/// The borsh bytes of `value` in hex, after checking they decode back to it.
fn payload<T: BorshSerialize + BorshDeserialize + PartialEq + Debug>(
    name: &str,
    value: &T,
) -> String {
    let bytes = borsh::to_vec(value).expect("payloads encode");
    assert_eq!(
        &T::try_from_slice(&bytes).expect("payloads decode"),
        value,
        "{name} decodes as encoded"
    );
    let mut lines = vec![format!("{name}:")];
    lines.extend(
        bytes
            .chunks(LINE_BYTES)
            .map(|line| format!("  {}", hex::encode(line))),
    );
    lines.join("\n")
}
