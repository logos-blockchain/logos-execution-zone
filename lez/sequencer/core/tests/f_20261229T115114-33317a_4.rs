//! Proof for finding 20261229T115114-33317a/4.
//!
//! Spec, Serialization > Configuration files: "Durations are written as human-readable strings
//! (e.g. `"10s"`), and sizes as byte-size strings (e.g. `"1 MiB"`)." The only size in the
//! sequencer config, `genesis.channel_params.max_block_size`, is a bare `u64` integer: the
//! byte-size string the spec documents is refused.

use sequencer_core::config::SequencerConfig;

fn config(max_block_size: &str) -> String {
    format!(
        r#"{{
    "home": ".",
    "max_num_tx_in_block": 20,
    "mempool_max_size": 1000,
    "block_create_timeout": "15s",
    "retry_pending_blocks_timeout": "5s",
    "bedrock_config": {{
        "channel_id": "0101010101010101010101010101010101010101010101010101010101010101",
        "node_url": "http://localhost:18080"
    }},
    "genesis": {{
        "channel_params": {{
            "minimum_sequencer_stake": 149,
            "posting_timeframe": 300,
            "posting_timeout": 25,
            "max_block_size": {max_block_size},
            "finality_depth": 35
        }},
        "salt": "1111111111111111111111111111111111111111111111111111111111111111"
    }}
}}"#
    )
}

#[test]
fn integer_max_block_size_loads() {
    SequencerConfig::from_json(&config("1048576")).expect("integer size loads");
}

#[test]
fn byte_size_string_max_block_size_loads() {
    let result = SequencerConfig::from_json(&config(r#""1 MiB""#));
    assert!(
        result.is_ok(),
        "spec: sizes are written as byte-size strings (e.g. \"1 MiB\"), but \
         `max_block_size: \"1 MiB\"` was refused: {:?}",
        result.err()
    );
}
