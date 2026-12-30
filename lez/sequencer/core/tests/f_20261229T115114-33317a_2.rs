//! Proof for finding 20261229T115114-33317a/2.
//!
//! Spec, Serialization > Configuration files: "Unknown fields are refused." `GenesisConfig`
//! denies unknown fields at its own level, but the `channel_params` it embeds
//! (`sequencer_stake_core::ChannelParams`) and the struct variants of `GenesisAction` do not,
//! so a misspelt key inside the genesis section loads and is ignored.

use sequencer_core::config::SequencerConfig;

fn config(channel_params_extra: &str, action_extra: &str) -> String {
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
            "max_block_size": 1048576,
            "finality_depth": 35{channel_params_extra}
        }},
        "salt": "1111111111111111111111111111111111111111111111111111111111111111",
        "actions": [
            {{
                "supply_private_account": {{
                    "address": "44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
                    "balance": 10000000000000{action_extra}
                }}
            }}
        ]
    }}
}}"#
    )
}

#[test]
fn well_formed_genesis_loads() {
    SequencerConfig::from_json(&config("", "")).expect("baseline config must load");
}

#[test]
fn unknown_field_in_channel_params_is_refused() {
    let result = SequencerConfig::from_json(&config(r#", "posting_timeout_secs": 5"#, ""));
    assert!(
        result.is_err(),
        "spec: unknown fields are refused, but `genesis.channel_params.posting_timeout_secs` \
         was accepted"
    );
}

#[test]
fn unknown_field_in_genesis_action_is_refused() {
    let result = SequencerConfig::from_json(&config("", r#", "memo": "typo""#));
    assert!(
        result.is_err(),
        "spec: unknown fields are refused, but `genesis.actions[0].supply_private_account.memo` \
         was accepted"
    );
}
