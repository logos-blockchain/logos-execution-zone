//! Proof for finding 20261229T100539-48f1b8/3.
//!
//! Spec (Block production): "`block_create_timeout` must be shorter than the channel's
//! `posting_timeout`, or a healthy sequencer loses its turn between its own blocks."
//!
//! Only a config that carries `genesis` is checked. A joining node's config (no `genesis`) is
//! accepted with any `block_create_timeout`, and the executor's startup check
//! (`check_startup_channel_params`, called from `OnlineState::start`) only logs a warning when the
//! chain's `posting_timeout` is not above it, so such a node starts and produces anyway.

use sequencer_core::config::{self, SequencerConfig};

fn joining_config_json(block_create_timeout: &str) -> String {
    format!(
        r#"{{
            "home": "/tmp/unused",
            "max_num_tx_in_block": 20,
            "mempool_max_size": 1000,
            "block_create_timeout": "{block_create_timeout}",
            "retry_pending_blocks_timeout": "4m",
            "bedrock_config": {{
                "channel_id": "0000000000000000000000000000000000000000000000000000000000000000",
                "node_url": "http://localhost:1"
            }}
        }}"#
    )
}

#[test]
fn a_block_create_timeout_not_under_posting_timeout_is_refused() {
    let posting_timeout = config::default_channel_params().posting_timeout;
    // Far past any posting timeout the chain's default params carry.
    let too_slow = format!("{}s", u64::from(posting_timeout) * 10);
    let params = config::default_channel_params();

    // The rule as the code itself states it.
    let slow = std::time::Duration::from_secs(u64::from(posting_timeout) * 10);
    assert!(!config::keeps_turn(&params, slow), "setup: the timeout must break the rule");

    let parsed = SequencerConfig::from_json(&joining_config_json(&too_slow));
    println!(
        "posting_timeout = {posting_timeout}s, block_create_timeout = {too_slow}, joining config accepted = {}",
        parsed.is_ok()
    );
    assert!(
        parsed.is_err(),
        "a config whose block_create_timeout ({too_slow}) is not shorter than posting_timeout \
         ({posting_timeout}s) was accepted"
    );
}
