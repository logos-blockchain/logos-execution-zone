//! Proof for finding 20261229T115114-33317a/1.
//!
//! Spec, Serialization > Configuration files: "Sequencer and indexer configuration files are
//! JSON. [...] Unknown fields are refused." The `gossip` section is part of the sequencer
//! config, yet `GossipConfig` has no `deny_unknown_fields`, so a misspelt key inside it loads.

use sequencer_core::config::SequencerConfig;

const BASE: &str = r#"{
    "home": ".",
    "max_num_tx_in_block": 20,
    "mempool_max_size": 1000,
    "block_create_timeout": "15s",
    "retry_pending_blocks_timeout": "5s",
    "bedrock_config": {
        "channel_id": "0101010101010101010101010101010101010101010101010101010101010101",
        "node_url": "http://localhost:18080"
    },
    "gossip": GOSSIP
}"#;

#[test]
fn well_formed_gossip_section_loads() {
    let json = BASE.replace(
        "GOSSIP",
        r#"{ "listen_addr": "/ip4/0.0.0.0/udp/0/quic-v1", "bootstrap_peers": [] }"#,
    );
    SequencerConfig::from_json(&json).expect("baseline config must load");
}

#[test]
fn unknown_field_in_gossip_is_refused() {
    // `bootstrap_peer` (singular) is a typo of `bootstrap_peers`: the operator's peers are
    // silently dropped and the node starts with none.
    let json = BASE.replace(
        "GOSSIP",
        r#"{ "listen_addr": "/ip4/0.0.0.0/udp/0/quic-v1",
             "bootstrap_peer": ["/ip4/10.0.0.1/udp/3000/quic-v1"] }"#,
    );
    let result = SequencerConfig::from_json(&json);
    assert!(
        result.is_err(),
        "spec: unknown fields are refused, but `gossip.bootstrap_peer` was accepted: {:?}",
        result.map(|c| c.gossip)
    );
}
