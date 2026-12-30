//! Proof for finding 20261229T115114-33317a/3.
//!
//! Spec, Serialization > Configuration files: "Unknown fields are refused." The indexer's
//! `bedrock_config` (`ClientConfig`) and the `auth` inside it (`common::config::BasicAuth`) have
//! no `deny_unknown_fields`, so a misspelt key inside them loads.

use indexer_core::config::IndexerConfig;

fn config(bedrock_config: &str) -> String {
    format!(
        r#"{{
    "consensus_info_polling_interval": "1s",
    "bedrock_config": {bedrock_config},
    "channel_id": "0101010101010101010101010101010101010101010101010101010101010101"
}}"#
    )
}

#[test]
fn well_formed_bedrock_config_loads() {
    serde_json::from_str::<IndexerConfig>(&config(
        r#"{ "addr": "http://localhost:18080", "auth": { "username": "u", "password": "p" } }"#,
    ))
    .expect("baseline config must load");
}

#[test]
fn unknown_field_in_bedrock_config_is_refused() {
    // `auth_token` is not a field: the node runs unauthenticated without a word.
    let result = serde_json::from_str::<IndexerConfig>(&config(
        r#"{ "addr": "http://localhost:18080", "auth_token": "secret" }"#,
    ));
    assert!(
        result.is_err(),
        "spec: unknown fields are refused, but `bedrock_config.auth_token` was accepted"
    );
}

#[test]
fn unknown_field_in_auth_is_refused() {
    // `pasword` typo: the password is dropped and `auth.password` is `None`.
    let result = serde_json::from_str::<IndexerConfig>(&config(
        r#"{ "addr": "http://localhost:18080", "auth": { "username": "u", "pasword": "p" } }"#,
    ));
    assert!(
        result.is_err(),
        "spec: unknown fields are refused, but `bedrock_config.auth.pasword` was accepted: {:?}",
        result.map(|c| c.bedrock_config.auth)
    );
}
