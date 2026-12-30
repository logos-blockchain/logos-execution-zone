use sequencer_core::config::SequencerConfig;
use serde_json::{Value, json};

#[test]
fn refuse_unknown_field_in_genesis_pda_recipient() {
    let mut cfg: Value =
        serde_json::from_str(include_str!("../../service/networks/local.json")).unwrap();
    cfg["genesis"]["actions"] = json!([{"supply_account":{
        "balance": 10000000000000u64,
        "recipient":{"identified":{"pda":{
            "program":"44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
            "seed": (vec![7u8; 32])
        }}}
    }}]);
    SequencerConfig::from_json(&cfg.to_string()).expect("valid PDA recipient");
    cfg["genesis"]["actions"][0]["supply_account"]["recipient"]["identified"]["pda"]["bump"] =
        json!(1);
    assert!(
        SequencerConfig::from_json(&cfg.to_string()).is_err(),
        "unknown recipient.identified.pda.bump was ignored"
    );
}
