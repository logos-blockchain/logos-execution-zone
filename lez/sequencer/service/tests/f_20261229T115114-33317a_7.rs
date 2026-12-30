use sequencer_service::{CONFIG_FILE, SequencerConfig, setup};

#[test]
fn setup_refuses_short_nonzero_refund_window() {
    let home = std::env::temp_dir().join(format!("audit7-{}", rand::random::<u64>()));
    let mut cfg: serde_json::Value =
        serde_json::from_str(include_str!("../networks/local.json")).unwrap();
    let key = "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26";
    cfg["bedrock_config"]["stale_refund_slots"] = 50.into();
    setup(&home, &cfg.to_string(), key, false).unwrap();
    SequencerConfig::from_path(&home.join(CONFIG_FILE)).unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    cfg["bedrock_config"]["stale_refund_slots"] = 49.into();
    let accepted = setup(&home, &cfg.to_string(), key, false).is_ok();
    if accepted {
        let err = SequencerConfig::from_path(&home.join(CONFIG_FILE)).unwrap_err();
        assert!(err.to_string().contains("stale_refund_slots"));
    }
    if home.exists() {
        std::fs::remove_dir_all(home).unwrap();
    }
    assert!(
        !accepted,
        "setup installed stale_refund_slots=49 and start refused the resulting file"
    );
}
