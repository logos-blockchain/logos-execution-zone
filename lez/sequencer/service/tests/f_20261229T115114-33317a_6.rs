use sequencer_service::{CONFIG_FILE, StartArgs, setup};

#[test]
fn start_without_creation_flag_drops_home_genesis() {
    let home = std::env::temp_dir().join(format!("audit6-{}", rand::random::<u64>()));
    let template = include_str!("../networks/local.json");
    let key = "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26";
    setup(&home, template, key, false).unwrap();
    // Install the shipped config directly. Neither setup nor start opted into creation.
    std::fs::write(home.join(CONFIG_FILE), template).unwrap();
    let args = StartArgs::from_json(home.clone(), "{}").unwrap();
    assert!(!args.create_channel);
    let cfg = args.load_config().unwrap();
    std::fs::remove_dir_all(home).unwrap();
    assert!(
        cfg.genesis.is_none(),
        "start retained creation parameters without --create-channel"
    );
}
