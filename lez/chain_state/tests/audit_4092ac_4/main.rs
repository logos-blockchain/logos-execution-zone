// 20261228T235256-4092ac/4
use chain_state::{ChainState, ChannelEntry};
use common::{block::BedrockStatus, test_utils::produce_dummy_block};
use logos_blockchain_zone_sdk::core::mantle::ops::channel::MsgId;
use testnet_initial_state::initial_state;

#[test]
fn unfinalized_extension_must_have_local_pending_status() {
    let mut chain = ChainState::new(initial_state());
    let mut block = produce_dummy_block(1, None, vec![]);
    block.bedrock_status = BedrockStatus::Finalized;
    assert_eq!(block.recompute_hash(), block.header.hash);
    chain.apply_extension(vec![ChannelEntry {
        msg: MsgId::from([1; 32]),
        parent: MsgId::root(),
        block: Some(block),
        finally_absent_keys: Default::default(),
        final_slot: None,
    }]);
    assert!(chain.final_tip().is_none());
    let held = chain.head_blocks().next().expect("valid pending extension");
    assert!(
        matches!(held.bedrock_status, BedrockStatus::Pending),
        "unfinalized head exposes producer-supplied {:?}",
        held.bedrock_status
    );
}
