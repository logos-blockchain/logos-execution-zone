mod claim_order;
use lee_core::execution_state::PublicPart;
#[test]
fn settle_claim_reply_before_public_root() {
    let (whole, output) = claim_order::run(false);
    let replay = PublicPart::new(
        output.public_context,
        output.execution.public_root,
        output.execution.boundary,
    )
    .unwrap()
    .execute(&mut claim_order::Live)
    .unwrap();
    assert_eq!(
        replay.accounts, whole.accounts,
        "claim reply must write 1 before root writes 2"
    );
}
