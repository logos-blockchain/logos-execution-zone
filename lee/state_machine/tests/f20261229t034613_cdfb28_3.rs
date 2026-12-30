mod claim_order;
use lee_core::execution_state::BoundaryStep::*;
#[test]
fn claim_segment_precedes_root_segment() {
    let (_, output) = claim_order::run(true);
    let steps = output.execution.boundary;
    assert!(
        matches!(
            steps.as_slice(),
            [
                PrivateToPublic(_),
                EndPublicSubtree,
                PublicToPrivate(_),
                EndPrivateSubtree,
                ..
            ]
        ),
        "claim's empty public segment must close before root's credit, got {steps:?}"
    );
}
