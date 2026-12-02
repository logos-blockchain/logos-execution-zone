use borsh::BorshDeserialize as _;
use lee_core::execution_state::PublicExecutionContext;

use crate::{PrivacyPreservingTransaction, error::LeeError};

/// A one byte step decodes to about 200 bytes, so the byte cap alone does not bound memory.
/// Blocks are decoded without it.
pub const MAX_BOUNDARY_STEPS: usize = 1024;

impl PrivacyPreservingTransaction {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&self).expect("Autoderived borsh serialization failure")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeeError> {
        Ok(borsh::from_slice(bytes)?)
    }

    /// [`Self::from_bytes`] for a transaction submitted to this node, refusing more than
    /// [`MAX_BOUNDARY_STEPS`] before the boundary is decoded.
    pub fn from_ingress_bytes(bytes: &[u8]) -> Result<Self, LeeError> {
        // Relies on the wire layout: the boundary length directly follows the public context.
        let mut rest = bytes;
        PublicExecutionContext::deserialize(&mut rest)?;
        let steps = u32::deserialize(&mut rest)?;
        if usize::try_from(steps).map_or(true, |steps| steps > MAX_BOUNDARY_STEPS) {
            return Err(LeeError::BoundaryTooLong {
                steps,
                max: MAX_BOUNDARY_STEPS,
            });
        }
        Self::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::{account::AccountId, execution_state::BoundaryStep};

    use super::*;
    use crate::privacy_preserving_transaction::{
        WitnessSet, circuit::Proof, message::tests::message_for_tests,
    };

    fn transaction(steps: usize) -> PrivacyPreservingTransaction {
        let mut message = message_for_tests();
        message.public_context.authorized_accounts =
            BTreeSet::from([AccountId::new([4; 32]), AccountId::new([5; 32])]);
        message.public_context.promotions = BTreeSet::from([6, 7, 8]);
        message.execution.boundary = vec![BoundaryStep::EndPrivateSubtree; steps];
        let witness_set = WitnessSet::from_raw_parts(Vec::new(), Proof(vec![1, 2, 3]));
        PrivacyPreservingTransaction::new(message, witness_set)
    }

    #[test]
    fn ingress_refuses_a_boundary_the_canonical_decode_accepts() {
        let at_cap = transaction(MAX_BOUNDARY_STEPS);
        let over_cap = transaction(MAX_BOUNDARY_STEPS + 1);

        assert_eq!(
            PrivacyPreservingTransaction::from_ingress_bytes(&at_cap.to_bytes()).unwrap(),
            at_cap
        );
        assert!(PrivacyPreservingTransaction::from_ingress_bytes(&over_cap.to_bytes()).is_err());
        assert_eq!(
            borsh::from_slice::<PrivacyPreservingTransaction>(&over_cap.to_bytes()).unwrap(),
            over_cap
        );
    }
}
