use borsh::{BorshDeserialize, io::Read as _};
use lee_core::{FeeFallback, ProvenExecution, ProvenFee, execution_state::Boundary};

use crate::{
    PrivacyPreservingTransaction,
    error::LeeError,
    privacy_preserving_transaction::{Message, WitnessSet},
};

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

    /// [`Self::from_bytes`] for a transaction submitted to this node, refusing a boundary of more
    /// than [`MAX_BOUNDARY_STEPS`] before its steps are decoded.
    pub fn from_ingress_bytes(mut bytes: &[u8]) -> Result<Self, LeeError> {
        let reader = &mut bytes;
        let message = Message {
            public_context: decode(reader)?,
            execution: ProvenExecution {
                boundary: bounded_boundary(reader)?,
                async_messages: decode(reader)?,
                recovery_bindings: decode(reader)?,
                public_root: decode(reader)?,
                private_actions: decode(reader)?,
                validity: decode(reader)?,
                program_image_claims: decode(reader)?,
                proven_fee: bounded_option(reader, |reader| {
                    Ok(ProvenFee {
                        refund_to: decode(reader)?,
                        tip: decode(reader)?,
                        fallback: bounded_option(reader, |reader| {
                            Ok(FeeFallback {
                                nullifier: decode(reader)?,
                                root: decode(reader)?,
                                commitment: decode(reader)?,
                                ciphertext: decode(reader)?,
                                boundary: bounded_boundary(reader)?,
                            })
                        })?,
                    })
                })?,
            },
            nonces: decode(reader)?,
            fee: decode(reader)?,
            admission_evidence: decode(reader)?,
        };
        let witness_set: WitnessSet = decode(reader)?;
        if !reader.is_empty() {
            return Err(borsh::io::Error::new(
                borsh::io::ErrorKind::InvalidData,
                "Not all bytes read",
            )
            .into());
        }
        Ok(Self::new(message, witness_set))
    }

    /// The longest boundary the transaction carries, in its execution or its fee fallback.
    #[must_use]
    pub fn longest_boundary(&self) -> usize {
        let execution = &self.message.execution;
        let fallback = execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref())
            .map_or(0, |fallback| fallback.boundary.len());
        execution.boundary.len().max(fallback)
    }
}

fn decode<T: BorshDeserialize>(reader: &mut &[u8]) -> Result<T, LeeError> {
    Ok(T::deserialize_reader(reader)?)
}

fn bounded_boundary(reader: &mut &[u8]) -> Result<Boundary, LeeError> {
    let steps = u32::deserialize_reader(reader)?;
    let len = usize::try_from(steps)
        .ok()
        .filter(|len| *len <= MAX_BOUNDARY_STEPS)
        .ok_or(LeeError::BoundaryTooLong {
            steps,
            max: MAX_BOUNDARY_STEPS,
        })?;
    std::iter::repeat_with(|| decode(reader))
        .take(len)
        .collect()
}

fn bounded_option<T>(
    reader: &mut &[u8],
    some: impl FnOnce(&mut &[u8]) -> Result<T, LeeError>,
) -> Result<Option<T>, LeeError> {
    let mut tag = [0_u8];
    reader.read_exact(&mut tag)?;
    match tag[0] {
        0 => Ok(None),
        1 => some(reader).map(Some),
        _ => Err(borsh::io::Error::new(
            borsh::io::ErrorKind::InvalidData,
            "Invalid Option representation",
        )
        .into()),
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

    fn transaction(steps: usize, fallback_steps: usize) -> PrivacyPreservingTransaction {
        let mut message = message_for_tests();
        message.public_context.authorized_accounts =
            BTreeSet::from([AccountId::new([4; 32]), AccountId::new([5; 32])]);
        message.public_context.promotions = BTreeSet::from([6, 7, 8]);
        message.execution.boundary = vec![BoundaryStep::EndPrivateSubtree; steps];
        let action = &message.execution.private_actions[0];
        message.execution.proven_fee = Some(ProvenFee {
            refund_to: Some(AccountId::new([9; 32])),
            tip: 11,
            fallback: Some(FeeFallback {
                nullifier: action.nullifier,
                root: [12; 32],
                commitment: action.commitment,
                boundary: vec![BoundaryStep::EndPublicSubtree; fallback_steps],
                ..FeeFallback::default()
            }),
        });
        let witness_set = WitnessSet::from_raw_parts(Vec::new(), Proof(vec![1, 2, 3]));
        PrivacyPreservingTransaction::new(message, witness_set)
    }

    #[test]
    fn ingress_decodes_what_the_canonical_decode_does_within_the_cap() {
        let at_cap = transaction(MAX_BOUNDARY_STEPS, MAX_BOUNDARY_STEPS);
        let mut bytes = at_cap.to_bytes();

        assert_eq!(
            PrivacyPreservingTransaction::from_ingress_bytes(&bytes).unwrap(),
            at_cap
        );
        bytes.push(0);
        assert!(PrivacyPreservingTransaction::from_ingress_bytes(&bytes).is_err());
    }

    #[test]
    fn ingress_refuses_a_boundary_the_canonical_decode_accepts() {
        for over_cap in [
            transaction(MAX_BOUNDARY_STEPS + 1, 0),
            transaction(0, MAX_BOUNDARY_STEPS + 1),
        ] {
            assert!(
                PrivacyPreservingTransaction::from_ingress_bytes(&over_cap.to_bytes()).is_err()
            );
            assert_eq!(
                borsh::from_slice::<PrivacyPreservingTransaction>(&over_cap.to_bytes()).unwrap(),
                over_cap
            );
            assert_eq!(over_cap.longest_boundary(), MAX_BOUNDARY_STEPS + 1);
        }
    }
}
