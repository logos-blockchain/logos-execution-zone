//! The native part of `signature_program`: writes an account's key state when the signature
//! program's own guest sends `SetKey`.

use lee_core::{
    program::{ReceiveInput, Response, Transition},
    signing_key::{KeyType, RotationCount, SignatureMessage, SignatureState},
};
use thiserror::Error;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKeyError {
    #[error("only the signature program may send to a signature actor")]
    ForeignSender,
    #[error("undecodable signature program message")]
    InvalidMessage,
    #[error("the next key's type may not be rotated to")]
    DisallowedRotation,
    #[error("undecodable signature actor state")]
    InvalidState,
    #[error("rotation count {sent} is not one past the stored count {stored}", sent = .sent.0, stored = .stored.0)]
    StaleRotationCount {
        sent: RotationCount,
        stored: RotationCount,
    },
}

/// Handles a message to an account's signature actor.
pub fn handle_message(input: &ReceiveInput) -> Result<Transition, SetKeyError> {
    // The policy is a parameter so tests can refuse a type while every type is allowed.
    handle_message_with(input, KeyType::is_allowed_rotation_target)
}

fn handle_message_with(
    input: &ReceiveInput,
    is_allowed: impl Fn(KeyType) -> bool,
) -> Result<Transition, SetKeyError> {
    if !input.from_own_program() {
        return Err(SetKeyError::ForeignSender);
    }
    let SignatureMessage::SetKey {
        rotation_count,
        next,
    } = borsh::from_slice(&input.message).map_err(|_err| SetKeyError::InvalidMessage)?;
    if !is_allowed(next.key_type) {
        return Err(SetKeyError::DisallowedRotation);
    }
    let stored = SignatureState::count_of(
        SignatureState::stored(&input.pre_state).map_err(|_err| SetKeyError::InvalidState)?,
    );
    if stored.0.checked_add(1) != Some(rotation_count.0) {
        return Err(SetKeyError::StaleRotationCount {
            sent: rotation_count,
            stored,
        });
    }
    let state = SignatureState {
        key: next,
        rotation_count,
    };
    Ok(Response::set_state(state.encode()).into_transition(input.clone()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::{
        account::{AccountId, Actor, ActorState},
        signing_key::{SigningKeyState, signature_program_id},
    };

    use super::*;

    const ACCOUNT: AccountId = AccountId::new([1; 32]);
    const STORED_COUNT: RotationCount = RotationCount(4);

    fn signature_sender() -> Actor {
        Actor::new(AccountId::new([9; 32]), signature_program_id())
    }

    fn key(key_type: KeyType, byte: u8) -> SigningKeyState {
        SigningKeyState {
            key_type,
            key_commitment: [byte; 32],
        }
    }

    fn set_key_at(rotation_count: RotationCount, next: SigningKeyState) -> Vec<u8> {
        borsh::to_vec(&SignatureMessage::SetKey {
            rotation_count,
            next,
        })
        .unwrap()
    }

    fn set_key(next: SigningKeyState) -> Vec<u8> {
        set_key_at(RotationCount(STORED_COUNT.0 + 1), next)
    }

    fn stored() -> ActorState {
        SignatureState {
            key: key(KeyType::Schnorr, 2),
            rotation_count: STORED_COUNT,
        }
        .encode()
    }

    fn input(from: Option<Actor>, message: Vec<u8>) -> ReceiveInput {
        input_over(stored(), from, message)
    }

    fn input_over(pre_state: ActorState, from: Option<Actor>, message: Vec<u8>) -> ReceiveInput {
        ReceiveInput {
            receiver: Actor::new(ACCOUNT, signature_program_id()),
            from,
            grants: BTreeSet::new(),
            pre_state,
            message,
        }
    }

    #[test]
    fn set_key_from_the_signature_program_sets_next_at_its_count() {
        let next = key(KeyType::Schnorr, 3);
        let transition = handle_message(&input(Some(signature_sender()), set_key(next))).unwrap();

        let expected = SignatureState {
            key: next,
            rotation_count: RotationCount(5),
        };
        assert_eq!(transition.response.post_state, Some(expected.encode()));
        assert!(transition.response.sync_messages.is_empty());
        assert!(transition.response.async_messages.is_empty());
        assert!(transition.response.events.is_empty());
    }

    #[test]
    fn the_first_key_set_takes_count_one() {
        let next = key(KeyType::Schnorr, 3);
        let empty = ActorState::from(Vec::new());
        let transition = handle_message(&input_over(
            empty.clone(),
            Some(signature_sender()),
            set_key_at(RotationCount(1), next),
        ))
        .unwrap();
        let expected = SignatureState {
            key: next,
            rotation_count: RotationCount(1),
        };
        assert_eq!(transition.response.post_state, Some(expected.encode()));

        assert_eq!(
            handle_message(&input_over(
                empty,
                Some(signature_sender()),
                set_key_at(RotationCount(2), next)
            ))
            .err(),
            Some(SetKeyError::StaleRotationCount {
                sent: RotationCount(2),
                stored: RotationCount(0)
            })
        );
    }

    #[test]
    fn a_count_other_than_one_past_the_stored_one_is_refused() {
        for sent in [
            RotationCount(0),
            STORED_COUNT,
            RotationCount(STORED_COUNT.0 + 2),
        ] {
            assert_eq!(
                handle_message(&input(
                    Some(signature_sender()),
                    set_key_at(sent, key(KeyType::Schnorr, 3))
                ))
                .err(),
                Some(SetKeyError::StaleRotationCount {
                    sent,
                    stored: STORED_COUNT
                })
            );
        }
    }

    #[test]
    fn an_undecodable_stored_state_is_refused() {
        assert_eq!(
            handle_message(&input_over(
                ActorState::from(vec![0; 33]),
                Some(signature_sender()),
                set_key(key(KeyType::Schnorr, 3))
            ))
            .err(),
            Some(SetKeyError::InvalidState)
        );
    }

    #[test]
    fn a_foreign_sender_is_refused_whatever_it_sends() {
        let another_program = Some(Actor::new(AccountId::new([9; 32]), AccountId::new([8; 32])));
        for from in [None, another_program] {
            for message in [set_key(key(KeyType::Schnorr, 3)), vec![0xFF; 5]] {
                assert_eq!(
                    handle_message(&input(from, message)).err(),
                    Some(SetKeyError::ForeignSender)
                );
            }
        }
    }

    #[test]
    fn an_undecodable_message_from_the_signature_program_is_refused() {
        let mut trailing = set_key(key(KeyType::Schnorr, 3));
        trailing.push(0);
        let mut unknown_type = set_key(key(KeyType::Schnorr, 3));
        unknown_type[17] = 1;
        for message in [vec![0xFF; 5], unknown_type, trailing] {
            assert_eq!(
                handle_message(&input(Some(signature_sender()), message)).err(),
                Some(SetKeyError::InvalidMessage)
            );
        }
    }

    #[test]
    fn a_disallowed_type_is_refused() {
        let message = set_key(key(KeyType::Schnorr, 3));
        assert_eq!(
            handle_message_with(&input(Some(signature_sender()), message), |key_type| {
                key_type != KeyType::Schnorr
            })
            .err(),
            Some(SetKeyError::DisallowedRotation)
        );
    }
}
