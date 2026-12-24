//! The native part of `signature_program`: writes an account's key state on a protocol rotation
//! or when the signature program's own guest sends `SetKey`.

use lee_core::{
    program::{ReceiveInput, Response, Transition},
    signing_key::{RotationCount, SetKeyRefusal, SignatureMessage, SignatureState},
};
use signature_schemes::KeyType;
use thiserror::Error;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKeyError {
    #[error("only a protocol rotation or the signature program's guest may set a key")]
    NotARotation,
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

impl From<SetKeyRefusal> for SetKeyError {
    fn from(refusal: SetKeyRefusal) -> Self {
        match refusal {
            SetKeyRefusal::InvalidState => Self::InvalidState,
            SetKeyRefusal::StaleRotationCount { sent, stored } => {
                Self::StaleRotationCount { sent, stored }
            }
        }
    }
}

/// Handles a message to an account's signature actor.
pub fn handle_message(input: &ReceiveInput, at_root: bool) -> Result<Transition, SetKeyError> {
    // The policy is a parameter so tests can refuse a type while every type is allowed.
    handle_message_with(input, at_root, KeyType::is_allowed_rotation_target)
}

// A protocol rotation is a root entry the actor sends itself under its own grant; a manual
// rotation is a call from the signature program's guest.
fn is_rotation(input: &ReceiveInput, at_root: bool) -> bool {
    if at_root {
        input.from == Some(input.receiver) && input.is_authorized()
    } else {
        input.from_own_program()
    }
}

fn handle_message_with(
    input: &ReceiveInput,
    at_root: bool,
    is_allowed: impl Fn(KeyType) -> bool,
) -> Result<Transition, SetKeyError> {
    if !is_rotation(input, at_root) {
        return Err(SetKeyError::NotARotation);
    }
    let SignatureMessage::SetKey {
        rotation_count,
        next,
    } = borsh::from_slice(&input.message).map_err(|_err| SetKeyError::InvalidMessage)?
    else {
        // Only a private signer's signature actor, run in its guest, takes `Authorize`.
        return Err(SetKeyError::NotARotation);
    };
    if !KeyType::try_from(next.key_type).is_ok_and(is_allowed) {
        return Err(SetKeyError::DisallowedRotation);
    }
    let state = SignatureState::after_set_key(&input.pre_state, rotation_count, next)?;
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
            key_type: key_type.into(),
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

    fn receiver() -> Actor {
        Actor::new(ACCOUNT, signature_program_id())
    }

    fn handle_message_call(input: &ReceiveInput) -> Result<Transition, SetKeyError> {
        handle_message(input, false)
    }

    fn root_entry(from: Option<Actor>, grants: BTreeSet<Actor>) -> ReceiveInput {
        ReceiveInput {
            grants,
            ..input(from, set_key(key(KeyType::Schnorr, 3)))
        }
    }

    fn input(from: Option<Actor>, message: Vec<u8>) -> ReceiveInput {
        input_over(stored(), from, message)
    }

    fn input_over(pre_state: ActorState, from: Option<Actor>, message: Vec<u8>) -> ReceiveInput {
        ReceiveInput {
            receiver: receiver(),
            from,
            grants: BTreeSet::new(),
            pre_state,
            message,
        }
    }

    #[test]
    fn set_key_from_the_signature_program_sets_next_at_its_count() {
        let next = key(KeyType::Schnorr, 3);
        let transition =
            handle_message_call(&input(Some(signature_sender()), set_key(next))).unwrap();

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
        let transition = handle_message_call(&input_over(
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
            handle_message_call(&input_over(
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
                handle_message_call(&input(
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
            handle_message_call(&input_over(
                ActorState::from(vec![0; 33]),
                Some(signature_sender()),
                set_key(key(KeyType::Schnorr, 3))
            ))
            .err(),
            Some(SetKeyError::InvalidState)
        );
    }

    #[test]
    fn a_protocol_rotation_sets_next_at_its_count() {
        let entry = root_entry(Some(receiver()), BTreeSet::from([receiver()]));
        let transition = handle_message(&entry, true).unwrap();

        let expected = SignatureState {
            key: key(KeyType::Schnorr, 3),
            rotation_count: RotationCount(5),
        };
        assert_eq!(transition.response.post_state, Some(expected.encode()));
    }

    #[test]
    fn a_root_entry_other_than_a_protocol_rotation_is_refused() {
        let own_grant = BTreeSet::from([receiver()]);
        for entry in [
            root_entry(Some(receiver()), BTreeSet::new()),
            root_entry(Some(signature_sender()), own_grant.clone()),
            root_entry(None, own_grant),
        ] {
            assert_eq!(
                handle_message(&entry, true).err(),
                Some(SetKeyError::NotARotation)
            );
        }
    }

    #[test]
    fn a_call_from_another_program_is_refused_whatever_it_sends() {
        let another_program = Some(Actor::new(AccountId::new([9; 32]), AccountId::new([8; 32])));
        for message in [set_key(key(KeyType::Schnorr, 3)), vec![0xFF; 5]] {
            assert_eq!(
                handle_message_call(&input(another_program, message)).err(),
                Some(SetKeyError::NotARotation)
            );
        }
    }

    #[test]
    fn an_undecodable_message_from_the_signature_program_is_refused() {
        let mut trailing = set_key(key(KeyType::Schnorr, 3));
        trailing.push(0);
        for message in [vec![0xFF; 5], trailing] {
            assert_eq!(
                handle_message_call(&input(Some(signature_sender()), message)).err(),
                Some(SetKeyError::InvalidMessage)
            );
        }
    }

    #[test]
    fn an_unknown_next_type_is_refused() {
        let mut unknown_type = set_key(key(KeyType::Schnorr, 3));
        unknown_type[17] = 1;
        assert_eq!(
            handle_message_call(&input(Some(signature_sender()), unknown_type)).err(),
            Some(SetKeyError::DisallowedRotation)
        );
    }

    #[test]
    fn a_disallowed_type_is_refused() {
        let message = set_key(key(KeyType::Schnorr, 3));
        assert_eq!(
            handle_message_with(
                &input(Some(signature_sender()), message),
                false,
                |key_type| { key_type != KeyType::Schnorr }
            )
            .err(),
            Some(SetKeyError::DisallowedRotation)
        );
    }

    #[test]
    fn the_native_handler_refuses_authorize() {
        let authorize = borsh::to_vec(&SignatureMessage::Authorize {
            digest: [1; 32],
            auth_data: Vec::new(),
            initial_key: key(KeyType::Schnorr, 2),
            next: key(KeyType::Schnorr, 3),
        })
        .unwrap();
        for (from, at_root) in [(Some(signature_sender()), false), (Some(receiver()), true)] {
            let input = ReceiveInput {
                grants: BTreeSet::from([receiver()]),
                ..input(from, authorize.clone())
            };
            assert_eq!(
                handle_message(&input, at_root).err(),
                Some(SetKeyError::NotARotation)
            );
        }
    }
}
