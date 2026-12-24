//! The signature program's guest: its messages and its handler.

use borsh::{BorshDeserialize, BorshSerialize};
pub use lee_core::signing_key::{SIGNATURE_PROGRAM_NAME, signature_program_id};
use lee_core::{
    AuthorizationSecretKey, NullifierPublicKey, NullifierSecretKey,
    account::{AccountId, Actor},
    encryption::ViewingPublicKey,
    program::{ReceiveInput, Response},
    signing_key::{
        RotationCount, SetKeyRefusal, SignatureMessage, SignatureState, SigningKeyState,
    },
};
use signature_schemes::{AuthError, SecretDomain};
use thiserror::Error;

/// One account to rotate manually: the secret that owns it, and the key it gets at
/// `rotation_count`, one past the account's stored count.
#[derive(Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AccountRotation {
    pub secret: [u8; 32],
    pub account: AccountId,
    pub rotation_count: RotationCount,
    pub next: SigningKeyState,
}

/// One private account to rotate manually: the secret that owns it, its viewing key, and the key
/// it gets at `rotation_count`, one past the account's stored count.
#[derive(Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PrivateAccountRotation {
    pub ask: [u8; 32],
    pub vpk: ViewingPublicKey,
    pub account: AccountId,
    pub rotation_count: RotationCount,
    pub next: SigningKeyState,
}

/// Append only.
#[derive(Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    ManualRotation {
        rotations: Vec<AccountRotation>,
    },
    PrivateManualRotation {
        rotations: Vec<PrivateAccountRotation>,
    },
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("undecodable signature program message")]
    InvalidMessage,
    #[error("a private signature actor takes no SetKey")]
    SetKeyToPrivateActor,
    #[error("a manual rotation names at least one account")]
    NoRotations,
    #[error("the secret does not own the account")]
    NotTheOwner,
    #[error("undecodable signature actor state")]
    InvalidState,
    #[error("the next key's type may not be rotated to")]
    DisallowedRotation,
    #[error(transparent)]
    SetKey(#[from] SetKeyRefusal),
    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// Handles a message to the guest, by its sender.
///
/// The executor's entry to a private signer's signature actor, sent from the actor itself under
/// its own grant, carries `Authorize`. A manual rotation's `SetKey` comes from the guest's own
/// program. Any other message is a [`Message`].
pub fn handle_message(input: &ReceiveInput) -> Result<Response, Error> {
    if input.from == Some(input.receiver) && input.is_authorized() {
        match decode(&input.message)? {
            SignatureMessage::Authorize {
                digest,
                auth_data,
                initial_key,
                next,
            } => authorize(input, &digest, &auth_data, initial_key, next),
            SignatureMessage::SetKey { .. } => Err(Error::SetKeyToPrivateActor),
        }
    } else if input.from_own_program() {
        match decode(&input.message)? {
            SignatureMessage::SetKey {
                rotation_count,
                next,
            } => set_key(input, rotation_count, next),
            SignatureMessage::Authorize { .. } => Err(Error::InvalidMessage),
        }
    } else {
        match decode(&input.message)? {
            Message::ManualRotation { rotations } => manual_rotation(rotations),
            Message::PrivateManualRotation { rotations } => private_manual_rotation(rotations),
        }
    }
}

fn decode<M: BorshDeserialize>(message: &[u8]) -> Result<M, Error> {
    borsh::from_slice(message).map_err(|_err| Error::InvalidMessage)
}

/// Verifies `auth_data` over `digest` under the account's current key, the stored one or else
/// `initial_key`, and stores `next` at one past the stored count.
fn authorize(
    input: &ReceiveInput,
    digest: &[u8; 32],
    auth_data: &[u8],
    initial_key: SigningKeyState,
    next: SigningKeyState,
) -> Result<Response, Error> {
    let stored = SignatureState::stored(&input.pre_state).map_err(|_err| Error::InvalidState)?;
    let current = stored.map_or(initial_key, |state| state.key);
    signature_schemes::verify(&current, digest, auth_data)?;
    if !signature_schemes::is_allowed_rotation_target(next.key_type) {
        return Err(Error::DisallowedRotation);
    }
    let mut rotation_count = SignatureState::count_of(stored);
    rotation_count.increment();
    Ok(Response::set_state(
        SignatureState {
            key: next,
            rotation_count,
        }
        .encode(),
    ))
}

/// Writes a manual rotation's `next` key at `rotation_count`, one past the stored count.
fn set_key(
    input: &ReceiveInput,
    rotation_count: RotationCount,
    next: SigningKeyState,
) -> Result<Response, Error> {
    if !signature_schemes::is_allowed_rotation_target(next.key_type) {
        return Err(Error::DisallowedRotation);
    }
    let state = SignatureState::after_set_key(&input.pre_state, rotation_count, next)?;
    Ok(Response::set_state(state.encode()))
}

/// Checks that each `ask` owns its regular private account and sends the account's signature
/// actor `SetKey`.
fn private_manual_rotation(rotations: Vec<PrivateAccountRotation>) -> Result<Response, Error> {
    if rotations.is_empty() {
        return Err(Error::NoRotations);
    }
    let mut response = Response::keep_state();
    for PrivateAccountRotation {
        ask,
        vpk,
        account,
        rotation_count,
        next,
    } in rotations
    {
        let nsk = NullifierSecretKey::from(&AuthorizationSecretKey(ask));
        let initial_key = signature_schemes::initial_key(SecretDomain::Private, &ask);
        let owned = AccountId::for_regular_private_account(
            &NullifierPublicKey::from(&nsk),
            &vpk,
            &initial_key,
        );
        if owned != account {
            return Err(Error::NotTheOwner);
        }
        response = response.send_sync(
            Actor::new(account, signature_program_id()),
            &SignatureMessage::SetKey {
                rotation_count,
                next,
            },
        );
    }
    Ok(response)
}

/// Checks that each secret owns its account and sends the account's signature actor `SetKey`.
fn manual_rotation(rotations: Vec<AccountRotation>) -> Result<Response, Error> {
    if rotations.is_empty() {
        return Err(Error::NoRotations);
    }
    let mut response = Response::keep_state();
    for AccountRotation {
        secret,
        account,
        rotation_count,
        next,
    } in rotations
    {
        let owner = signature_schemes::initial_key(SecretDomain::Public, &secret);
        if AccountId::for_initial_key(&owner) != account {
            return Err(Error::NotTheOwner);
        }
        response = response.send_sync(
            Actor::new(account, signature_program_id()),
            &SignatureMessage::SetKey {
                rotation_count,
                next,
            },
        );
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::account::ActorState;
    use signature_schemes::{KeyType, schnorr, wots};

    use super::*;

    const PRIVATE_SECRET: [u8; 32] = [5; 32];
    const DIGEST: [u8; 32] = [9; 32];

    fn key(byte: u8) -> SigningKeyState {
        SigningKeyState {
            key_type: KeyType::Schnorr.into(),
            key_commitment: [byte; 32],
        }
    }

    fn receiver() -> Actor {
        Actor::new(AccountId::new([1; 32]), signature_program_id())
    }

    // The executor's entry: self-sent under the actor's own grant.
    fn entry(pre_state: ActorState, message: &SignatureMessage) -> ReceiveInput {
        ReceiveInput {
            receiver: receiver(),
            from: Some(receiver()),
            grants: BTreeSet::from([receiver()]),
            pre_state,
            message: borsh::to_vec(message).unwrap(),
        }
    }

    fn key_at(rotation_count: u128) -> SigningKeyState {
        signature_schemes::key_state(
            SecretDomain::Private,
            &PRIVATE_SECRET,
            KeyType::Schnorr,
            RotationCount(rotation_count),
        )
    }

    fn sign_at(rotation_count: u128, digest: &[u8; 32]) -> Vec<u8> {
        let seed = signature_schemes::key_seed(
            SecretDomain::Private,
            &PRIVATE_SECRET,
            KeyType::Schnorr,
            RotationCount(rotation_count),
        );
        let secret = schnorr::secret_key(&seed);
        let signature = schnorr::sign(&secret, digest, [0; 32]);
        schnorr::auth_data(&schnorr::public_key(&secret), &signature).to_vec()
    }

    fn wots_key_at(rotation_count: u128) -> SigningKeyState {
        signature_schemes::key_state(
            SecretDomain::Private,
            &PRIVATE_SECRET,
            KeyType::Wots,
            RotationCount(rotation_count),
        )
    }

    fn wots_sign_at(rotation_count: u128, leaf: u8, digest: &[u8; 32]) -> Vec<u8> {
        let seed = signature_schemes::key_seed(
            SecretDomain::Private,
            &PRIVATE_SECRET,
            KeyType::Wots,
            RotationCount(rotation_count),
        );
        wots::Tree::from_seed(&seed).sign(leaf, digest).to_vec()
    }

    fn authorize_message(auth_data: Vec<u8>, next: SigningKeyState) -> SignatureMessage {
        SignatureMessage::Authorize {
            digest: DIGEST,
            auth_data,
            initial_key: key_at(0),
            next,
        }
    }

    fn stored_at(rotation_count: u128) -> ActorState {
        SignatureState {
            key: key_at(rotation_count),
            rotation_count: RotationCount(rotation_count),
        }
        .encode()
    }

    fn refusal(input: &ReceiveInput) -> Error {
        let Err(error) = handle_message(input) else {
            panic!("the message is refused");
        };
        error
    }

    fn post_state(response: &Response) -> SignatureState {
        SignatureState::decode(response.post_state.as_ref().unwrap()).unwrap()
    }

    #[test]
    fn authorize_accepts_a_signature_under_the_stored_key_and_writes_next_one_past_its_count() {
        let message = authorize_message(sign_at(3, &DIGEST), key(4));
        let response = handle_message(&entry(stored_at(3), &message)).unwrap();
        assert_eq!(
            post_state(&response),
            SignatureState {
                key: key(4),
                rotation_count: RotationCount(4),
            }
        );
        assert!(response.sync_messages.is_empty());
    }

    #[test]
    fn authorize_uses_the_initial_key_when_nothing_is_stored() {
        let message = authorize_message(sign_at(0, &DIGEST), key(4));
        let response = handle_message(&entry(ActorState::empty(), &message)).unwrap();
        assert_eq!(
            post_state(&response),
            SignatureState {
                key: key(4),
                rotation_count: RotationCount(1),
            }
        );
    }

    #[test]
    fn authorize_accepts_a_wots_signature_under_the_stored_key() {
        let stored = SignatureState {
            key: wots_key_at(3),
            rotation_count: RotationCount(3),
        }
        .encode();
        let message = authorize_message(wots_sign_at(3, 2, &DIGEST), wots_key_at(4));
        let response = handle_message(&entry(stored.clone(), &message)).unwrap();
        assert_eq!(
            post_state(&response),
            SignatureState {
                key: wots_key_at(4),
                rotation_count: RotationCount(4),
            }
        );
        let other_digest = authorize_message(wots_sign_at(3, 2, &[8; 32]), wots_key_at(4));
        assert_eq!(
            refusal(&entry(stored, &other_digest)),
            Error::Auth(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn authorize_uses_a_wots_initial_key() {
        let message = SignatureMessage::Authorize {
            digest: DIGEST,
            auth_data: wots_sign_at(0, 0, &DIGEST),
            initial_key: wots_key_at(0),
            next: key(4),
        };
        let response = handle_message(&entry(ActorState::empty(), &message)).unwrap();
        assert_eq!(
            post_state(&response),
            SignatureState {
                key: key(4),
                rotation_count: RotationCount(1),
            }
        );
    }

    #[test]
    fn authorize_ignores_the_initial_key_once_a_key_is_stored() {
        let message = authorize_message(sign_at(0, &DIGEST), key(4));
        assert_eq!(
            refusal(&entry(stored_at(3), &message)),
            Error::Auth(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn authorize_rejects_a_signature_over_another_digest() {
        let message = authorize_message(sign_at(3, &[8; 32]), key(4));
        assert_eq!(
            refusal(&entry(stored_at(3), &message)),
            Error::Auth(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn authorize_rejects_malformed_auth_data() {
        let message = authorize_message(vec![1, 2, 3], key(4));
        assert_eq!(
            refusal(&entry(stored_at(3), &message)),
            Error::Auth(AuthError::Malformed)
        );
    }

    #[test]
    fn authorize_rejects_an_unknown_next_type() {
        let next = SigningKeyState {
            key_type: 0xFF,
            key_commitment: [4; 32],
        };
        let message = authorize_message(sign_at(3, &DIGEST), next);
        assert_eq!(
            refusal(&entry(stored_at(3), &message)),
            Error::DisallowedRotation
        );
    }

    #[test]
    fn a_set_key_to_a_private_signature_actor_is_refused() {
        let set_key = SignatureMessage::SetKey {
            rotation_count: RotationCount(1),
            next: key(4),
        };
        assert_eq!(
            refusal(&entry(ActorState::empty(), &set_key)),
            Error::SetKeyToPrivateActor
        );
    }

    fn private_vpk() -> ViewingPublicKey {
        ViewingPublicKey::from_seed(&[6; 32], &[7; 32])
    }

    fn private_account(ask: [u8; 32], vpk: &ViewingPublicKey) -> AccountId {
        AccountId::for_regular_private_account(
            &NullifierPublicKey::from(&NullifierSecretKey::from(&AuthorizationSecretKey(ask))),
            vpk,
            &signature_schemes::initial_key(SecretDomain::Private, &ask),
        )
    }

    fn private_rotation() -> PrivateAccountRotation {
        PrivateAccountRotation {
            ask: PRIVATE_SECRET,
            vpk: private_vpk(),
            account: private_account(PRIVATE_SECRET, &private_vpk()),
            rotation_count: RotationCount(4),
            next: key(4),
        }
    }

    fn root_message(message: &Message) -> ReceiveInput {
        ReceiveInput {
            receiver: receiver(),
            from: None,
            grants: BTreeSet::new(),
            pre_state: ActorState::empty(),
            message: borsh::to_vec(message).unwrap(),
        }
    }

    // A manual rotation's `SetKey`, sent by the guest from another signature actor.
    fn from_own_program(pre_state: ActorState, message: &SignatureMessage) -> ReceiveInput {
        ReceiveInput {
            from: Some(Actor::new(AccountId::new([2; 32]), signature_program_id())),
            grants: BTreeSet::new(),
            ..entry(pre_state, message)
        }
    }

    #[test]
    fn private_manual_rotation_sends_set_key_to_an_owned_private_account() {
        let rotation = private_rotation();
        let account = rotation.account;
        let response = handle_message(&root_message(&Message::PrivateManualRotation {
            rotations: vec![rotation],
        }))
        .unwrap();
        assert_eq!(response.post_state, None);
        let [sent] = response.sync_messages.as_slice() else {
            panic!("one SetKey is sent");
        };
        assert_eq!(sent.to, Actor::new(account, signature_program_id()));
        assert_eq!(
            borsh::from_slice::<SignatureMessage>(&sent.message).unwrap(),
            SignatureMessage::SetKey {
                rotation_count: RotationCount(4),
                next: key(4),
            }
        );
    }

    #[test]
    fn private_manual_rotation_refuses_a_secret_that_does_not_own_the_account() {
        let wrong_ask = PrivateAccountRotation {
            ask: [8; 32],
            ..private_rotation()
        };
        let wrong_vpk = PrivateAccountRotation {
            vpk: ViewingPublicKey::from_seed(&[8; 32], &[9; 32]),
            ..private_rotation()
        };
        for rotation in [wrong_ask, wrong_vpk] {
            assert_eq!(
                refusal(&root_message(&Message::PrivateManualRotation {
                    rotations: vec![rotation],
                })),
                Error::NotTheOwner
            );
        }
    }

    #[test]
    fn private_manual_rotation_checks_a_wots_initial_key() {
        let schnorr_initial = signature_schemes::key_state(
            SecretDomain::Private,
            &PRIVATE_SECRET,
            KeyType::Schnorr,
            RotationCount(0),
        );
        let on_schnorr = PrivateAccountRotation {
            account: AccountId::for_regular_private_account(
                &NullifierPublicKey::from(&NullifierSecretKey::from(&AuthorizationSecretKey(
                    PRIVATE_SECRET,
                ))),
                &private_vpk(),
                &schnorr_initial,
            ),
            ..private_rotation()
        };
        assert_eq!(
            refusal(&root_message(&Message::PrivateManualRotation {
                rotations: vec![on_schnorr],
            })),
            Error::NotTheOwner
        );
        assert_eq!(
            wots_key_at(0),
            signature_schemes::initial_key(SecretDomain::Private, &PRIVATE_SECRET)
        );
        assert!(
            handle_message(&root_message(&Message::PrivateManualRotation {
                rotations: vec![private_rotation()],
            }))
            .is_ok()
        );
    }

    #[test]
    fn private_manual_rotation_refuses_an_empty_list() {
        assert_eq!(
            refusal(&root_message(&Message::PrivateManualRotation {
                rotations: Vec::new(),
            })),
            Error::NoRotations
        );
    }

    #[test]
    fn a_set_key_from_the_own_program_is_written_at_one_past_the_count() {
        let set_key = SignatureMessage::SetKey {
            rotation_count: RotationCount(4),
            next: key(9),
        };
        let response = handle_message(&from_own_program(stored_at(3), &set_key)).unwrap();
        assert_eq!(
            post_state(&response),
            SignatureState {
                key: key(9),
                rotation_count: RotationCount(4),
            }
        );
    }

    #[test]
    fn a_set_key_from_the_own_program_with_a_stale_count_is_refused() {
        let set_key = SignatureMessage::SetKey {
            rotation_count: RotationCount(3),
            next: key(9),
        };
        assert_eq!(
            refusal(&from_own_program(stored_at(3), &set_key)),
            Error::SetKey(SetKeyRefusal::StaleRotationCount {
                sent: RotationCount(3),
                stored: RotationCount(3),
            })
        );
    }

    #[test]
    fn a_set_key_from_the_own_program_to_a_disallowed_type_is_refused() {
        let set_key = SignatureMessage::SetKey {
            rotation_count: RotationCount(4),
            next: SigningKeyState {
                key_type: 0xFF,
                key_commitment: [4; 32],
            },
        };
        assert_eq!(
            refusal(&from_own_program(stored_at(3), &set_key)),
            Error::DisallowedRotation
        );
    }

    #[test]
    fn an_authorize_from_the_own_program_is_refused() {
        let message = authorize_message(sign_at(3, &DIGEST), key(4));
        assert_eq!(
            refusal(&from_own_program(stored_at(3), &message)),
            Error::InvalidMessage
        );
    }

    #[test]
    fn a_set_key_from_another_program_decodes_as_a_message_and_fails() {
        let set_key = SignatureMessage::SetKey {
            rotation_count: RotationCount(4),
            next: key(9),
        };
        let input = ReceiveInput {
            from: Some(Actor::new(AccountId::new([2; 32]), AccountId::new([3; 32]))),
            grants: BTreeSet::new(),
            ..entry(stored_at(3), &set_key)
        };
        assert!(handle_message(&input).is_err());
    }

    #[test]
    fn an_authorize_not_self_sent_under_its_own_grant_is_not_decoded_as_one() {
        let message = authorize_message(sign_at(0, &DIGEST), key(4));
        for input in [
            ReceiveInput {
                grants: BTreeSet::new(),
                ..entry(ActorState::empty(), &message)
            },
            ReceiveInput {
                from: None,
                ..entry(ActorState::empty(), &message)
            },
        ] {
            assert_eq!(refusal(&input), Error::InvalidMessage);
        }
    }

    #[test]
    fn manual_rotation_still_decodes() {
        let secret = [11; 32];
        let account = AccountId::for_initial_key(&signature_schemes::initial_key(
            SecretDomain::Public,
            &secret,
        ));
        let message = Message::ManualRotation {
            rotations: vec![AccountRotation {
                secret,
                account,
                rotation_count: RotationCount(1),
                next: key(4),
            }],
        };
        let input = ReceiveInput {
            receiver: receiver(),
            from: None,
            grants: BTreeSet::new(),
            pre_state: ActorState::empty(),
            message: borsh::to_vec(&message).unwrap(),
        };
        let response = handle_message(&input).unwrap();
        assert_eq!(response.post_state, None);
        assert_eq!(
            response
                .sync_messages
                .iter()
                .map(|sent| sent.to)
                .collect::<Vec<_>>(),
            vec![Actor::new(account, signature_program_id())]
        );
    }

    #[test]
    fn message_encoding_is_pinned() {
        let message = Message::ManualRotation {
            rotations: vec![AccountRotation {
                secret: [1; 32],
                account: AccountId::new([2; 32]),
                rotation_count: RotationCount(4),
                next: SigningKeyState {
                    key_type: KeyType::Schnorr.into(),
                    key_commitment: [3; 32],
                },
            }],
        };
        let bytes = borsh::to_vec(&message).unwrap();
        assert_eq!(
            bytes,
            [
                &[0][..],              // ManualRotation
                &[1, 0, 0, 0],         // one rotation
                &[1; 32],              // secret
                &[2; 32],              // account
                &4_u128.to_le_bytes(), // rotation count
                &[0],                  // next: Schnorr
                &[3; 32],              // next: commitment
            ]
            .concat()
        );
        assert!(borsh::from_slice::<Message>(&bytes).unwrap() == message);
        let private = Message::PrivateManualRotation {
            rotations: Vec::new(),
        };
        assert_eq!(
            borsh::to_vec(&private).unwrap(),
            [&[1][..], &[0, 0, 0, 0]].concat() // PrivateManualRotation, no rotations
        );
    }
}
