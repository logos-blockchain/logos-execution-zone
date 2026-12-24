//! C-compatible type definitions for the FFI layer.

use core::slice;
use std::{
    ffi::{CString, c_char},
    ptr,
    str::FromStr as _,
};

use common::HashType;
use lee::{AccountId, ActorState};
use lee_core::{
    AuthorizationSecretKey, NullifierPublicKey, NullifierSecretKey, PrivateAccountKind,
    encryption::MlKem768EncapsulationKey, program::PdaSeed, signing_key::SigningKeyState,
};
use wallet::{AccountIdentity, AccountMention, account::AccountIdWithPrivacy};

use crate::{
    error::FfiOperationError,
    primitives::types::{FfiBytes32, FfiPdaSeed, FfiSigningKeyState, FfiU128},
    wallet::{
        fees::{FfiDeclaredFee, FfiDryRunReport},
        list,
    },
};

/// Opaque pointer to the Wallet instance.
///
/// This type is never instantiated directly - it's used as an opaque handle
/// to hide the internal wallet structure from C code.
#[repr(C)]
pub struct WalletHandle {
    _private: [u8; 0],
}

/// One program's actor state on an account.
#[repr(C)]
pub struct FfiActorState {
    /// The program account ID.
    pub program: FfiBytes32,
    /// Pointer to actor state data bytes.
    pub data: *const u8,
    /// Length of actor state data.
    pub data_len: usize,
}

impl Default for FfiActorState {
    fn default() -> Self {
        Self {
            program: FfiBytes32::default(),
            data: std::ptr::null(),
            data_len: 0,
        }
    }
}

/// Account data structure - C-compatible version of lee Account.
///
/// Note: `nonce` is a u128 value represented as a little-endian
/// byte arrays since C doesn't have native u128 support.
#[repr(C)]
pub struct FfiAccount {
    /// Pointer to this account's actor states, ordered by program address. The native balance is
    /// the actor state of the native token program.
    pub actor_states: *const FfiActorState,
    /// Number of actor states.
    pub actor_states_len: usize,
    /// Nonce as little-endian [u8; 16].
    pub nonce: FfiU128,
}

impl Default for FfiAccount {
    fn default() -> Self {
        Self {
            actor_states: std::ptr::null(),
            actor_states_len: 0,
            nonce: FfiU128::default(),
        }
    }
}

/// Public keys for a private account (safe to expose).
#[repr(C)]
pub struct FfiPrivateAccountKeys {
    /// Nullifier public key (32 bytes).
    pub nullifier_public_key: FfiBytes32,
    /// Viewing public key (ML-KEM-768 encapsulation key, 1184 bytes).
    pub viewing_public_key: *const u8,
    /// Length of viewing public key (always 1184 bytes for ML-KEM-768).
    pub viewing_public_key_len: usize,
}

impl Default for FfiPrivateAccountKeys {
    fn default() -> Self {
        Self {
            nullifier_public_key: FfiBytes32::default(),
            viewing_public_key: std::ptr::null(),
            viewing_public_key_len: 0,
        }
    }
}

/// Single entry in the account list.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiAccountListEntry {
    pub account_id: FfiBytes32,
    pub is_public: bool,
}

/// A message sent to one of this wallet's accounts and not received yet.
#[repr(C)]
pub struct FfiPendingMessage {
    /// The message's position in the commitment tree, which
    /// `wallet_ffi_receive_pending_message` takes.
    pub position: u64,
    /// The wallet's account the message is sent to.
    pub receiving_account: FfiBytes32,
    /// The sending actor's account.
    pub from_account: FfiBytes32,
    /// The sending actor's program.
    pub from_program: FfiBytes32,
    /// The program that receives the message on `receiving_account`.
    pub to_program: FfiBytes32,
    /// Pointer to the message bytes.
    pub message: *const u8,
    /// Length of the message bytes.
    pub message_len: usize,
}

/// List of pending messages returned by `wallet_ffi_list_pending_messages`.
#[repr(C)]
pub struct FfiPendingMessageList {
    pub entries: *mut FfiPendingMessage,
    pub count: usize,
}

impl Default for FfiPendingMessageList {
    fn default() -> Self {
        Self {
            entries: std::ptr::null_mut(),
            count: 0,
        }
    }
}

/// The async messages a receipt sends: the destinations `async_destination` and
/// `seal_destination` take, and the indices of those it executes at once.
#[repr(C)]
pub struct FfiAsyncDelivery {
    pub async_destinations: *const FfiAccountMention,
    pub async_destinations_size: usize,
    pub seal_destinations: *const FfiAccountMention,
    pub seal_destinations_size: usize,
    pub public_promotions: *const u64,
    pub public_promotions_size: usize,
    pub private_promotions: *const u64,
    pub private_promotions_size: usize,
    pub listed_only: bool,
}

/// List of accounts returned by `wallet_ffi_list_accounts`.
#[repr(C)]
pub struct FfiAccountList {
    pub entries: *mut FfiAccountListEntry,
    pub count: usize,
}

impl Default for FfiAccountList {
    fn default() -> Self {
        Self {
            entries: std::ptr::null_mut(),
            count: 0,
        }
    }
}

/// Result of a transfer operation.
///
/// A call overwrites the strings it holds without freeing them: free a filled result with
/// `wallet_ffi_free_transfer_result` before passing it to another call, or they leak.
#[repr(C)]
#[derive(Debug)]
pub struct FfiTransferResult {
    // TODO: Replace with HashType FFI representation
    /// Transaction hash (null-terminated string, or null on failure).
    pub tx_hash: *mut c_char,
    /// Whether the transfer succeeded.
    pub success: bool,
    /// Whether the transfer was only simulated, leaving `tx_hash` null; `dry_run` holds its
    /// report.
    pub is_dry_run: bool,
    pub dry_run: FfiDryRunReport,
    /// The fee the transfer declared or, on a dry run, would declare.
    pub fee: FfiDeclaredFee,
}

impl Default for FfiTransferResult {
    fn default() -> Self {
        Self {
            tx_hash: std::ptr::null_mut(),
            success: false,
            is_dry_run: false,
            dry_run: FfiDryRunReport::default(),
            fee: FfiDeclaredFee::default(),
        }
    }
}

impl FfiTransferResult {
    #[must_use]
    /// Casting valid results hash into bytes. Effectively frees `FfiTransferResult`.
    ///
    /// # Safety
    /// Field `tx_hash` must be a valid pointer into transaction hash.
    pub unsafe fn tx_hash_bytes(self) -> FfiBytes32 {
        let cstring = unsafe { CString::from_raw(self.tx_hash) };
        let rstring = cstring.into_string().expect("Must be a valid Rust string");

        let hash_val = HashType::from_str(&rstring).expect("Must be a valid hex string");

        FfiBytes32 { data: hash_val.0 }
    }
}

// Helper functions to convert between Rust and FFI types

/// Enumeration to represent kinds of `FfiAccountIdentity`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiAccountIdentityKind {
    Public = 0,
    PublicNoSign = 1,
    PublicKeycard = 2,
    PrivateOwned = 3,
    PrivateForeign = 4,
    PrivatePdaOwned = 5,
    PrivatePdaForeign = 6,
    PrivateShared = 7,
    PrivatePdaShared = 8,
    PublicPda = 9,
    PublicForeign = 10,
}

/// An account identity used by `AccountManager`.
///
/// Public PDAs and foreign and shared private PDAs require `authority` and `seed`, and
/// `PublicForeign` and `PrivateForeign` require `initial_key`; other kinds ignore them. Their
/// account IDs are checked on import and derived on export.
///
/// `PrivateOwned` and `PrivatePdaOwned` use the wallet's stored account data.
/// Both are imported and exported as `PrivateOwned`.
#[repr(C)]
pub struct FfiAccountIdentity {
    pub kind: FfiAccountIdentityKind,
    pub account_id: FfiBytes32,
    /// C-compatible string.
    pub key_path: *mut c_char,
    pub initial_key: FfiSigningKeyState,
    pub authority: FfiBytes32,
    pub seed: FfiPdaSeed,
    pub authorization_secret_key: FfiBytes32,
    pub nullifier_secret_key: FfiBytes32,
    pub nullifier_public_key: FfiBytes32,
    pub viewing_public_key: *const u8,
    pub viewing_public_key_len: usize,
}

impl Default for FfiAccountIdentity {
    fn default() -> Self {
        Self {
            kind: FfiAccountIdentityKind::Public,
            account_id: FfiBytes32::default(),
            key_path: std::ptr::null_mut(),
            initial_key: FfiSigningKeyState::default(),
            authority: FfiBytes32::default(),
            seed: FfiPdaSeed::default(),
            authorization_secret_key: FfiBytes32::default(),
            nullifier_secret_key: FfiBytes32::default(),
            nullifier_public_key: FfiBytes32::default(),
            viewing_public_key: std::ptr::null(),
            viewing_public_key_len: 0,
        }
    }
}

/// An account identity with the program actor state it selects, whether it authorizes, and the
/// openings of the blinded addresses it is reached at.
///
/// `authorizes` covers that actor alone, for a public account and a private one alike.
///
/// `address_openings` must point to `address_openings_size` openings, or be null if that is 0.
#[repr(C)]
pub struct FfiAccountMention {
    pub identity: FfiAccountIdentity,
    pub program_account_id: FfiBytes32,
    pub authorizes: bool,
    pub address_openings: *const FfiBytes32,
    pub address_openings_size: usize,
}

impl TryFrom<&FfiAccountMention> for AccountMention {
    type Error = FfiOperationError;

    fn try_from(value: &FfiAccountMention) -> Result<Self, Self::Error> {
        let mention = AccountIdentity::try_from(&value.identity)?
            .select_program_actor_state(value.program_account_id.into());
        let mention = if value.authorizes {
            mention
        } else {
            mention.without_authorization()
        };
        Ok(Self {
            address_openings: unsafe { list(value.address_openings, value.address_openings_size) }?
                .iter()
                .map(|opening| opening.data)
                .collect(),
            ..mention
        })
    }
}

impl From<lee::Account> for FfiAccount {
    #[expect(
        clippy::as_conversions,
        reason = "We need to convert to byte arrays for FFI"
    )]
    fn from(value: lee::Account) -> Self {
        let actor_states_vec: Vec<FfiActorState> = value
            .data
            .actor_states
            .into_iter()
            .map(|(program, record)| {
                let record: Vec<u8> = record.into();
                let data_len = record.len();
                let data = if data_len > 0 {
                    Box::into_raw(record.into_boxed_slice()) as *const u8
                } else {
                    ptr::null()
                };
                FfiActorState {
                    program: program.into(),
                    data,
                    data_len,
                }
            })
            .collect();

        let actor_states_len = actor_states_vec.len();
        let actor_states = if actor_states_len > 0 {
            Box::into_raw(actor_states_vec.into_boxed_slice()) as *const FfiActorState
        } else {
            ptr::null()
        };

        Self {
            actor_states,
            actor_states_len,
            nonce: value.nonce.0.into(),
        }
    }
}

impl TryFrom<&FfiAccount> for lee::Account {
    type Error = FfiOperationError;

    fn try_from(value: &FfiAccount) -> Result<Self, Self::Error> {
        let mut account = Self {
            nonce: lee_core::account::Nonce(value.nonce.into()),
            data: lee_core::account::AccountData {
                actor_states: std::collections::BTreeMap::new(),
            },
        };

        if value.actor_states_len > 0 {
            if value.actor_states.is_null() {
                return Err(FfiOperationError::NullPointer);
            }
            let actor_states =
                unsafe { slice::from_raw_parts(value.actor_states, value.actor_states_len) };
            for actor_state in actor_states {
                let data = if actor_state.data_len > 0 {
                    let bytes =
                        unsafe { slice::from_raw_parts(actor_state.data, actor_state.data_len) };
                    ActorState::from(bytes.to_vec())
                } else {
                    ActorState::default()
                };
                account
                    .data
                    .set_actor_state(actor_state.program.into(), data);
            }
        }

        Ok(account)
    }
}

impl From<AccountIdentity> for FfiAccountIdentity {
    fn from(value: AccountIdentity) -> Self {
        match value {
            AccountIdentity::Public(account_id) => Self {
                kind: FfiAccountIdentityKind::Public,
                account_id: account_id.into(),
                ..Default::default()
            },
            AccountIdentity::PublicNoSign(account_id) => Self {
                kind: FfiAccountIdentityKind::PublicNoSign,
                account_id: account_id.into(),
                ..Default::default()
            },
            AccountIdentity::PublicForeign {
                account_id,
                initial_key,
            } => Self {
                kind: FfiAccountIdentityKind::PublicForeign,
                account_id: account_id.into(),
                initial_key: initial_key.into(),
                ..Default::default()
            },
            AccountIdentity::PublicPda { program, seed } => Self {
                kind: FfiAccountIdentityKind::PublicPda,
                account_id: AccountId::for_public_pda(&program, &seed).into(),
                authority: program.into(),
                seed: seed.into(),
                ..Default::default()
            },
            AccountIdentity::PublicKeycard {
                account_id,
                key_path,
            } => Self {
                kind: FfiAccountIdentityKind::PublicKeycard,
                account_id: account_id.into(),
                key_path: CString::into_raw(
                    CString::from_str(&key_path).expect("key_path should be a valid string"),
                ),
                ..Default::default()
            },
            AccountIdentity::PrivateOwned(account_id) => Self {
                kind: FfiAccountIdentityKind::PrivateOwned,
                account_id: account_id.into(),
                ..Default::default()
            },
            AccountIdentity::PrivateForeign { npk, vpk, kind } => {
                let vpk_vec = vpk.to_bytes();
                let vpk_len = vpk_vec.len();
                let vpk_data = if vpk_len > 0 {
                    let vpk_data_boxed = vpk_vec.into_boxed_slice();
                    Box::into_raw(vpk_data_boxed) as *const u8
                } else {
                    ptr::null()
                };

                let identity = Self {
                    nullifier_public_key: npk.0.into(),
                    viewing_public_key: vpk_data,
                    viewing_public_key_len: vpk_len,
                    ..Default::default()
                };

                match &kind {
                    PrivateAccountKind::Regular { initial_key } => Self {
                        kind: FfiAccountIdentityKind::PrivateForeign,
                        account_id: AccountId::for_private_account(&npk, &vpk, &kind).into(),
                        initial_key: (*initial_key).into(),
                        ..identity
                    },
                    PrivateAccountKind::Pda {
                        account_id: authority,
                        seed,
                        ..
                    } => Self {
                        kind: FfiAccountIdentityKind::PrivatePdaForeign,
                        account_id: AccountId::for_private_account(&npk, &vpk, &kind).into(),
                        authority: (*authority).into(),
                        seed: (*seed).into(),
                        ..identity
                    },
                }
            }
            AccountIdentity::PrivateShared { ask, vpk } => {
                let vpk_vec = vpk.to_bytes();
                let vpk_len = vpk_vec.len();
                let vpk_data = if vpk_len > 0 {
                    let vpk_data_boxed = vpk_vec.into_boxed_slice();
                    Box::into_raw(vpk_data_boxed) as *const u8
                } else {
                    ptr::null()
                };

                let nsk = NullifierSecretKey::from(&ask);

                Self {
                    kind: FfiAccountIdentityKind::PrivateShared,
                    authorization_secret_key: ask.0.into(),
                    nullifier_secret_key: nsk.into(),
                    nullifier_public_key: NullifierPublicKey::from(&nsk).0.into(),
                    viewing_public_key: vpk_data,
                    viewing_public_key_len: vpk_len,
                    ..Default::default()
                }
            }
            AccountIdentity::PrivatePdaShared {
                authority,
                seed,
                nsk,
                vpk,
            } => {
                let npk = NullifierPublicKey::from(&nsk);
                let account_id = AccountId::for_private_pda(&authority, &seed, &npk, &vpk);
                let vpk_vec = vpk.to_bytes();
                let vpk_len = vpk_vec.len();
                let vpk_data = if vpk_len > 0 {
                    let vpk_data_boxed = vpk_vec.into_boxed_slice();
                    Box::into_raw(vpk_data_boxed) as *const u8
                } else {
                    ptr::null()
                };

                Self {
                    kind: FfiAccountIdentityKind::PrivatePdaShared,
                    account_id: account_id.into(),
                    authority: authority.into(),
                    seed: seed.into(),
                    nullifier_secret_key: nsk.into(),
                    nullifier_public_key: npk.0.into(),
                    viewing_public_key: vpk_data,
                    viewing_public_key_len: vpk_len,
                    ..Default::default()
                }
            }
        }
    }
}

impl TryFrom<&FfiAccountIdentity> for AccountIdentity {
    type Error = FfiOperationError;

    #[expect(
        clippy::map_err_ignore,
        reason = "`FfiOperationError` must be a trivial enum for FFI"
    )]
    fn try_from(value: &FfiAccountIdentity) -> Result<Self, Self::Error> {
        match value.kind {
            FfiAccountIdentityKind::Public => Ok(Self::Public(value.account_id.into())),
            FfiAccountIdentityKind::PublicNoSign => Ok(Self::PublicNoSign(value.account_id.into())),
            FfiAccountIdentityKind::PublicForeign => {
                let identity = Self::public_foreign(SigningKeyState::from(value.initial_key))
                    .ok_or(FfiOperationError::InvalidKeyValue)?;
                if AccountId::from(value.account_id) != identity.account_id() {
                    return Err(FfiOperationError::InvalidAccountId);
                }
                Ok(identity)
            }
            FfiAccountIdentityKind::PublicPda => {
                let program: AccountId = value.authority.into();
                let seed: PdaSeed = value.seed.into();
                if AccountId::from(value.account_id) != AccountId::for_public_pda(&program, &seed) {
                    return Err(FfiOperationError::InvalidAccountId);
                }
                Ok(Self::PublicPda { program, seed })
            }
            FfiAccountIdentityKind::PublicKeycard => {
                let key_path = unsafe { CString::from_raw(value.key_path) }
                    .to_str()?
                    .to_owned();
                Ok(Self::PublicKeycard {
                    account_id: value.account_id.into(),
                    key_path,
                })
            }
            FfiAccountIdentityKind::PrivateOwned | FfiAccountIdentityKind::PrivatePdaOwned => {
                Ok(Self::PrivateOwned(value.account_id.into()))
            }
            FfiAccountIdentityKind::PrivateForeign | FfiAccountIdentityKind::PrivatePdaForeign => {
                let vpk = if value.viewing_public_key_len == 1184 {
                    let slice = unsafe {
                        slice::from_raw_parts(
                            value.viewing_public_key,
                            value.viewing_public_key_len,
                        )
                    };
                    Ok(MlKem768EncapsulationKey::from_bytes(slice)
                        .map_err(|_| FfiOperationError::InvalidKeyValue)?)
                } else {
                    Err(FfiOperationError::InvalidKeyValue)
                }?;

                let npk = NullifierPublicKey(value.nullifier_public_key.data);
                let kind = if matches!(value.kind, FfiAccountIdentityKind::PrivatePdaForeign) {
                    PrivateAccountKind::Pda {
                        account_id: value.authority.into(),
                        seed: value.seed.into(),
                    }
                } else {
                    PrivateAccountKind::Regular {
                        initial_key: value.initial_key.into(),
                    }
                };

                if AccountId::from(value.account_id)
                    != AccountId::for_private_account(&npk, &vpk, &kind)
                {
                    return Err(FfiOperationError::InvalidAccountId);
                }

                Ok(Self::PrivateForeign { npk, vpk, kind })
            }
            FfiAccountIdentityKind::PrivateShared => {
                let vpk = if value.viewing_public_key_len == 1184 {
                    let slice = unsafe {
                        slice::from_raw_parts(
                            value.viewing_public_key,
                            value.viewing_public_key_len,
                        )
                    };
                    Ok(MlKem768EncapsulationKey::from_bytes(slice)
                        .map_err(|_| FfiOperationError::InvalidKeyValue)?)
                } else {
                    Err(FfiOperationError::InvalidKeyValue)
                }?;

                let ask = AuthorizationSecretKey(value.authorization_secret_key.data);
                let nsk = NullifierSecretKey::from(&ask);
                if value.nullifier_secret_key.data != nsk
                    || value.nullifier_public_key.data != NullifierPublicKey::from(&nsk).0
                {
                    return Err(FfiOperationError::InvalidKeyValue);
                }

                Ok(Self::PrivateShared { ask, vpk })
            }
            FfiAccountIdentityKind::PrivatePdaShared => {
                let vpk = if value.viewing_public_key_len == 1184 {
                    let slice = unsafe {
                        slice::from_raw_parts(
                            value.viewing_public_key,
                            value.viewing_public_key_len,
                        )
                    };
                    Ok(MlKem768EncapsulationKey::from_bytes(slice)
                        .map_err(|_| FfiOperationError::InvalidKeyValue)?)
                } else {
                    Err(FfiOperationError::InvalidKeyValue)
                }?;

                let nsk = value.nullifier_secret_key.data;
                let npk = NullifierPublicKey::from(&nsk);
                if value.nullifier_public_key.data != npk.0 {
                    return Err(FfiOperationError::InvalidKeyValue);
                }

                let authority: AccountId = value.authority.into();
                let seed: PdaSeed = value.seed.into();
                let derived = AccountId::for_private_pda(&authority, &seed, &npk, &vpk);
                if AccountId::from(value.account_id) != derived {
                    return Err(FfiOperationError::InvalidAccountId);
                }

                Ok(Self::PrivatePdaShared {
                    authority,
                    seed,
                    nsk,
                    vpk,
                })
            }
        }
    }
}

#[repr(C)]
#[derive(Default, PartialEq, Eq, Debug, Clone, Copy)]
pub struct FfiAccountIdWithPrivacy {
    pub account_id: FfiBytes32,
    pub is_private: bool,
}

impl From<AccountIdWithPrivacy> for FfiAccountIdWithPrivacy {
    fn from(value: AccountIdWithPrivacy) -> Self {
        match value {
            AccountIdWithPrivacy::Public(acc) => Self {
                account_id: acc.into(),
                is_private: false,
            },
            AccountIdWithPrivacy::Private(acc) => Self {
                account_id: acc.into(),
                is_private: true,
            },
        }
    }
}

impl From<FfiAccountIdWithPrivacy> for AccountIdWithPrivacy {
    fn from(value: FfiAccountIdWithPrivacy) -> Self {
        if value.is_private {
            Self::Private(value.account_id.into())
        } else {
            Self::Public(value.account_id.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee::AccountId;
    use lee_core::{
        AuthorizationSecretKey, NullifierPublicKey, NullifierSecretKey, PrivateAccountKind,
        encryption::ViewingPublicKey, program::PdaSeed,
    };
    use wallet::{AccountIdentity, AccountMention};

    use crate::{
        error::FfiOperationError,
        primitives::types::FfiBytes32,
        wallet::{FfiAccountIdentity, FfiAccountIdentityKind, FfiAccountMention},
    };

    #[test]
    fn account_identity_roundtrip() {
        let pub_acc_id =
            lee::signature::public_account_id(&lee::signature::PublicAccountSecret::new([42; 32]));

        let ask = AuthorizationSecretKey([43; 32]);
        let nsk = NullifierSecretKey::from(&ask);
        let vpk = ViewingPublicKey::from_seed(&[44; 32], &[54; 32]);
        let npk = (&nsk).into();

        let regular = PrivateAccountKind::Regular {
            initial_key: lee::signature::private_initial_key(&ask),
        };
        let private_reg_acc_id = AccountId::for_private_account(&npk, &vpk, &regular);
        let pda_authority = AccountId::new([46; 32]);
        let pda_seed = PdaSeed::new([47; 32]);
        let private_pda_acc_id = AccountId::for_private_account(
            &npk,
            &vpk,
            &PrivateAccountKind::Pda {
                account_id: pda_authority,
                seed: pda_seed,
            },
        );

        let acc_identity_1 = AccountIdentity::Public(pub_acc_id);
        let acc_identity_2 = AccountIdentity::PublicNoSign(pub_acc_id);

        let acc_identity_2_5 = AccountIdentity::PublicKeycard {
            account_id: pub_acc_id,
            key_path: "path/to/key".to_owned(),
        };

        let acc_identity_3 = AccountIdentity::PrivateOwned(private_reg_acc_id);
        let acc_identity_4 = AccountIdentity::PrivateForeign {
            npk,
            vpk: vpk.clone(),
            kind: regular,
        };
        let acc_identity_5 = AccountIdentity::PrivateOwned(private_pda_acc_id);
        let acc_identity_6 = AccountIdentity::PrivateForeign {
            npk,
            vpk: vpk.clone(),
            kind: PrivateAccountKind::Pda {
                account_id: pda_authority,
                seed: pda_seed,
            },
        };
        let acc_identity_7 = AccountIdentity::PrivateShared {
            ask,
            vpk: vpk.clone(),
        };
        let acc_identity_8 = AccountIdentity::PrivatePdaShared {
            authority: pda_authority,
            seed: pda_seed,
            nsk,
            vpk,
        };

        let ffi_acc_identity_1: FfiAccountIdentity = acc_identity_1.clone().into();
        let ffi_acc_identity_2: FfiAccountIdentity = acc_identity_2.clone().into();
        let ffi_acc_identity_2_5: FfiAccountIdentity = acc_identity_2_5.clone().into();
        let ffi_acc_identity_3: FfiAccountIdentity = acc_identity_3.clone().into();
        let ffi_acc_identity_4: FfiAccountIdentity = acc_identity_4.clone().into();
        let mut ffi_acc_identity_5: FfiAccountIdentity = acc_identity_5.clone().into();
        let ffi_acc_identity_6: FfiAccountIdentity = acc_identity_6.clone().into();
        let ffi_acc_identity_7: FfiAccountIdentity = acc_identity_7.clone().into();
        let ffi_acc_identity_8: FfiAccountIdentity = acc_identity_8.clone().into();

        assert_eq!(ffi_acc_identity_1.kind, FfiAccountIdentityKind::Public);
        assert_eq!(
            ffi_acc_identity_2.kind,
            FfiAccountIdentityKind::PublicNoSign
        );
        assert_eq!(
            ffi_acc_identity_2_5.kind,
            FfiAccountIdentityKind::PublicKeycard
        );
        assert_eq!(
            ffi_acc_identity_3.kind,
            FfiAccountIdentityKind::PrivateOwned
        );
        assert_eq!(
            ffi_acc_identity_4.kind,
            FfiAccountIdentityKind::PrivateForeign
        );
        assert_eq!(
            ffi_acc_identity_5.kind,
            FfiAccountIdentityKind::PrivateOwned
        );
        ffi_acc_identity_5.kind = FfiAccountIdentityKind::PrivatePdaOwned;
        assert_eq!(
            ffi_acc_identity_6.kind,
            FfiAccountIdentityKind::PrivatePdaForeign
        );
        assert_eq!(
            ffi_acc_identity_7.kind,
            FfiAccountIdentityKind::PrivateShared
        );
        assert_eq!(
            ffi_acc_identity_8.kind,
            FfiAccountIdentityKind::PrivatePdaShared
        );

        assert_eq!(ffi_acc_identity_7.nullifier_secret_key.data, nsk);
        assert_eq!(ffi_acc_identity_7.nullifier_public_key.data, npk.0);
        assert_eq!(ffi_acc_identity_8.nullifier_public_key.data, npk.0);
        assert_eq!(
            AccountId::from(ffi_acc_identity_8.account_id),
            private_pda_acc_id
        );

        let acc_identity_res_1: AccountIdentity = (&ffi_acc_identity_1).try_into().unwrap();
        let acc_identity_res_2: AccountIdentity = (&ffi_acc_identity_2).try_into().unwrap();
        let acc_identity_res_2_5: AccountIdentity = (&ffi_acc_identity_2_5).try_into().unwrap();
        let acc_identity_res_3: AccountIdentity = (&ffi_acc_identity_3).try_into().unwrap();
        let acc_identity_res_4: AccountIdentity = (&ffi_acc_identity_4).try_into().unwrap();
        let acc_identity_res_5: AccountIdentity = (&ffi_acc_identity_5).try_into().unwrap();
        let acc_identity_res_6: AccountIdentity = (&ffi_acc_identity_6).try_into().unwrap();
        let acc_identity_res_7: AccountIdentity = (&ffi_acc_identity_7).try_into().unwrap();
        let acc_identity_res_8: AccountIdentity = (&ffi_acc_identity_8).try_into().unwrap();

        assert_eq!(acc_identity_res_1, acc_identity_1);
        assert_eq!(acc_identity_res_2, acc_identity_2);
        assert_eq!(acc_identity_res_2_5, acc_identity_2_5);
        assert_eq!(acc_identity_res_3, acc_identity_3);
        assert_eq!(acc_identity_res_4, acc_identity_4);
        assert_eq!(acc_identity_res_5, acc_identity_5);
        assert_eq!(acc_identity_res_6, acc_identity_6);
        assert_eq!(acc_identity_res_7, acc_identity_7);
        assert_eq!(acc_identity_res_8, acc_identity_8);
    }

    #[test]
    fn a_foreign_private_address_is_filled_on_export_and_checked_on_import() {
        let ask = AuthorizationSecretKey([43; 32]);
        let npk: NullifierPublicKey = (&NullifierSecretKey::from(&ask)).into();
        let vpk = ViewingPublicKey::from_seed(&[44; 32], &[54; 32]);
        for (kind, expected_kind) in [
            (
                PrivateAccountKind::Regular {
                    initial_key: lee::signature::private_initial_key(&ask),
                },
                FfiAccountIdentityKind::PrivateForeign,
            ),
            (
                PrivateAccountKind::Pda {
                    account_id: AccountId::new([46; 32]),
                    seed: PdaSeed::new([47; 32]),
                },
                FfiAccountIdentityKind::PrivatePdaForeign,
            ),
        ] {
            let derived = AccountId::for_private_account(&npk, &vpk, &kind);
            let exported: FfiAccountIdentity = AccountIdentity::PrivateForeign {
                npk,
                vpk: vpk.clone(),
                kind: kind.clone(),
            }
            .into();

            assert_eq!(exported.kind, expected_kind);
            assert_eq!(AccountId::from(exported.account_id), derived);

            let mut contradictory: FfiAccountIdentity = AccountIdentity::PrivateForeign {
                npk,
                vpk: vpk.clone(),
                kind,
            }
            .into();
            contradictory.account_id.data[0] ^= 1;

            assert_eq!(
                AccountIdentity::try_from(&contradictory).unwrap_err(),
                FfiOperationError::InvalidAccountId
            );
        }
    }

    #[test]
    fn a_foreign_regular_account_with_another_initial_key_is_refused() {
        let ask = AuthorizationSecretKey([43; 32]);
        let npk: NullifierPublicKey = (&NullifierSecretKey::from(&ask)).into();
        let vpk = ViewingPublicKey::from_seed(&[44; 32], &[54; 32]);
        let mut mismatched: FfiAccountIdentity = AccountIdentity::PrivateForeign {
            npk,
            vpk,
            kind: PrivateAccountKind::Regular {
                initial_key: lee::signature::private_initial_key(&ask),
            },
        }
        .into();
        mismatched.initial_key.key_commitment.data[0] ^= 1;

        assert_eq!(
            AccountIdentity::try_from(&mismatched).unwrap_err(),
            FfiOperationError::InvalidAccountId
        );
    }

    #[test]
    fn a_public_pda_address_is_filled_on_export_and_checked_on_import() {
        let program = AccountId::new([46; 32]);
        let seed = PdaSeed::new([47; 32]);
        let identity = AccountIdentity::PublicPda { program, seed };

        let exported: FfiAccountIdentity = identity.clone().into();

        assert_eq!(exported.kind, FfiAccountIdentityKind::PublicPda);
        assert_eq!(
            AccountId::from(exported.account_id),
            AccountId::for_public_pda(&program, &seed)
        );
        assert_eq!(AccountIdentity::try_from(&exported).unwrap(), identity);

        let mut contradictory = exported;
        contradictory.account_id.data[0] ^= 1;

        assert_eq!(
            AccountIdentity::try_from(&contradictory).unwrap_err(),
            FfiOperationError::InvalidAccountId
        );
    }

    #[test]
    fn a_public_foreign_address_is_derived_from_its_key_on_export_and_checked_on_import() {
        let key = lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([48; 32]));
        let identity = AccountIdentity::public_foreign(key).unwrap();

        let exported: FfiAccountIdentity = identity.clone().into();

        assert_eq!(exported.kind, FfiAccountIdentityKind::PublicForeign);
        assert_eq!(AccountId::from(exported.account_id), identity.account_id());
        assert_eq!(AccountIdentity::try_from(&exported).unwrap(), identity);

        let mut contradictory = exported;
        contradictory.account_id.data[0] ^= 1;

        assert_eq!(
            AccountIdentity::try_from(&contradictory).unwrap_err(),
            FfiOperationError::InvalidAccountId
        );
    }

    #[test]
    fn inconsistent_derived_keys_are_rejected() {
        let ask = AuthorizationSecretKey([43; 32]);
        let nsk = NullifierSecretKey::from(&ask);
        let vpk = ViewingPublicKey::from_seed(&[44; 32], &[54; 32]);

        let shared = AccountIdentity::PrivateShared {
            ask,
            vpk: vpk.clone(),
        };
        let pda_shared = AccountIdentity::PrivatePdaShared {
            authority: AccountId::new([48; 32]),
            seed: PdaSeed::new([49; 32]),
            nsk,
            vpk,
        };

        let mut tampered_nsk: FfiAccountIdentity = shared.clone().into();
        tampered_nsk.nullifier_secret_key.data[0] ^= 1;
        let mut tampered_npk: FfiAccountIdentity = shared.clone().into();
        tampered_npk.nullifier_public_key.data[0] ^= 1;
        let mut zeroed: FfiAccountIdentity = shared.into();
        zeroed.nullifier_secret_key = FfiBytes32::default();
        zeroed.nullifier_public_key = FfiBytes32::default();
        let mut tampered_pda_npk: FfiAccountIdentity = pda_shared.clone().into();
        tampered_pda_npk.nullifier_public_key.data[0] ^= 1;
        let mut zeroed_pda: FfiAccountIdentity = pda_shared.clone().into();
        zeroed_pda.nullifier_public_key = FfiBytes32::default();

        for inconsistent in [
            &tampered_nsk,
            &tampered_npk,
            &zeroed,
            &tampered_pda_npk,
            &zeroed_pda,
        ] {
            assert_eq!(
                AccountIdentity::try_from(inconsistent).unwrap_err(),
                FfiOperationError::InvalidKeyValue
            );
        }

        let mut wrong_address: FfiAccountIdentity = pda_shared.into();
        wrong_address.account_id.data[0] ^= 1;
        assert_eq!(
            AccountIdentity::try_from(&wrong_address).unwrap_err(),
            FfiOperationError::InvalidAccountId
        );
    }

    #[test]
    fn a_mention_authorizes_only_when_asked_and_carries_its_openings() {
        let openings = [FfiBytes32::from_bytes([4; 32])];
        let mention = |kind, authorizes| FfiAccountMention {
            identity: FfiAccountIdentity {
                kind,
                account_id: FfiBytes32::from_bytes([1; 32]),
                ..FfiAccountIdentity::default()
            },
            program_account_id: FfiBytes32::from_bytes([2; 32]),
            authorizes,
            address_openings: openings.as_ptr(),
            address_openings_size: openings.len(),
        };

        for authorizes in [false, true] {
            let private = AccountMention::try_from(&mention(
                FfiAccountIdentityKind::PrivateOwned,
                authorizes,
            ))
            .unwrap();
            assert_eq!(private.authorizes, authorizes);
            assert_eq!(private.address_openings, BTreeSet::from([[4; 32]]));
        }
        let unsigned =
            AccountMention::try_from(&mention(FfiAccountIdentityKind::PublicNoSign, true)).unwrap();
        assert!(!unsigned.authorizes);
    }
}
