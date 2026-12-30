use std::collections::HashMap;

use key_protocol::key_management::{KeyChain, key_tree::chain_index::ChainIndex};
use lee::{
    Account, AccountId, Recipient, V03State,
    program::Program,
    signature::{PublicAccountSecret, public_account_id},
};
use lee_core::PrivateAccountKind;
use serde::{Deserialize, Serialize};

const PRIVATE_KEY_PUB_ACC_A: [u8; 32] = [
    16, 162, 106, 154, 236, 125, 52, 184, 35, 100, 238, 174, 69, 197, 41, 77, 187, 10, 118, 75, 0,
    11, 148, 238, 185, 181, 133, 17, 220, 72, 124, 77,
];

const PRIVATE_KEY_PUB_ACC_B: [u8; 32] = [
    113, 121, 64, 177, 204, 85, 229, 214, 178, 6, 109, 191, 29, 154, 63, 38, 242, 18, 244, 219, 8,
    208, 35, 136, 23, 127, 207, 237, 216, 169, 190, 27,
];

// LGO-scale balances (10^9 atomic units per LGO): once transactions pay real
// fees, the pre-fee 10_000/20_000 could not afford a single reservation.
const PUB_ACC_A_INITIAL_BALANCE: u128 = 10_000_000_000_000;
const PUB_ACC_B_INITIAL_BALANCE: u128 = 20_000_000_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicAccountPublicInitialData {
    pub account_id: AccountId,
    pub balance: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicAccountPrivateInitialData {
    pub account_id: lee::AccountId,
    pub secret: PublicAccountSecret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateAccountPrivateInitialData {
    pub account: lee_core::account::Account,
    pub key_chain: KeyChain,
    pub chain_index: Option<ChainIndex>,
    pub kind: PrivateAccountKind,
}

impl PrivateAccountPrivateInitialData {
    #[must_use]
    pub fn account_id(&self) -> lee::AccountId {
        self.recipient().account_id()
    }

    /// The public material a sender binds to this account's canonical address.
    #[must_use]
    pub fn recipient(&self) -> Recipient {
        Recipient {
            npk: self.key_chain.nullifier_public_key,
            vpk: self.key_chain.viewing.public_key.clone(),
            kind: self.kind.clone(),
            opening: None,
        }
    }
}

#[must_use]
pub fn initial_pub_accounts_private_keys() -> Vec<PublicAccountPrivateInitialData> {
    let acc1_secret = PublicAccountSecret::new(PRIVATE_KEY_PUB_ACC_A);

    let acc2_secret = PublicAccountSecret::new(PRIVATE_KEY_PUB_ACC_B);

    vec![
        PublicAccountPrivateInitialData {
            account_id: public_account_id(&acc1_secret),
            secret: acc1_secret,
        },
        PublicAccountPrivateInitialData {
            account_id: public_account_id(&acc2_secret),
            secret: acc2_secret,
        },
    ]
}

#[must_use]
pub fn initial_public_user_accounts() -> Vec<PublicAccountPublicInitialData> {
    let initial_account_ids = initial_pub_accounts_private_keys()
        .into_iter()
        .map(|data| data.account_id)
        .collect::<Vec<_>>();

    vec![
        PublicAccountPublicInitialData {
            account_id: initial_account_ids[0],
            balance: PUB_ACC_A_INITIAL_BALANCE,
        },
        PublicAccountPublicInitialData {
            account_id: initial_account_ids[1],
            balance: PUB_ACC_B_INITIAL_BALANCE,
        },
    ]
}

fn initial_public_accounts() -> HashMap<AccountId, Account> {
    [
        (
            system_accounts::bridge_account_id(),
            system_accounts::bridge_account(),
        ),
        (
            system_accounts::clock_account_id(),
            system_accounts::clock_account(),
        ),
        (
            system_accounts::sequencer_stake_config_account_id(),
            system_accounts::sequencer_stake_config_account(None, None),
        ),
        (
            system_accounts::fee_state_account_id(),
            system_accounts::fee_state_account(),
        ),
        (system_accounts::fee_escrow_account_id(), Account::default()),
        (system_accounts::fee_inbox_account_id(), Account::default()),
    ]
    .into_iter()
    .collect()
}

/// System programs changed only by a protocol upgrade, seeded immutable: `system_upgrader`, the
/// root of system program upgrades, and the signature program.
fn protocol_upgradable_programs() -> Vec<(AccountId, Program)> {
    vec![
        (
            programs::system_upgrader_account_id(),
            programs::system_upgrader(),
        ),
        (
            programs::signature_program_id(),
            programs::signature_program(),
        ),
    ]
}

/// `system_upgrader`'s registry: the upgradable system programs, none with an upgrade pending.
fn system_registry() -> (AccountId, Account) {
    let registry = system_upgrader_core::Registry {
        programs: programs::builtin_core_programs()
            .into_iter()
            .map(|(name, _)| (name, None))
            .collect(),
    };
    (
        system_upgrader_core::registry_account_id(),
        Account::default().with_actor_state(
            system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID,
            registry.to_bytes().into(),
        ),
    )
}

/// The pre-genesis state: system accounts and programs, no user account.
#[must_use]
pub fn initial_state() -> V03State {
    genesis_builder().build()
}

/// [`initial_state`] with the test accounts funded, for tests.
#[must_use]
pub fn test_initial_state() -> V03State {
    genesis_builder()
        .with_public_accounts(
            initial_public_user_accounts()
                .into_iter()
                .map(|data| (data.account_id, Account::funded(data.balance))),
        )
        .build()
}

fn genesis_builder() -> lee::GenesisBuilder {
    lee::GenesisBuilder::new()
        .with_public_accounts(initial_public_accounts())
        .with_public_accounts([system_registry()])
        .with_programs_at(
            protocol_upgradable_programs()
                .into_iter()
                .map(|(account_id, program)| (account_id, program, true))
                .chain(
                    programs::builtin_core_programs()
                        .into_iter()
                        .map(|(name, program)| {
                            (AccountId::from_system_program_name(&name), program, false)
                        }),
                ),
        )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use program_loader_core::LoaderActorState as _;

    use super::*;

    const PUB_ACC_A_TEXT_ADDR: &str = "7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain";
    const PUB_ACC_B_TEXT_ADDR: &str = "6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh";

    #[test]
    fn pub_state_consistency() {
        let init_accs_private_data = initial_pub_accounts_private_keys();
        let init_accs_pub_data = initial_public_user_accounts();

        assert_eq!(
            init_accs_private_data[0].account_id,
            init_accs_pub_data[0].account_id
        );

        assert_eq!(
            init_accs_private_data[1].account_id,
            init_accs_pub_data[1].account_id
        );

        assert_eq!(
            init_accs_pub_data[0],
            PublicAccountPublicInitialData {
                account_id: AccountId::from_str(PUB_ACC_A_TEXT_ADDR).unwrap(),
                balance: PUB_ACC_A_INITIAL_BALANCE,
            }
        );

        assert_eq!(
            init_accs_pub_data[1],
            PublicAccountPublicInitialData {
                account_id: AccountId::from_str(PUB_ACC_B_TEXT_ADDR).unwrap(),
                balance: PUB_ACC_B_INITIAL_BALANCE,
            }
        );
    }

    #[test]
    fn the_initial_state_holds_no_test_account() {
        let state = initial_state();
        for data in initial_public_user_accounts() {
            assert_eq!(state.get_account_by_id(data.account_id), Account::default());
        }
    }

    #[test]
    fn the_test_initial_state_funds_the_test_accounts() {
        let state = test_initial_state();
        for data in initial_public_user_accounts() {
            assert_eq!(
                state.get_account_by_id(data.account_id),
                Account::funded(data.balance)
            );
        }
    }

    #[test]
    fn genesis_fee_accounts_are_registered_with_their_records() {
        let state = initial_state();

        let ids = system_accounts::fee_account_ids();
        // state, escrow, inbox — all distinct, all non-default.
        for (i, id) in ids.iter().enumerate() {
            assert_ne!(*id, AccountId::default());
            for other in &ids[i + 1..] {
                assert_ne!(id, other);
            }
            let account = state.get_account_by_id(*id);
            assert_eq!(account.data.native_balance().unwrap(), 0);
        }

        // The fee-state account carries the genesis market state; escrow and
        // inbox start empty.
        let fee_state = fee_core::state::FeeState::from_bytes(
            state
                .get_account_by_id(system_accounts::fee_state_account_id())
                .data
                .actor_state(programs::fee_account_id()),
        );
        assert_eq!(fee_state, fee_core::state::FeeState::genesis());
        for empty_id in [
            system_accounts::fee_escrow_account_id(),
            system_accounts::fee_inbox_account_id(),
        ] {
            assert!(
                state
                    .get_account_by_id(empty_id)
                    .data
                    .actor_states
                    .is_empty()
            );
        }
    }

    #[test]
    fn genesis_system_accounts_have_expected_contents() {
        // System-account IDs must be distinct and non-default, and the genesis
        // bridge account must carry its expected field values. Catches mutations
        // that replace `system_bridge_account` with `Default::default()`, delete
        // its `balance`, or replace `system_bridge_account_id` with
        // `Default::default()`.
        let bridge_id = system_accounts::bridge_account_id();
        assert_ne!(bridge_id, AccountId::default());

        let state = initial_state();

        let bridge = state.get_account_by_id(bridge_id);
        assert_eq!(
            bridge.data.native_balance().unwrap(),
            u128::MAX,
            "the bridge holds the whole supply"
        );
        assert_eq!(
            bridge.data.actor_states.keys().copied().collect::<Vec<_>>(),
            vec![lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID],
            "the bridge holds balance alone, no program's record"
        );
    }

    #[test]
    fn system_upgrader_is_seeded_immutable_with_its_mirror() {
        let state = initial_state();
        let program = programs::system_upgrader_account_id();
        let header = lee_core::program::ProgramHeader::from_loader_actor_state(
            state
                .get_account_by_id(program)
                .data
                .actor_state(lee_core::program::PROGRAM_LOADER_ACCOUNT_ID),
        )
        .unwrap();
        assert!(header.immutable);
        let mirror = lee_core::program::immutable_mirror_commitment(program, &header);
        assert!(state.get_proof_for_commitment(&mirror).is_some());
    }

    #[test]
    fn every_registered_system_program_is_seeded_mutable() {
        let state = initial_state();
        let registry = system_upgrader_core::Registry::from_bytes(
            state
                .get_account_by_id(system_upgrader_core::registry_account_id())
                .data
                .actor_state(system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID),
        )
        .unwrap();
        for name in registry.programs.keys() {
            let header = lee_core::program::ProgramHeader::from_loader_actor_state(
                state
                    .get_account_by_id(AccountId::from_system_program_name(name))
                    .data
                    .actor_state(lee_core::program::PROGRAM_LOADER_ACCOUNT_ID),
            )
            .unwrap();
            assert!(!header.immutable);
        }
    }

    #[test]
    fn genesis_seeds_the_signature_program_immutable_and_unregistered() {
        let state = initial_state();
        let signature = lee_core::signing_key::signature_program_id();
        assert_eq!(
            state.get_program_image_id(signature),
            Some(programs::signature_program().id())
        );
        let header = lee_core::program::ProgramHeader::from_loader_actor_state(
            state
                .get_account_by_id(signature)
                .data
                .actor_state(lee_core::program::PROGRAM_LOADER_ACCOUNT_ID),
        )
        .unwrap();
        assert!(header.immutable);
        let mirror = lee_core::program::immutable_mirror_commitment(signature, &header);
        assert!(state.get_proof_for_commitment(&mirror).is_some());
        let registry = system_upgrader_core::Registry::from_bytes(
            state
                .get_account_by_id(system_upgrader_core::registry_account_id())
                .data
                .actor_state(system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID),
        )
        .unwrap();
        assert_eq!(
            registry
                .programs
                .get(&lee_core::signing_key::SIGNATURE_PROGRAM_NAME),
            None
        );
    }
}
