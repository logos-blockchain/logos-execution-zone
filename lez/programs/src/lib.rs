//! This crate provides [`Program`]s and associated utilities used by LEZ.

#[cfg(feature = "artifacts")]
pub use inner::*;

#[cfg(feature = "artifacts")]
mod inner {

    use std::borrow::Cow;

    use guests::{
        BRIDGE_ELF, BRIDGE_ID, CLOCK_ELF, CLOCK_ID, FEE_ELF, FEE_ID, SEQUENCER_STAKE_ELF,
        SEQUENCER_STAKE_ID, SIGNATURE_ELF, SIGNATURE_ID, SYSTEM_UPGRADER_ELF, SYSTEM_UPGRADER_ID,
    };
    use lee::{AccountId, program::Program};
    use system_upgrader_core::SystemProgramName;

    mod guests {
        include!(concat!(env!("OUT_DIR"), "/lez/programs/mod.rs"));
    }

    pub use bridge_core::BRIDGE_NAME;
    pub use clock_core::CLOCK_NAME;
    pub use fee_core::FEE_NAME;
    pub use sequencer_stake_core::SEQUENCER_STAKE_NAME;
    pub use signature_core::{SIGNATURE_PROGRAM_NAME, signature_program_id};

    #[must_use]
    #[inline]
    pub const fn system_upgrader() -> Program {
        Program::new_unchecked(SYSTEM_UPGRADER_ID, Cow::Borrowed(SYSTEM_UPGRADER_ELF))
    }

    pub use system_upgrader_core::system_upgrader_account_id;

    #[must_use]
    #[inline]
    pub const fn clock() -> Program {
        Program::new_unchecked(CLOCK_ID, Cow::Borrowed(CLOCK_ELF))
    }

    pub use clock_core::clock_account_id;

    #[must_use]
    #[inline]
    pub const fn fee() -> Program {
        Program::new_unchecked(FEE_ID, Cow::Borrowed(FEE_ELF))
    }

    pub use fee_core::fee_account_id;

    #[must_use]
    #[inline]
    pub const fn bridge() -> Program {
        Program::new_unchecked(BRIDGE_ID, Cow::Borrowed(BRIDGE_ELF))
    }

    pub use bridge_core::bridge_account_id;

    #[must_use]
    #[inline]
    pub const fn sequencer_stake() -> Program {
        Program::new_unchecked(SEQUENCER_STAKE_ID, Cow::Borrowed(SEQUENCER_STAKE_ELF))
    }

    pub use sequencer_stake_core::sequencer_stake_account_id;

    /// The guest-callable part of the signature program, run privately for a manual rotation.
    #[must_use]
    #[inline]
    pub const fn signature_program() -> Program {
        Program::new_unchecked(SIGNATURE_ID, Cow::Borrowed(SIGNATURE_ELF))
    }

    /// System programs every zone registers at genesis as upgradable, by name.
    #[must_use]
    pub fn builtin_core_programs() -> [(SystemProgramName, Program); 4] {
        [
            (CLOCK_NAME, clock()),
            (FEE_NAME, fee()),
            (BRIDGE_NAME, bridge()),
            (SEQUENCER_STAKE_NAME, sequencer_stake()),
        ]
    }

    /// `system_upgrader` and the signature program, then the upgradable system programs at their
    /// name-derived addresses.
    ///
    /// The refusal list and the elf check derive from this, genesis from its parts. The fixed
    /// lengths are the enforcement: adding to either half fails to compile until every length
    /// here is updated too.
    #[must_use]
    pub fn builtin_programs() -> [(AccountId, Program); 6] {
        let at_name = |(name, program): (SystemProgramName, Program)| {
            (AccountId::from_system_program_name(&name), program)
        };
        let [clock, fee, bridge, stake] = builtin_core_programs().map(at_name);
        [
            (system_upgrader_account_id(), system_upgrader()),
            (signature_program_id(), signature_program()),
            clock,
            fee,
            bridge,
            stake,
        ]
    }

    #[must_use]
    pub fn builtin_program_account_ids() -> [AccountId; 6] {
        builtin_programs().map(|(account_id, _)| account_id)
    }

    #[cfg(test)]
    mod tests {
        use lee::{Account, AccountId, Actor, PublicTransaction, V03State, public_transaction};

        use super::*;

        mod system_upgrade {
            use std::collections::BTreeMap;

            use lee::{Account, AccountId, Actor, PublicTransaction, V03State, public_transaction};
            use lee_core::{
                BlockId,
                program::{
                    PROGRAM_LOADER_ACCOUNT_ID, SYSTEM_UPGRADER_ACCOUNT_ID, SystemProgramName,
                },
            };
            use program_loader_core::{LoaderActorState as _, Message as LoaderMessage};
            use system_upgrader_core::{
                Approval, MIN_UPGRADE_DELAY, Message, Proposal, Registry, ScheduledUpgrade,
                approval_message, committee_actor, loader_actor, registry_account_id,
                registry_actor, staging_actor,
            };

            use super::super::*;

            const ACTIVATION_HEIGHT: BlockId = MIN_UPGRADE_DELAY + 5;
            const VALID_UNTIL: BlockId = 1_000;
            const CHANNEL_ID: [u8; 32] = [5; 32];
            const SALT: [u8; 32] = [6; 32];

            /// The committee: three accredited keys, so two approvals meet the threshold.
            fn committee_key(seed: u8) -> sequencer_stake_core::ed25519_dalek::SigningKey {
                sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            }

            fn committee_config() -> (AccountId, Account) {
                committee_config_of(1..=4)
            }

            fn committee_config_of(seeds: impl IntoIterator<Item = u8>) -> (AccountId, Account) {
                let entries = seeds
                    .into_iter()
                    .map(|seed| {
                        (
                            sequencer_stake_core::SequencerKey::new(
                                committee_key(seed).verifying_key().to_bytes(),
                            )
                            .unwrap(),
                            sequencer_stake_core::SequencerEntry {
                                serial: 0,
                                account_id: AccountId::new([seed; 32]),
                                total_staked: 10,
                                pending_unstake: None,
                            },
                        )
                    })
                    .collect();
                let config = sequencer_stake_core::SequencerStakeConfig {
                    next_serial: 0,
                    channel_params: Some(sequencer_stake_core::ChannelParams {
                        minimum_sequencer_stake: 1,
                        posting_timeframe: 1,
                        posting_timeout: 2,
                        max_block_size: 1 << 20,
                        finality_depth: 1,
                    }),
                    channel_id: Some(CHANNEL_ID),
                    salt: SALT,
                    entries,
                    params_votes: BTreeMap::new(),
                    slashed: std::collections::BTreeSet::new(),
                };
                (
                    committee_actor().account_id,
                    Account::default()
                        .with_actor_state(sequencer_stake_account_id(), config.to_bytes().into()),
                )
            }

            /// Approvals of `proposal` by the committee keys `seeds`, each through `valid_until`.
            fn approvals_for(proposal: &Proposal, seeds: &[u8], valid_until: u64) -> Vec<Approval> {
                approvals_under(SALT, proposal, seeds, valid_until)
            }

            /// [`approvals_for`], signed for the genesis with `salt`.
            fn approvals_under(
                salt: [u8; 32],
                proposal: &Proposal,
                seeds: &[u8],
                valid_until: u64,
            ) -> Vec<Approval> {
                use sequencer_stake_core::ed25519_dalek::Signer as _;

                seeds
                    .iter()
                    .map(|seed| {
                        let key = committee_key(*seed);
                        Approval {
                            signer: sequencer_stake_core::SequencerKey::new(
                                key.verifying_key().to_bytes(),
                            )
                            .unwrap(),
                            valid_until,
                            signature: key
                                .sign(&approval_message(CHANNEL_ID, salt, proposal, valid_until))
                                .to_bytes()
                                .to_vec(),
                        }
                    })
                    .collect()
            }

            fn schedule_proposal(name: SystemProgramName, first_segment: AccountId) -> Proposal {
                schedule_proposal_for(name, first_segment, false)
            }

            fn schedule_proposal_for(
                name: SystemProgramName,
                first_segment: AccountId,
                immutable: bool,
            ) -> Proposal {
                Proposal::Schedule {
                    name,
                    first_segment,
                    image_id: bridge().id(),
                    immutable,
                    activation_height: ACTIVATION_HEIGHT,
                }
            }

            /// An unsigned transaction to the registry, as the producer builds it.
            fn system_upgrader_tx(actors: &[Actor], message: &Message) -> PublicTransaction {
                let message = public_transaction::Message::try_new(
                    registry_actor(),
                    std::iter::once(registry_actor())
                        .chain(actors.iter().copied())
                        .map(|actor| (actor, lee::Authority::None)),
                    BTreeMap::new(),
                    message,
                )
                .unwrap();
                PublicTransaction::new(
                    message,
                    public_transaction::WitnessSet::from_raw_parts(vec![]),
                )
            }

            /// `clock` deployed upgradable and registered, and `bridge`'s code uploaded
            /// as the new version's segment chain. Returns the chain's account ids.
            fn staged() -> (V03State, Vec<AccountId>) {
                staged_with([(clock_account_id(), clock(), false)])
            }

            /// `programs` deployed, `clock` registered, and the new chain uploaded.
            fn staged_with(
                programs: impl IntoIterator<Item = (AccountId, Program, bool)>,
            ) -> (V03State, Vec<AccountId>) {
                staged_registering(programs, [CLOCK_NAME, FEE_NAME])
            }

            /// `programs` deployed, `names` registered, and the new chain uploaded.
            fn staged_registering(
                programs: impl IntoIterator<Item = (AccountId, Program, bool)>,
                names: impl IntoIterator<Item = SystemProgramName>,
            ) -> (V03State, Vec<AccountId>) {
                let new_code = bridge();
                let user_elf = risc0_binfmt::ProgramBinary::decode(new_code.elf())
                    .unwrap()
                    .user_elf
                    .to_vec();
                let ids: Vec<AccountId> = (0..program_loader_core::segment_count(&user_elf))
                    .map(|i| AccountId::new([0x40_u8.wrapping_add(u8::try_from(i).unwrap()); 32]))
                    .collect();
                let segments = program_loader_core::build_segments(&user_elf, &ids).unwrap();
                let registry = Registry {
                    programs: names.into_iter().map(|name| (name, None)).collect(),
                };
                let state = V03State::new()
                    .with_programs_at(
                        [
                            (system_upgrader_account_id(), system_upgrader(), true),
                            (sequencer_stake_account_id(), sequencer_stake(), false),
                        ]
                        .into_iter()
                        .chain(programs),
                    )
                    .with_public_accounts([
                        committee_config(),
                        (
                            registry_account_id(),
                            Account::default().with_actor_state(
                                SYSTEM_UPGRADER_ACCOUNT_ID,
                                registry.to_bytes().into(),
                            ),
                        ),
                    ])
                    .with_public_accounts(ids.iter().zip(segments).map(|(id, segment)| {
                        (
                            *id,
                            Account::default().with_actor_state(
                                PROGRAM_LOADER_ACCOUNT_ID,
                                segment.to_loader_actor_state().into(),
                            ),
                        )
                    }));
                (state, ids)
            }

            fn schedule_tx(first_segment: AccountId) -> PublicTransaction {
                schedule_tx_with(
                    CLOCK_NAME,
                    first_segment,
                    approvals_for(
                        &schedule_proposal(CLOCK_NAME, first_segment),
                        &[1, 2, 3],
                        VALID_UNTIL,
                    ),
                )
            }

            fn schedule_tx_with(
                name: SystemProgramName,
                first_segment: AccountId,
                approvals: Vec<Approval>,
            ) -> PublicTransaction {
                schedule_tx_for(name, first_segment, false, approvals)
            }

            fn schedule_tx_for(
                name: SystemProgramName,
                first_segment: AccountId,
                immutable: bool,
                approvals: Vec<Approval>,
            ) -> PublicTransaction {
                let upgrade = ScheduledUpgrade {
                    first_segment,
                    image_id: bridge().id(),
                    immutable,
                    activation_height: ACTIVATION_HEIGHT,
                };
                system_upgrader_tx(
                    &[
                        committee_actor(),
                        loader_actor(&name),
                        staging_actor(&name, &upgrade),
                    ],
                    &Message::Schedule {
                        name,
                        first_segment,
                        image_id: bridge().id(),
                        immutable,
                        activation_height: ACTIVATION_HEIGHT,
                        approvals,
                    },
                )
            }

            /// An approved `Schedule` of `clock`'s upgrade to the chain at `first_segment`.
            fn approved_schedule_tx_for(
                first_segment: AccountId,
                immutable: bool,
            ) -> PublicTransaction {
                schedule_tx_for(
                    CLOCK_NAME,
                    first_segment,
                    immutable,
                    approvals_for(
                        &schedule_proposal_for(CLOCK_NAME, first_segment, immutable),
                        &[1, 2, 3],
                        VALID_UNTIL,
                    ),
                )
            }

            /// The same `Schedule` as [`schedule_tx`], for another activation height.
            fn schedule_tx_at(
                first_segment: AccountId,
                activation_height: u64,
            ) -> PublicTransaction {
                let upgrade = ScheduledUpgrade {
                    first_segment,
                    image_id: bridge().id(),
                    immutable: false,
                    activation_height,
                };
                let proposal = Proposal::Schedule {
                    name: CLOCK_NAME,
                    first_segment,
                    image_id: bridge().id(),
                    immutable: false,
                    activation_height,
                };
                system_upgrader_tx(
                    &[
                        committee_actor(),
                        loader_actor(&CLOCK_NAME),
                        staging_actor(&CLOCK_NAME, &upgrade),
                    ],
                    &Message::Schedule {
                        name: CLOCK_NAME,
                        first_segment,
                        image_id: bridge().id(),
                        immutable: false,
                        activation_height,
                        approvals: approvals_for(&proposal, &[1, 2, 3], VALID_UNTIL),
                    },
                )
            }

            fn approved_schedule_tx(
                name: SystemProgramName,
                first_segment: AccountId,
            ) -> PublicTransaction {
                schedule_tx_with(
                    name,
                    first_segment,
                    approvals_for(
                        &schedule_proposal(name, first_segment),
                        &[1, 2, 3],
                        VALID_UNTIL,
                    ),
                )
            }

            fn apply_tx(activation_height: u64) -> PublicTransaction {
                apply_tx_for(CLOCK_NAME, activation_height)
            }

            fn apply_tx_for(name: SystemProgramName, activation_height: u64) -> PublicTransaction {
                system_upgrader_tx(
                    &[loader_actor(&name)],
                    &Message::Apply {
                        name,
                        activation_height,
                    },
                )
            }

            /// Approved by one of the four keys, as many as two thirds leaves out.
            fn cancel_tx(first_segment: AccountId) -> PublicTransaction {
                let proposal = Proposal::Cancel {
                    name: CLOCK_NAME,
                    first_segment,
                    activation_height: ACTIVATION_HEIGHT,
                };
                system_upgrader_tx(
                    &[committee_actor()],
                    &Message::Cancel {
                        name: CLOCK_NAME,
                        first_segment,
                        activation_height: ACTIVATION_HEIGHT,
                        approvals: approvals_for(&proposal, &[4], VALID_UNTIL),
                    },
                )
            }

            fn install_tx(name: SystemProgramName, first_segment: AccountId) -> PublicTransaction {
                install_tx_for(name, first_segment, false)
            }

            fn install_tx_for(
                name: SystemProgramName,
                first_segment: AccountId,
                immutable: bool,
            ) -> PublicTransaction {
                let proposal = Proposal::Install {
                    name,
                    first_segment,
                    image_id: bridge().id(),
                    immutable,
                };
                system_upgrader_tx(
                    &[committee_actor(), loader_actor(&name)],
                    &Message::Install {
                        name,
                        first_segment,
                        image_id: bridge().id(),
                        immutable,
                        approvals: approvals_for(&proposal, &[1, 2, 3], VALID_UNTIL),
                    },
                )
            }

            fn registry(state: &V03State) -> Registry {
                Registry::from_bytes(
                    state
                        .get_account_by_id(registry_account_id())
                        .data
                        .actor_state(SYSTEM_UPGRADER_ACCOUNT_ID),
                )
                .unwrap()
            }

            fn header(state: &V03State, program: AccountId) -> lee_core::program::ProgramHeader {
                lee_core::program::ProgramHeader::from_loader_actor_state(
                    state
                        .get_account_by_id(program)
                        .data
                        .actor_state(PROGRAM_LOADER_ACCOUNT_ID),
                )
                .unwrap()
            }

            fn has_mirror(state: &V03State, program: AccountId) -> bool {
                let commitment = lee_core::program::immutable_mirror_commitment(
                    program,
                    &header(state, program),
                );
                state.get_proof_for_commitment(&commitment).is_some()
            }

            fn schedule(state: &V03State) -> Option<ScheduledUpgrade> {
                registry(state).scheduled(&CLOCK_NAME)
            }

            fn scheduled_at(ids: &[AccountId]) -> Option<ScheduledUpgrade> {
                Some(ScheduledUpgrade {
                    first_segment: ids[0],
                    image_id: bridge().id(),
                    immutable: false,
                    activation_height: ACTIVATION_HEIGHT,
                })
            }

            /// An approved `Schedule` is fee exempt and runs on the default budget, so this bound
            /// is conservative.
            #[test]
            fn a_schedule_approved_by_the_largest_committee_fits_the_gas_cap() {
                let (state, ids) = staged();
                let seeds: Vec<u8> = (1..).take(sequencer_stake_core::MAX_ENTRIES).collect();
                let mut state = state.with_public_accounts([committee_config_of(seeds.clone())]);
                let approvers =
                    &seeds[..sequencer_stake_core::slash_approval_threshold(seeds.len())];
                let tx = schedule_tx_with(
                    CLOCK_NAME,
                    ids[0],
                    approvals_for(
                        &schedule_proposal(CLOCK_NAME, ids[0]),
                        approvers,
                        VALID_UNTIL,
                    ),
                );

                let (charge, diff) = lee::ValidatedStateDiff::from_public_transaction_metered(
                    &tx,
                    &state,
                    1,
                    0,
                    fee_core::market::MAX_GAS_EXEC,
                );
                assert_eq!(charge.revert, None, "used {} cycles", charge.cycles);
                state.apply_state_diff(diff.unwrap()).unwrap();
                assert_eq!(schedule(&state), scheduled_at(&ids));
            }

            #[test]
            fn a_scheduled_upgrade_applies_from_its_height() {
                let (mut state, ids) = staged();
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(clock().id())
                );

                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .expect("scheduling succeeds");
                assert_eq!(schedule(&state), scheduled_at(&ids));

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT - 1,
                        0,
                    )
                    .expect_err("an upgrade can't apply before its height");

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT,
                        0,
                    )
                    .expect("the upgrade applies at its height");
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(bridge().id())
                );
                assert_eq!(schedule(&state), None, "applying clears the schedule");
                assert!(!header(&state, clock_account_id()).immutable);
            }

            #[test]
            fn scheduling_the_signature_program_is_refused() {
                // Seeded as genesis seeds it: immutable and not in the registry.
                let (mut state, ids) =
                    staged_registering([(signature_program_id(), signature_program(), true)], []);

                let err = state
                    .transition_from_public_transaction(
                        &approved_schedule_tx(SIGNATURE_PROGRAM_NAME, ids[0]),
                        1,
                        0,
                    )
                    .expect_err("the signature program changes only by a protocol upgrade");
                assert!(
                    err.to_string().contains("system program is not registered"),
                    "got: {err}"
                );
                assert_eq!(
                    state.get_program_image_id(signature_program_id()),
                    Some(signature_program().id())
                );
            }

            #[test]
            fn an_immutable_upgrade_freezes_the_program() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(
                        &approved_schedule_tx_for(ids[0], true),
                        1,
                        0,
                    )
                    .expect("scheduling an immutable upgrade succeeds");

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT,
                        0,
                    )
                    .expect("the upgrade applies at its height");
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(bridge().id())
                );
                assert!(header(&state, clock_account_id()).immutable);
                assert!(has_mirror(&state, clock_account_id()));

                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx_at(ids[0], ACTIVATION_HEIGHT + MIN_UPGRADE_DELAY + 10),
                        ACTIVATION_HEIGHT + 1,
                        0,
                    )
                    .expect_err("an immutable system program can't be scheduled");
                assert!(
                    err.to_string()
                        .contains("AssertMutable target is immutable"),
                    "got: {err}"
                );
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn scheduling_an_unregistered_system_program_is_refused() {
                // Deployed at its name-derived address, but not in the registry.
                let name = SystemProgramName::new(b"unregistered");
                let (mut state, ids) = staged_with([
                    (clock_account_id(), clock(), false),
                    (AccountId::from_system_program_name(&name), fee(), false),
                ]);
                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx_with(
                            name,
                            ids[0],
                            approvals_for(
                                &schedule_proposal(name, ids[0]),
                                &[1, 2, 3],
                                VALID_UNTIL,
                            ),
                        ),
                        1,
                        0,
                    )
                    .expect_err("only registered system programs can be scheduled");
                assert!(
                    err.to_string().contains("system program is not registered"),
                    "got: {err}"
                );
            }

            #[test]
            fn scheduling_a_system_program_without_a_header_is_refused() {
                let (mut state, ids) = staged_with([]);

                let err = state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .expect_err("there is no clock header to upgrade");
                assert!(
                    format!("{err:?}").contains("UnadmittedPublicActor"),
                    "got: {err:?}"
                );
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn scheduling_an_immutable_system_program_is_refused() {
                let (mut state, ids) = staged_with([(clock_account_id(), clock(), true)]);

                let err = state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .expect_err("an immutable system program can't be upgraded");
                assert!(
                    err.to_string()
                        .contains("AssertMutable target is immutable"),
                    "got: {err}"
                );
                assert_eq!(schedule(&state), None);
            }

            /// `system_upgrader`'s header is immutable, so only a protocol upgrade can repoint it.
            #[test]
            fn system_upgrader_header_cannot_be_updated() {
                let (mut state, ids) = staged();
                let header_before = state.get_account_by_id(system_upgrader_account_id());
                let signer = lee::test_utils::TestSigner::new(0x44);
                let signer_id = signer.account_id();
                let header = Actor::new(system_upgrader_account_id(), PROGRAM_LOADER_ACCOUNT_ID);

                let message = public_transaction::Message::try_new(
                    header,
                    [(header, lee::Authority::None)],
                    BTreeMap::from([(signer_id, lee_core::account::Nonce(0))]),
                    LoaderMessage::UpdateHeader {
                        first_segment: ids[0],
                        immutable: false,
                    },
                )
                .unwrap();
                let witness_set = lee::test_utils::witness_for(&message, &[&signer]);
                let err = state
                    .transition_from_public_transaction(
                        &PublicTransaction::new(message, witness_set),
                        1,
                        0,
                    )
                    .expect_err("system_upgrader's header is immutable");
                assert!(
                    err.to_string().contains("immutable and cannot be updated"),
                    "got: {err}"
                );
                assert_eq!(
                    state.get_account_by_id(system_upgrader_account_id()),
                    header_before
                );
            }

            #[test]
            fn a_cancelled_upgrade_never_applies_and_frees_the_system_program() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                state
                    .transition_from_public_transaction(&cancel_tx(ids[0]), 2, 0)
                    .expect("the pending upgrade is cancelled");
                assert_eq!(schedule(&state), None);

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT,
                        0,
                    )
                    .expect_err("a cancelled upgrade can't apply");
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(clock().id())
                );

                state
                    .transition_from_public_transaction(
                        &schedule_tx_at(ids[0], MIN_UPGRADE_DELAY + 9),
                        3,
                        0,
                    )
                    .expect("the system program can be scheduled again");
            }

            #[test]
            fn an_upgrade_can_be_cancelled_only_before_its_height() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                state
                    .transition_from_public_transaction(&cancel_tx(ids[0]), ACTIVATION_HEIGHT, 0)
                    .expect_err("the upgrade's own block must carry its Apply");
                state
                    .transition_from_public_transaction(
                        &cancel_tx(ids[0]),
                        ACTIVATION_HEIGHT - 1,
                        0,
                    )
                    .expect("cancelling is valid before its height");
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn an_upgrade_applies_only_at_its_height() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT + 1,
                        0,
                    )
                    .expect_err("an upgrade can't apply after its height");
                assert_eq!(schedule(&state), scheduled_at(&ids));
            }

            #[test]
            fn scheduling_within_the_delay_of_the_activation_height_is_refused() {
                let (mut state, ids) = staged();

                state
                    .transition_from_public_transaction(
                        &schedule_tx(ids[0]),
                        ACTIVATION_HEIGHT - MIN_UPGRADE_DELAY,
                        0,
                    )
                    .expect_err("a schedule must land the delay before its activation height");
                assert_eq!(schedule(&state), None);

                state
                    .transition_from_public_transaction(
                        &schedule_tx(ids[0]),
                        ACTIVATION_HEIGHT - MIN_UPGRADE_DELAY - 1,
                        0,
                    )
                    .expect("one block earlier it lands");
            }

            #[test]
            fn a_second_upgrade_at_the_same_height_is_refused() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                let err = state
                    .transition_from_public_transaction(
                        &approved_schedule_tx(FEE_NAME, ids[0]),
                        2,
                        0,
                    )
                    .expect_err("one upgrade per height");
                assert!(
                    err.to_string()
                        .contains("an upgrade is already scheduled at this height"),
                    "got: {err}"
                );
                assert_eq!(registry(&state).scheduled(&FEE_NAME), None);
            }

            /// The loader validates the chain at `Schedule`, so `Apply` can't fail on it.
            #[test]
            fn scheduling_an_invalid_chain_is_refused() {
                let (mut state, _) = staged();

                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx(AccountId::new([0x77; 32])),
                        1,
                        0,
                    )
                    .expect_err("no segment chain starts there");
                assert!(
                    err.to_string()
                        .contains("must decode as a valid ProgramSegment"),
                    "got: {err}"
                );
                assert_eq!(schedule(&state), None);
            }

            /// Approvers sign the code, not just where it lives: a chain computing to another image
            /// ID is refused by the loader.
            #[test]
            fn scheduling_a_chain_with_another_image_id_is_refused() {
                let (mut state, ids) = staged();
                let image_id = clock().id();
                let upgrade = ScheduledUpgrade {
                    first_segment: ids[0],
                    image_id,
                    immutable: false,
                    activation_height: ACTIVATION_HEIGHT,
                };
                let proposal = Proposal::Schedule {
                    name: CLOCK_NAME,
                    first_segment: ids[0],
                    image_id,
                    immutable: false,
                    activation_height: ACTIVATION_HEIGHT,
                };
                let tx = system_upgrader_tx(
                    &[
                        committee_actor(),
                        loader_actor(&CLOCK_NAME),
                        staging_actor(&CLOCK_NAME, &upgrade),
                    ],
                    &Message::Schedule {
                        name: CLOCK_NAME,
                        first_segment: ids[0],
                        image_id,
                        immutable: false,
                        activation_height: ACTIVATION_HEIGHT,
                        approvals: approvals_for(&proposal, &[1, 2, 3], VALID_UNTIL),
                    },
                );

                let err = state
                    .transition_from_public_transaction(&tx, 1, 0)
                    .expect_err("the chain is bridge's code, not clock's");
                assert!(
                    err.to_string()
                        .contains("the chain's image ID is not the expected one"),
                    "got: {err}"
                );
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn installing_a_chain_with_another_image_id_is_refused() {
                let (mut state, ids) = staged();
                let name = SystemProgramName::new(b"new_system_program");
                let image_id = clock().id();
                let proposal = Proposal::Install {
                    name,
                    first_segment: ids[0],
                    image_id,
                    immutable: false,
                };
                let tx = system_upgrader_tx(
                    &[committee_actor(), loader_actor(&name)],
                    &Message::Install {
                        name,
                        first_segment: ids[0],
                        image_id,
                        immutable: false,
                        approvals: approvals_for(&proposal, &[1, 2, 3], VALID_UNTIL),
                    },
                );

                let err = state
                    .transition_from_public_transaction(&tx, 1, 0)
                    .expect_err("the chain is bridge's code, not clock's");
                assert!(
                    err.to_string()
                        .contains("the chain's image ID is not the expected one"),
                    "got: {err}"
                );
                assert_eq!(registry(&state).programs.get(&name), None);
            }

            /// Its staging header already holds the cancelled proposal's chain.
            #[test]
            fn rescheduling_a_cancelled_upgrade_unchanged_is_refused() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();
                state
                    .transition_from_public_transaction(&cancel_tx(ids[0]), 2, 0)
                    .unwrap();

                let err = state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 3, 0)
                    .expect_err("the staging header is taken");
                assert!(
                    err.to_string().contains("header target already deployed"),
                    "got: {err}"
                );
            }

            #[test]
            fn scheduling_validates_the_chain_into_a_staging_header() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                let staging = staging_actor(&CLOCK_NAME, &scheduled_at(&ids).unwrap());
                assert_eq!(
                    state.get_program_image_id(staging.account_id),
                    Some(bridge().id())
                );
            }

            #[test]
            fn cancelling_a_different_upgrade_is_refused() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                let err = state
                    .transition_from_public_transaction(
                        &cancel_tx(AccountId::new([0x77; 32])),
                        2,
                        0,
                    )
                    .expect_err("only the pending upgrade can be cancelled");
                assert!(
                    err.to_string()
                        .contains("the upgrade does not match the system program's schedule"),
                    "got: {err}"
                );
                assert!(schedule(&state).is_some(), "the pending upgrade is kept");
            }

            #[test]
            fn cancelling_with_nothing_scheduled_is_refused() {
                let (mut state, ids) = staged();

                state
                    .transition_from_public_transaction(&cancel_tx(ids[0]), 1, 0)
                    .expect_err("there is nothing to cancel");
            }

            #[test]
            fn a_second_schedule_while_one_is_pending_is_refused() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx_at(AccountId::new([0x77; 32]), 9),
                        2,
                        0,
                    )
                    .expect_err("one upgrade may be pending at a time");
                assert!(
                    err.to_string()
                        .contains("system program already has a scheduled upgrade"),
                    "got: {err}"
                );
                assert_eq!(
                    schedule(&state),
                    scheduled_at(&ids),
                    "the pending upgrade is kept"
                );
            }

            #[test]
            fn system_upgrader_refuses_a_message_from_another_actor() {
                let (state, ids) = staged();
                let sender = test_programs::scripted();
                let sender_actor = Actor::new(
                    AccountId::new([0x55; 32]),
                    AccountId::for_test_program(sender.id()),
                );
                let mut state = state.with_programs([sender]);
                state.force_insert_account(sender_actor.account_id, Account::default());

                let script = test_guest_core::Script::default().send_sync(
                    registry_actor(),
                    &Message::Schedule {
                        name: CLOCK_NAME,
                        first_segment: ids[0],
                        image_id: bridge().id(),
                        immutable: false,
                        activation_height: ACTIVATION_HEIGHT,
                        approvals: approvals_for(
                            &schedule_proposal(CLOCK_NAME, ids[0]),
                            &[1, 2, 3],
                            VALID_UNTIL,
                        ),
                    },
                );
                let message = public_transaction::Message::try_new(
                    sender_actor,
                    [
                        (sender_actor, lee::Authority::None),
                        (registry_actor(), lee::Authority::None),
                    ],
                    BTreeMap::new(),
                    script,
                )
                .unwrap();
                let tx = PublicTransaction::new(
                    message,
                    public_transaction::WitnessSet::from_raw_parts(vec![]),
                );

                let err = state
                    .transition_from_public_transaction(&tx, 1, 0)
                    .expect_err("system_upgrader runs only at the top level");
                assert!(
                    err.to_string()
                        .contains("system_upgrader may only be invoked at the top level"),
                    "got: {err}"
                );
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn installing_a_new_system_program_deploys_it_mutable() {
                let (mut state, ids) = staged();
                let name = SystemProgramName::new(b"new_system_program");
                let program = AccountId::from_system_program_name(&name);

                state
                    .transition_from_public_transaction(&install_tx(name, ids[0]), 1, 0)
                    .expect("a new system program installs");
                assert_eq!(state.get_program_image_id(program), Some(bridge().id()));
                let header = lee_core::program::ProgramHeader::from_loader_actor_state(
                    state
                        .get_account_by_id(program)
                        .data
                        .actor_state(PROGRAM_LOADER_ACCOUNT_ID),
                )
                .unwrap();
                assert!(
                    !header.immutable,
                    "an installed system program is upgradable"
                );
                assert_eq!(
                    registry(&state).programs.get(&name),
                    Some(&None),
                    "an installed system program is registered, with nothing pending"
                );
            }

            #[test]
            fn installing_a_system_program_immutable_freezes_it() {
                let (mut state, ids) = staged();
                let name = SystemProgramName::new(b"new_system_program");
                let program = AccountId::from_system_program_name(&name);

                state
                    .transition_from_public_transaction(&install_tx_for(name, ids[0], true), 1, 0)
                    .expect("a new system program installs immutable");
                assert_eq!(state.get_program_image_id(program), Some(bridge().id()));
                assert!(header(&state, program).immutable);
                assert!(has_mirror(&state, program));
                assert_eq!(registry(&state).programs.get(&name), Some(&None));

                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx_for(
                            name,
                            ids[0],
                            false,
                            approvals_for(
                                &schedule_proposal(name, ids[0]),
                                &[1, 2, 3],
                                VALID_UNTIL,
                            ),
                        ),
                        2,
                        0,
                    )
                    .expect_err("an immutable system program can't be scheduled");
                assert!(
                    err.to_string()
                        .contains("AssertMutable target is immutable"),
                    "got: {err}"
                );
            }

            /// A system program installed through `system_upgrader` is the one genesis seeds under
            /// the same name: same code, same image ID, as upgradable. Only its segment accounts
            /// differ.
            #[test]
            fn an_installed_system_program_matches_a_genesis_seeded_one() {
                let name = SystemProgramName::new(b"new_system_program");
                let program = AccountId::from_system_program_name(&name);

                let (mut installed, ids) = staged();
                installed
                    .transition_from_public_transaction(&install_tx(name, ids[0]), 1, 0)
                    .expect("a new system program installs");
                let seeded = V03State::new().with_programs_at([(program, bridge(), false)]);

                let reconstructed = installed.get_builtin_program(program);
                assert!(
                    reconstructed.is_some(),
                    "the installed program reconstructs"
                );
                assert_eq!(
                    reconstructed,
                    seeded.get_builtin_program(program),
                    "the same image ID and bytecode reconstruct from both"
                );
                assert_eq!(
                    header(&installed, program).immutable,
                    header(&seeded, program).immutable
                );
            }

            #[test]
            fn installing_over_an_existing_system_program_is_refused() {
                let (mut state, ids) = staged();

                let err = state
                    .transition_from_public_transaction(&install_tx(CLOCK_NAME, ids[0]), 1, 0)
                    .expect_err("clock is already registered");
                assert!(
                    err.to_string()
                        .contains("system program is already registered"),
                    "got: {err}"
                );
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(clock().id())
                );
            }

            #[test]
            fn installing_the_signature_program_is_refused() {
                let (mut state, ids) = staged();

                let err = state
                    .transition_from_public_transaction(
                        &install_tx(SIGNATURE_PROGRAM_NAME, ids[0]),
                        1,
                        0,
                    )
                    .expect_err("the signature program is seeded only at genesis");
                assert!(
                    err.to_string()
                        .contains("the signature program cannot be installed"),
                    "got: {err}"
                );
                assert_eq!(state.get_program_image_id(signature_program_id()), None);
            }

            fn refused_schedule(approvals: Vec<Approval>, block: u64, expected: &str) {
                let (mut state, ids) = staged();
                let err = state
                    .transition_from_public_transaction(
                        &schedule_tx_with(CLOCK_NAME, ids[0], approvals),
                        block,
                        0,
                    )
                    .expect_err("the approvals don't authorize this schedule");
                assert!(err.to_string().contains(expected), "got: {err}");
                assert_eq!(schedule(&state), None);
            }

            #[test]
            fn a_schedule_below_the_approval_threshold_is_refused() {
                let (_, ids) = staged();
                refused_schedule(
                    approvals_for(&schedule_proposal(CLOCK_NAME, ids[0]), &[1, 2], VALID_UNTIL),
                    1,
                    "fewer approvals than the threshold",
                );
            }

            #[test]
            fn an_approval_from_outside_the_committee_is_refused() {
                let (_, ids) = staged();
                refused_schedule(
                    approvals_for(&schedule_proposal(CLOCK_NAME, ids[0]), &[1, 9], VALID_UNTIL),
                    1,
                    "does not accredit",
                );
            }

            #[test]
            fn a_duplicate_approver_is_refused() {
                let (_, ids) = staged();
                refused_schedule(
                    approvals_for(&schedule_proposal(CLOCK_NAME, ids[0]), &[1, 1], VALID_UNTIL),
                    1,
                    "the same key approved twice",
                );
            }

            #[test]
            fn an_approval_for_another_action_is_refused() {
                let (_, ids) = staged();
                let cancel = Proposal::Cancel {
                    name: CLOCK_NAME,
                    first_segment: ids[0],
                    activation_height: ACTIVATION_HEIGHT,
                };
                refused_schedule(
                    approvals_for(&cancel, &[1, 2, 3], VALID_UNTIL),
                    1,
                    "should verify against its signer",
                );
            }

            #[test]
            fn an_approval_for_another_genesis_on_the_channel_is_refused() {
                let (_, ids) = staged();
                refused_schedule(
                    approvals_under(
                        [7; 32],
                        &schedule_proposal(CLOCK_NAME, ids[0]),
                        &[1, 2, 3],
                        VALID_UNTIL,
                    ),
                    1,
                    "should verify against its signer",
                );
            }

            #[test]
            fn an_expired_approval_is_refused() {
                let (_, ids) = staged();
                refused_schedule(
                    approvals_for(&schedule_proposal(CLOCK_NAME, ids[0]), &[1, 2, 3], 3),
                    4,
                    "outside of the validity window",
                );
            }

            #[test]
            fn an_unscheduled_upgrade_is_refused() {
                let (mut state, _) = staged();

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT),
                        ACTIVATION_HEIGHT,
                        0,
                    )
                    .expect_err("nothing was scheduled");
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(clock().id())
                );
            }

            #[test]
            fn an_apply_for_another_height_is_refused() {
                let (mut state, ids) = staged();
                state
                    .transition_from_public_transaction(&schedule_tx(ids[0]), 1, 0)
                    .unwrap();

                state
                    .transition_from_public_transaction(
                        &apply_tx(ACTIVATION_HEIGHT + 1),
                        ACTIVATION_HEIGHT + 1,
                        0,
                    )
                    .expect_err("the height differs from the scheduled one");
                assert_eq!(
                    state.get_program_image_id(clock_account_id()),
                    Some(clock().id())
                );
                assert_eq!(schedule(&state), scheduled_at(&ids));
            }
        }

        fn deposit_tx(
            op_id: [u8; 32],
            recipient_id: AccountId,
            amount: bridge_core::BridgeAmount,
        ) -> PublicTransaction {
            let receipt = Actor::new(
                bridge_core::deposit_receipt_account_id(bridge_account_id(), op_id),
                bridge_account_id(),
            );
            let message = public_transaction::Message {
                admission_evidence: vec![lee::PublicAccountEvidence::Pda {
                    program: bridge_account_id(),
                    seed: bridge_core::deposit_receipt_seed(op_id),
                }],
                ..public_transaction::Message::try_new(
                    receipt,
                    vec![
                        (receipt, lee::Authority::None),
                        (
                            Actor::native_balance(bridge_core::compute_bridge_account_id(
                                bridge_account_id(),
                            )),
                            lee::Authority::None,
                        ),
                        (Actor::native_balance(recipient_id), lee::Authority::None),
                    ],
                    std::collections::BTreeMap::new(),
                    bridge_core::Message::Deposit {
                        l1_deposit_op_id: op_id,
                        recipient_id,
                        amount,
                    },
                )
                .unwrap()
            };

            PublicTransaction::new(
                message,
                public_transaction::WitnessSet::from_raw_parts(vec![]),
            )
        }

        #[test]
        fn bridge_deposit_emits_one_event_and_its_replay_emits_none() {
            let recipient_id = AccountId::new([5; 32]);
            let op_id = [9; 32];
            let amount = 1_000;
            let mut state = V03State::new()
                .with_public_accounts([
                    (
                        bridge_core::compute_bridge_account_id(bridge_account_id()),
                        Account::funded(u128::from(amount)),
                    ),
                    (recipient_id, Account::default()),
                ])
                .with_programs_at([(bridge_account_id(), bridge(), true)]);

            let tx = deposit_tx(op_id, recipient_id, amount);
            let events = state.transition_from_public_transaction(&tx, 1, 0).unwrap();

            assert_eq!(events.len(), 1);
            assert_eq!(events[0].account_id, bridge_account_id());
            assert_eq!(
                events[0].event.selector,
                bridge_core::event::Deposit::SELECTOR
            );
            assert_eq!(
                bridge_core::event::Deposit::from_bytes(&events[0].event.data).unwrap(),
                bridge_core::event::Deposit {
                    l1_deposit_op_id: op_id,
                    recipient_id,
                    amount,
                }
            );

            let replayed = state.transition_from_public_transaction(&tx, 2, 0);

            assert!(matches!(
                &replayed,
                Err(lee::error::LeeError::ProgramExecutionFailed(msg))
                    if msg.contains("Deposit was already processed")
            ));
        }

        #[test]
        fn builtin_constructors_carry_their_ids_and_elfs() {
            let bridge_program = bridge();
            let sequencer_stake_program = sequencer_stake();

            assert_eq!(bridge_program.id(), BRIDGE_ID);
            assert_eq!(bridge_program.elf(), BRIDGE_ELF);
            assert_eq!(sequencer_stake_program.id(), SEQUENCER_STAKE_ID);
            assert_eq!(sequencer_stake_program.elf(), SEQUENCER_STAKE_ELF);
        }

        #[test]
        fn builtin_program_ids_match_elfs() {
            for (_, program) in builtin_programs() {
                let rebuilt = Program::new(program.elf().to_vec().into()).unwrap();
                assert_eq!(rebuilt.id(), program.id());
            }
        }

        #[test]
        fn signature_program_id_collides_with_no_reserved_address() {
            let reserved = [
                lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID,
                lee_core::program::SYSTEM_UPGRADER_ACCOUNT_ID,
                lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
            ];
            assert!(
                !reserved
                    .into_iter()
                    .chain(
                        builtin_program_account_ids()
                            .into_iter()
                            .filter(|&account_id| account_id != signature_program_id())
                    )
                    .any(|account_id| account_id == signature_program_id())
            );
        }

        mod signature {
            use lee::{
                program::Program,
                test_utils::{PINNED_ACCOUNT_ID, PINNED_SECRET},
            };
            use lee_core::{
                account::{AccountId, Actor, ActorState},
                program::{ReceiveInput, Transition},
                signing_key::{KeyType, RotationCount, SignatureMessage, SigningKeyState},
            };
            use signature_core::{AccountRotation, Message};

            use super::super::*;

            const CYCLE_BUDGET: u64 = 64 << 20;

            fn run(message: &[u8]) -> Result<Transition, lee::error::LeeError> {
                let receiver = Actor::new(AccountId::new([80; 32]), signature_program_id());
                let input = ReceiveInput {
                    receiver,
                    from: None,
                    grants: [receiver].into(),
                    pre_state: ActorState::empty(),
                    message: message.to_vec(),
                };
                signature_program().handle_message_for_tests(&input, CYCLE_BUDGET)
            }

            fn rotation(secret: [u8; 32], account: AccountId, next: SigningKeyState) -> Vec<u8> {
                borsh::to_vec(&Message::ManualRotation {
                    rotations: vec![AccountRotation {
                        secret,
                        account,
                        rotation_count: RotationCount(1),
                        next,
                    }],
                })
                .unwrap()
            }

            fn key(key_type: KeyType, byte: u8) -> SigningKeyState {
                SigningKeyState {
                    key_type,
                    key_commitment: [byte; 32],
                }
            }

            #[test]
            fn the_guests_account_id_matches_the_pinned_vector() {
                let next = key(KeyType::Schnorr, 3);
                assert!(run(&rotation(PINNED_SECRET, PINNED_ACCOUNT_ID, next)).is_ok());
                assert!(run(&rotation(PINNED_SECRET, AccountId::new([1; 32]), next)).is_err());
            }

            #[test]
            fn manual_rotation_sends_one_set_key_per_account() {
                let first = lee::signature::PublicAccountSecret::new([11; 32]);
                let second = lee::signature::PublicAccountSecret::new([12; 32]);
                let rotations = [
                    (&first, RotationCount(1), key(KeyType::Schnorr, 3)),
                    (&second, RotationCount(6), key(KeyType::Schnorr, 4)),
                ];
                let message = Message::ManualRotation {
                    rotations: rotations
                        .iter()
                        .map(|&(secret, rotation_count, next)| AccountRotation {
                            secret: *secret.value(),
                            account: lee::signature::public_account_id(secret),
                            rotation_count,
                            next,
                        })
                        .collect(),
                };

                let response = run(&borsh::to_vec(&message).unwrap()).unwrap().response;

                assert_eq!(response.post_state, None);
                assert!(response.async_messages.is_empty());
                assert!(response.events.is_empty());
                let sent: Vec<(Actor, SignatureMessage)> = response
                    .sync_messages
                    .iter()
                    .map(|sent| (sent.to, borsh::from_slice(&sent.message).unwrap()))
                    .collect();
                let expected: Vec<(Actor, SignatureMessage)> = rotations
                    .iter()
                    .map(|&(secret, rotation_count, next)| {
                        (
                            Actor::new(
                                lee::signature::public_account_id(secret),
                                signature_program_id(),
                            ),
                            SignatureMessage::SetKey {
                                rotation_count,
                                next,
                            },
                        )
                    })
                    .collect();
                assert_eq!(sent, expected);
            }

            #[test]
            fn a_set_key_sent_to_the_guest_panics() {
                let set_key = SignatureMessage::SetKey {
                    rotation_count: RotationCount(1),
                    next: key(KeyType::Schnorr, 3),
                };
                assert!(run(&borsh::to_vec(&set_key).unwrap()).is_err());
            }

            #[test]
            fn manual_rotation_with_no_accounts_panics() {
                let message = Message::ManualRotation {
                    rotations: Vec::new(),
                };
                assert!(run(&borsh::to_vec(&message).unwrap()).is_err());
            }

            #[test]
            fn the_signature_program_binary_matches_its_image_id() {
                let rebuilt = Program::new(signature_program().elf().to_vec().into()).unwrap();
                assert_eq!(rebuilt.id(), SIGNATURE_ID);
            }
        }

        #[test]
        fn builtin_account_ids_are_distinct() {
            let ids = builtin_program_account_ids();
            let unique: std::collections::BTreeSet<_> = ids.iter().collect();
            assert_eq!(unique.len(), ids.len());
        }

        /// Genesis registers in this order and each registration takes the next
        /// merkle leaf, so reordering either half moves every later builtin's
        /// leaf and with it the genesis fingerprint.
        #[test]
        fn builtin_registration_order_is_pinned() {
            assert_eq!(
                builtin_program_account_ids(),
                [
                    system_upgrader_account_id(),
                    signature_program_id(),
                    clock_account_id(),
                    fee_account_id(),
                    bridge_account_id(),
                    sequencer_stake_account_id(),
                ]
            );
        }

        #[test]
        fn every_builtin_reads_its_image_id_from_its_header_as_its_chain_computes_it() {
            let state = V03State::new().with_programs_at(
                builtin_programs().map(|(account_id, program)| (account_id, program, true)),
            );
            for (account_id, program) in builtin_programs() {
                let (_, elf) = state
                    .get_builtin_program(account_id)
                    .expect("a builtin resolves from its chain");
                let computed = Program::new(elf.into())
                    .expect("a builtin's chain is a valid binary")
                    .id();
                assert_eq!(computed, program.id());
                assert_eq!(state.get_program_image_id(account_id), Some(computed));

                let user_elf = risc0_binfmt::ProgramBinary::decode(program.elf())
                    .unwrap()
                    .user_elf;
                let (_, memory) = program_loader_core::loadable_memory(user_elf).unwrap();
                assert!(memory <= program_loader_core::MAX_LOADABLE_MEMORY);
            }
        }
    }
}
