use chain_state::{
    apply::opening_fee_state,
    classify::{ClassifyError, FeeClass, classify},
};
use common::transaction::LeeTransaction;
use fee_core::{
    assess::{FeeTxView, fee_reserve},
    market,
    validity::{FeeError, validate_static_tx},
};
use lee::AccountId;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("designated payer {payer:?} authorized nothing in this transaction")]
    UnauthorizedPayer { payer: AccountId },

    #[error("payer {payer:?} holds {balance} but the fee reserve is {fee_reserve}")]
    PayerCannotFund {
        payer: AccountId,
        balance: u128,
        fee_reserve: u128,
    },

    #[error("payer {payer:?} holds a native balance actor state that is not canonically encoded")]
    PayerBalanceMalformed { payer: AccountId },

    #[error(
        "private transaction has a public part that can fail but no fee fallback: fund the payer \
         beforehand or declare a public payer"
    )]
    MissingFeeFallback,

    #[error("transaction fee classification failed")]
    Classification(#[from] ClassifyError),

    #[error(transparent)]
    FeeCore(#[from] FeeError),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The fee market priced off the head state, for wallets sizing `max_fee`.
pub struct FeeStateQuote {
    /// The block height the quoted state settled at, for staleness checks.
    pub height: u64,
    pub base_fee_exec: u64,
    pub base_fee_stor: u64,
    pub next_base_fee_exec_floor: u64,
    pub next_base_fee_exec_ceiling: u64,
    pub next_base_fee_stor_floor: u64,
    pub next_base_fee_stor_ceiling: u64,
    pub max_gas_exec: u64,
    pub max_gas_stor: u64,
}

/// Screens a submitted transaction against the head state.
pub fn screen(tx: &LeeTransaction, state: &lee::V03State) -> Result<()> {
    let class = classify(tx, false)?;
    let FeeClass::Charged(view) = class else {
        return Ok(());
    };
    let fee_state = opening_fee_state(state);

    validate_static_tx(&view, &fee_state)?;

    let payer = match view {
        // A fee paid inside the proof leaves nothing to check against the payer, but only its
        // fallback pays when the public part fails.
        FeeTxView::Private { .. } => {
            // the public part can't fail if the only public thing is paying the fee
            if !tx.public_part_can_fail() {
                return Ok(());
            }

            // otherwise, it needs to have a fallback in case public part fails
            let has_fallback = matches!(
                tx,
                LeeTransaction::PrivacyPreserving(tx) if tx
                    .message()
                    .execution
                    .proven_fee
                    .as_ref()
                    .is_some_and(|fee| fee.fallback.is_some())
            );
            return if has_fallback {
                Ok(())
            } else {
                Err(Error::MissingFeeFallback)
            };
        }
        FeeTxView::Public { payer, .. } => payer,
    };
    if !tx.is_fee_authorized() {
        return Err(Error::UnauthorizedPayer { payer });
    }

    let fee_reserve = fee_reserve(&view, &fee_state);
    let balance = state
        .get_account_by_id(payer)
        .data
        .native_balance()
        .or(Err(Error::PayerBalanceMalformed { payer }))?;
    if balance < fee_reserve {
        return Err(Error::PayerCannotFund {
            payer,
            balance,
            fee_reserve,
        });
    }

    Ok(())
}

/// Prices the next block off the head state's fee market.
#[must_use]
pub fn fee_quote(state: &lee::V03State) -> FeeStateQuote {
    let fee_state = opening_fee_state(state);
    let step_exec = |gas_used: u64| {
        market::next_base_fee(
            fee_state.base_fee_exec,
            gas_used,
            market::TARGET_GAS_EXEC,
            market::D_EXEC,
            market::BASE_FEE_EXEC_MIN,
            market::BASE_FEE_EXEC_MAX,
        )
    };
    let step_stor = |gas_used: u64| {
        market::next_base_fee(
            fee_state.base_fee_stor,
            gas_used,
            market::TARGET_GAS_STOR,
            market::D_STOR,
            market::BASE_FEE_STOR_MIN,
            market::BASE_FEE_STOR_MAX,
        )
    };

    FeeStateQuote {
        height: fee_state.height,
        base_fee_exec: fee_state.base_fee_exec,
        base_fee_stor: fee_state.base_fee_stor,
        next_base_fee_exec_floor: step_exec(0),
        next_base_fee_exec_ceiling: step_exec(market::MAX_GAS_EXEC),
        next_base_fee_stor_floor: step_stor(0),
        next_base_fee_stor_ceiling: step_stor(market::MAX_GAS_STOR),
        max_gas_exec: market::MAX_GAS_EXEC,
        max_gas_stor: market::MAX_GAS_STOR,
    }
}

#[cfg(test)]
mod tests {
    use common::test_utils::{
        create_transaction_native_token_transfer,
        create_transaction_native_token_transfer_with_fees,
        create_transaction_native_token_transfer_without_fee,
    };
    use fee_core::BlockFeeSummary;
    use lee::{AccountId, FeeDeclaration, test_utils::TestSigner};
    use testnet_initial_state::{initial_pub_accounts_private_keys, test_initial_state};

    use super::*;

    /// The gas limit test transactions declare (`test_fee_declaration`).
    const TEST_GAS_LIMIT: u64 = 2_000_000;

    /// A funded account of the initial state, and the key that signs for it.
    fn funded() -> (AccountId, TestSigner) {
        let accounts = initial_pub_accounts_private_keys();
        (
            accounts[0].account_id,
            TestSigner::from(&accounts[0].secret),
        )
    }

    fn recipient() -> AccountId {
        initial_pub_accounts_private_keys()[1].account_id
    }

    fn wire_size(tx: &LeeTransaction) -> u64 {
        u64::try_from(borsh::to_vec(tx).expect("serializes").len()).expect("fits")
    }

    /// What the block transition says about the same transaction: admission
    /// must be at least as strict for the checks both run, so nothing it
    /// admits is unbuildable.
    fn settle_verdict(tx: &LeeTransaction, state: &lee::V03State) -> Result<(), String> {
        let mut scratch = state.clone();
        let opening = opening_fee_state(state);
        let mut summary = BlockFeeSummary::default();
        chain_state::apply::settle_transaction(
            tx,
            &mut scratch,
            &opening,
            2,
            200,
            0,
            &mut summary,
            lee::DevProofs::Allowed,
        )
        .map(drop)
        .map_err(|err| err.to_string())
    }

    #[test]
    fn a_funded_transfer_is_admitted() {
        let state = test_initial_state();
        let (from, signer) = funded();
        let tx = create_transaction_native_token_transfer(from, 0, recipient(), 10, &signer);

        screen(&tx, &state).expect("a well-formed, funded transfer is admitted");
        settle_verdict(&tx, &state).expect("and the block transition agrees");
    }

    #[test]
    fn a_transfer_without_a_fee_is_rejected() {
        let state = test_initial_state();
        let (from, signer) = funded();
        // Omitting the fee would be executed for free if admitted; the door
        // turns it away, and the block transition agrees.
        let tx =
            create_transaction_native_token_transfer_without_fee(from, 0, recipient(), 10, &signer);

        assert!(matches!(
            screen(&tx, &state).expect_err("a fee-less transfer is turned away at the door"),
            Error::Classification(ClassifyError::MissingFeeDeclaration)
        ));
        assert!(settle_verdict(&tx, &state).is_err());
    }

    #[test]
    fn a_gas_limit_beyond_the_block_cap_is_rejected() {
        let state = test_initial_state();
        let (from, signer) = funded();
        let tx = create_transaction_native_token_transfer_with_fees(
            from,
            0,
            recipient(),
            10,
            &signer,
            FeeDeclaration::new(from, market::MAX_GAS_EXEC + 1, 0, u128::MAX >> 1),
        );

        let err = screen(&tx, &state).expect_err("no block can execute that much gas");
        assert!(matches!(
            err,
            Error::FeeCore(FeeError::GasLimitAboveCap { gas_limit })
            if gas_limit == market::MAX_GAS_EXEC + 1
        ));
        assert!(settle_verdict(&tx, &state).is_err());
    }

    #[test]
    fn a_max_fee_below_the_reserve_is_rejected() {
        let state = test_initial_state();
        let (from, signer) = funded();
        let tx = create_transaction_native_token_transfer_with_fees(
            from,
            0,
            recipient(),
            10,
            &signer,
            FeeDeclaration::new(from, TEST_GAS_LIMIT, 7, 1),
        );

        // At the genesis base fees of 8/8 the reserve prices the declared
        // gas limit, the serialized bytes, and the tip.
        let fee_state = opening_fee_state(&state);
        let expected = u128::from(TEST_GAS_LIMIT) * u128::from(fee_state.base_fee_exec)
            + u128::from(wire_size(&tx)) * u128::from(fee_state.base_fee_stor)
            + 7;

        let err = screen(&tx, &state).expect_err("a max_fee of 1 covers nothing");
        assert!(matches!(
            err,
            Error::FeeCore(FeeError::MaxFeeBelowReserve {
                fee_reserve,
                max_fee,
            }) if fee_reserve == expected && max_fee == 1
        ));
        assert!(settle_verdict(&tx, &state).is_err());
    }

    /// The payer signs the transaction (self-pay) but holds nothing, so the
    /// reservation the next block would take cannot succeed.
    #[test]
    fn a_payer_that_cannot_fund_the_reserve_is_rejected() {
        let state = test_initial_state();
        let broke_signer = TestSigner::new(9);
        let broke = broke_signer.account_id();
        let tx = create_transaction_native_token_transfer_with_fees(
            broke,
            0,
            recipient(),
            10,
            &broke_signer,
            FeeDeclaration::new(broke, TEST_GAS_LIMIT, 0, u128::MAX >> 1),
        );

        let err = screen(&tx, &state).expect_err("a payer with no balance cannot fund it");
        assert!(
            matches!(
                err,
                Error::PayerCannotFund {
                    payer,
                    balance: 0,
                    ..
                } if payer == broke,
            ),
            "expected an unfundable payer, got: {err}",
        );
        // Affordability is admission-only: the block transition rejects this
        // one later, at the reserve debit itself.
        assert!(settle_verdict(&tx, &state).is_err());
    }

    #[test]
    fn a_payer_nothing_authorizes_is_rejected() {
        let state = test_initial_state();
        let (from, signer) = funded();
        let stranger = TestSigner::new(9).account_id();
        let tx = create_transaction_native_token_transfer_with_fees(
            from,
            0,
            recipient(),
            10,
            &signer,
            FeeDeclaration::new(stranger, TEST_GAS_LIMIT, 0, u128::MAX >> 1),
        );

        let err = screen(&tx, &state).expect_err("nobody authorized the stranger to pay");
        assert!(
            matches!(err, Error::UnauthorizedPayer { payer } if payer == stranger),
            "expected an unauthorized payer, got: {err}",
        );
        assert!(settle_verdict(&tx, &state).is_err());
    }

    /// A private transaction is screened on its in-proof reserve alone: the
    /// flat part of the fee at the head. The proof covers the debit.
    #[test]
    fn a_private_transaction_is_screened_on_its_in_proof_reserve() {
        use std::collections::BTreeSet;

        use lee::privacy_preserving_transaction::{
            Message as PrivateMessage, PrivacyPreservingTransaction,
            WitnessSet as PrivateWitnessSet, circuit::Proof,
        };
        use lee_core::{
            account::Actor,
            execution_state::{BoundaryStep, Delivery},
            native_token,
            program::MessageEnvelope,
        };

        let state = test_initial_state();
        let private_message = |reserve: Option<u128>| {
            let mut message = PrivateMessage::default();
            message.execution.boundary = reserve
                .map(|reserve| {
                    BoundaryStep::PrivateToPublic(Delivery {
                        envelope: MessageEnvelope {
                            from: Actor::native_balance(recipient()),
                            to: Actor::native_balance(system_accounts::fee_inbox_account_id()),
                            message: borsh::to_vec(&native_token::Message::Credit(reserve))
                                .expect("serializes"),
                        },
                        grants: BTreeSet::new(),
                        pda_seeds: BTreeSet::new(),
                    })
                })
                .into_iter()
                .chain([BoundaryStep::EndPublicSubtree])
                .collect();
            message.execution.proven_fee = Some(lee_core::ProvenFee {
                refund_to: None,
                tip: 0,
                fallback: Some(lee_core::FeeFallback {
                    boundary: message.execution.boundary.clone(),
                    ..lee_core::FeeFallback::default()
                }),
            });
            message
        };
        let wrap = |message| {
            LeeTransaction::PrivacyPreserving(PrivacyPreservingTransaction::new(
                message,
                PrivateWitnessSet::from_raw_parts(vec![], Proof::from_inner(vec![])),
            ))
        };
        let private_tx = |reserve| wrap(private_message(reserve));

        // The reserve's value leaves the size alone.
        let size = private_tx(Some(0)).charged_bytes().unwrap();
        let flat = fee_core::assess::private_fee_required(0, size, 8, 8);
        screen(&private_tx(Some(flat)), &state).expect("a well-priced reserve is admitted");
        assert!(matches!(
            screen(&private_tx(None), &state),
            Err(Error::Classification(ClassifyError::MissingPrivateFee))
        ));
        assert!(matches!(
            screen(&private_tx(Some(flat - 1)), &state),
            Err(Error::FeeCore(FeeError::PrivateFeeBelowRequired { .. }))
        ));

        // Without the fee fallback nothing pays when the public part fails, which takes one
        // doing more than delivering the fee.
        let shaped = |fallback: bool, public_part: bool| {
            let mut message = private_message(Some(2 * flat));
            if !fallback {
                message.execution.proven_fee.as_mut().unwrap().fallback = None;
            }
            if public_part {
                message
                    .execution
                    .boundary
                    .push(BoundaryStep::EndPublicSubtree);
            }
            wrap(message)
        };
        assert!(matches!(
            screen(&shaped(false, true), &state),
            Err(Error::MissingFeeFallback)
        ));
        screen(&shaped(false, false), &state).expect("a lone fee delivery cannot fail");
        screen(&shaped(true, false), &state).expect("nor does its fee fallback hurt");
        screen(&shaped(true, true), &state).expect("a fee fallback pays for a failed part");

        // A public promotion the lone fee delivery never reaches fails settlement.
        let mut promoting = private_message(Some(2 * flat));
        promoting.execution.proven_fee.as_mut().unwrap().fallback = None;
        promoting.public_context.promotions.insert(7);
        assert!(matches!(
            screen(&wrap(promoting), &state),
            Err(Error::MissingFeeFallback)
        ));
    }

    /// A private transaction whose fee a public signer declares is screened as a public one: the
    /// payer must sign and hold the reserve.
    #[test]
    fn a_private_transaction_declaring_its_fee_is_screened_on_its_signer() {
        use lee::privacy_preserving_transaction::{
            Message as PrivateMessage, PrivacyPreservingTransaction, circuit::Proof,
        };

        let state = test_initial_state();
        let funded = TestSigner::from(&initial_pub_accounts_private_keys()[0].secret);
        let unfunded = TestSigner::new(7);
        let account_id = TestSigner::account_id;
        let declared = |payer, signer: &TestSigner| {
            let message = PrivateMessage {
                fee: Some(FeeDeclaration::new(
                    payer,
                    market::PRIVATE_VERIFY_GAS,
                    0,
                    u128::MAX >> 1,
                )),
                nonces: std::collections::BTreeMap::from([(
                    signer.account_id(),
                    lee_core::account::Nonce(0),
                )]),
                ..PrivateMessage::default()
            };
            LeeTransaction::PrivacyPreserving(PrivacyPreservingTransaction::new(
                message.clone(),
                lee::test_utils::privacy_witness_for(
                    &message,
                    Proof::from_inner(vec![]),
                    &[signer],
                ),
            ))
        };

        screen(&declared(account_id(&funded), &funded), &state)
            .expect("a funded signer pays its declared fee");
        assert!(matches!(
            screen(&declared(account_id(&unfunded), &funded), &state),
            Err(Error::UnauthorizedPayer { .. })
        ));
        assert!(matches!(
            screen(&declared(account_id(&unfunded), &unfunded), &state),
            Err(Error::PayerCannotFund { .. })
        ));
    }

    /// SPECS §Overview worked example: at the genesis base fees of 8/8 the
    /// next block's fees can only stay at the minimum or rise by the
    /// guaranteed +1 step.
    #[test]
    fn the_quote_prices_the_head_fee_state() {
        let state = test_initial_state();
        let quote = fee_quote(&state);

        assert_eq!(quote.height, 0);
        assert_eq!(quote.base_fee_exec, 8);
        assert_eq!(quote.base_fee_stor, 8);
        assert_eq!(quote.next_base_fee_exec_floor, 8);
        assert_eq!(quote.next_base_fee_exec_ceiling, 9);
        assert_eq!(quote.next_base_fee_stor_floor, 8);
        assert_eq!(quote.next_base_fee_stor_ceiling, 9);
        assert_eq!(quote.max_gas_exec, market::MAX_GAS_EXEC);
        assert_eq!(quote.max_gas_stor, market::MAX_GAS_STOR);
    }

    /// The quote is what a wallet prices `max_fee` off, so the reserve it
    /// implies must be the one admission compares against: one unit of
    /// headroom below it is exactly what admission rejects.
    #[test]
    fn a_reserve_computed_from_the_quote_matches_the_one_admission_uses() {
        let state = test_initial_state();
        let (from, signer) = funded();
        let quote = fee_quote(&state);
        let build = |max_fee: u128| {
            create_transaction_native_token_transfer_with_fees(
                from,
                0,
                recipient(),
                10,
                &signer,
                FeeDeclaration::new(from, TEST_GAS_LIMIT, 3, max_fee),
            )
        };

        let probe = build(u128::MAX >> 1);
        let by_hand = u128::from(TEST_GAS_LIMIT) * u128::from(quote.base_fee_exec)
            + u128::from(wire_size(&probe)) * u128::from(quote.base_fee_stor)
            + 3;

        // The wire size is invariant under max_fee (u128 is fixed-width), so
        // the reserve computed off the probe prices the tight build too.
        screen(&build(by_hand), &state).expect("max_fee equal to the reserve is admitted");
        assert!(matches!(
            screen(&build(by_hand - 1), &state).expect_err("one unit short"),
            Error::FeeCore(FeeError::MaxFeeBelowReserve { .. })
        ));
    }
}
