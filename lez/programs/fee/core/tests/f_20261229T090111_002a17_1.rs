//! Proof for finding 20261229T090111-002a17/1.
//!
//! Spec (Fees / Private payers): the credited amount is the *reserve*, and the base fee is
//! `(PRIVATE_VERIFY_GAS + charged cycles)·base_fee_exec + data_bytes·base_fee_stor`
//! (`private_fee_base`). fee_core's generic formulas, applied to a `FeeTxView::Private`,
//! price only the verification and ignore both the charged cycles and the credited reserve.
#![allow(clippy::tests_outside_test_module, reason = "integration test")]

use fee_core::{
    assess::{FeeTxView, fee_actual_base, fee_reserve, private_fee_required},
    market,
    state::FeeState,
};
use lee_core::account::AccountId;

const DATA_BYTES: u64 = 1_000;
const CHARGED_CYCLES: u64 = 100_000;

fn private_view(reserve: u128) -> FeeTxView {
    FeeTxView::Private {
        payer: AccountId::new([7_u8; 32]),
        reserve,
        data_bytes: DATA_BYTES,
        tip: 0,
    }
}

/// The spec's `private_fee_base`, written from its text.
fn spec_private_fee_base(charged_cycles: u64, data_bytes: u64, fees: &FeeState) -> u128 {
    (u128::from(market::PRIVATE_VERIFY_GAS) + u128::from(charged_cycles))
        * u128::from(fees.base_fee_exec)
        + u128::from(data_bytes) * u128::from(fees.base_fee_stor)
}

#[test]
fn private_actual_base_fee_includes_charged_cycles() {
    let fees = FeeState::genesis();
    let reserve = 10_000_000_u128;
    let view = private_view(reserve);
    let spec = spec_private_fee_base(CHARGED_CYCLES, DATA_BYTES, &fees);
    // The follower's own private formula agrees with the spec...
    assert_eq!(
        private_fee_required(CHARGED_CYCLES, DATA_BYTES, fees.base_fee_exec, fees.base_fee_stor),
        spec
    );
    // ...but the generic actual-fee formula, on the private view, drops the charged cycles.
    assert_eq!(
        fee_actual_base(CHARGED_CYCLES, &view, &fees),
        spec,
        "fee_actual_base(Private) must price PRIVATE_VERIFY_GAS + charged cycles (spec private_fee_base)"
    );
}

#[test]
fn private_reserve_is_the_credited_amount() {
    let fees = FeeState::genesis();
    let reserve = 10_000_000_u128;
    assert_eq!(
        fee_reserve(&private_view(reserve), &fees),
        reserve,
        "spec: the credited amount is the reserve"
    );
}
