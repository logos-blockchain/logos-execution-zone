//! Genesis must retain the public account's non-loader state during deployment.
use std::borrow::Cow;

use lee::{Account, AccountId, GenesisBuilder, program::Program};

#[test]
fn genesis_header_preserves_prefunded_balance() {
    let address = AccountId::new([42; 32]);
    let program = Program::new_unchecked(
        test_methods::SCRIPTED_ID,
        Cow::Borrowed(test_methods::SCRIPTED_ELF),
    );
    let funded = Account::funded(123);
    assert_eq!(funded.data.native_balance().unwrap(), 123);
    let state = GenesisBuilder::new()
        .with_public_accounts([(address, funded)])
        .with_programs_at([(address, program, true)])
        .build();

    assert_eq!(
        state.get_program_image_id(address),
        Some(test_methods::SCRIPTED_ID)
    );
    let account = state.get_account_by_id(address);
    assert_eq!(
        account.data.native_balance().unwrap(),
        123,
        "genesis erased the pre-funded balance"
    );
}
