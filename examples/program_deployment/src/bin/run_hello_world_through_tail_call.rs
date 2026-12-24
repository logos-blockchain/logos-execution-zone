use std::collections::BTreeMap;

use common::transaction::LeeTransaction;
use lee::{
    AccountId, Actor, Authority, PublicTransaction,
    public_transaction::{Message, WitnessSet},
};
use program_deployment::{admission_evidence, deploy_or_reuse, deploy_program, fee_paid_by};
use wallet::{WalletCore, WalletSequencerClient as _};

// Before running this example, compile the `simple_tail_call.rs` and `hello_world.rs` guest
// programs with:
//
//   cargo risczero build --manifest-path examples/program_deployment/methods/guest/Cargo.toml
//
// Note: you must run the above command from the root of the `logos-execution-zone` repository.
// Note: The compiled binaries are stored in
// methods/guest/target/riscv32im-risc0-zkvm-elf/docker/{simple_tail_call,hello_world}.bin
//
//
// Usage:
//   cargo run --bin run_hello_world_through_tail_call \
//     /path/to/simple_tail_call/binary /path/to/hello_world/binary <account_id> \
//     <payer_account_id> [<hello_world_program_id>]
//
// Note: pass <hello_world_program_id> to call an already deployed `hello_world`, such as the one
// `run_hello_world` printed, instead of deploying a new instance
//
// Example:
//   cargo run --bin run_hello_world_through_tail_call \
//     methods/guest/target/riscv32im-risc0-zkvm-elf/docker/simple_tail_call.bin \
//     methods/guest/target/riscv32im-risc0-zkvm-elf/docker/hello_world.bin \
//     Ds8q5PjLcKwwV97Zi7duhRVF9uwA2PuYMoLL7FwCzsXE \
//     <funded payer account_id>

#[tokio::main]
async fn main() {
    // Initialize wallet
    let mut wallet_core = WalletCore::from_env().unwrap();

    // Parse arguments
    // First argument is the path to the caller (`simple_tail_call`) program binary
    let caller_path = std::env::args_os().nth(1).unwrap().into_string().unwrap();
    // Second argument is the path to the callee (`hello_world`) program binary
    let callee_path = std::env::args_os().nth(2).unwrap().into_string().unwrap();
    // Third argument is the account_id
    let account_id: AccountId = std::env::args_os()
        .nth(3)
        .unwrap()
        .into_string()
        .unwrap()
        .parse()
        .unwrap();
    // Fourth argument is an existing, funded account to pay the deployment fees
    let payer: AccountId = std::env::args_os()
        .nth(4)
        .unwrap()
        .into_string()
        .unwrap()
        .parse()
        .unwrap();
    // Optional fifth argument is the ID of a deployed `hello_world` to call, so the greeting lands
    // in that instance's actor state. Without it, a new instance is deployed.
    let hello_world_program_id: Option<AccountId> = std::env::args_os()
        .nth(5)
        .map(|id| id.into_string().unwrap().parse().unwrap());

    // Deploy the programs through `program_loader`; `simple_tail_call` reads the callee actor from
    // its own message.
    let caller_bytecode: Vec<u8> = std::fs::read(caller_path).unwrap();
    let caller_account_id = deploy_program(&mut wallet_core, caller_bytecode, payer)
        .await
        .unwrap();
    let callee_bytecode: Vec<u8> = std::fs::read(callee_path).unwrap();
    let callee_account_id = deploy_or_reuse(
        &mut wallet_core,
        callee_bytecode,
        payer,
        hello_world_program_id,
    )
    .await
    .unwrap();

    // The fee is charged to `payer`, so the payer's nonce is listed and its key signs the message.
    let (fee, payer_nonce, payer_signer) = fee_paid_by(&wallet_core, payer).await.unwrap();
    let nonces = BTreeMap::from([(payer, payer_nonce)]);
    let signing_keys = [payer_signer];
    // The caller's actor receives the message and sends the greeting to the callee's actor on the
    // same account, so both are declared.
    let caller = Actor::new(account_id, caller_account_id);
    let callee = Actor::new(account_id, callee_account_id);
    // `account_id` doesn't sign and may not exist on chain yet, so it's admitted with evidence;
    // one entry covers both actors, as admission is per account.
    let message = Message {
        admission_evidence: admission_evidence(&wallet_core, account_id)
            .into_iter()
            .collect(),
        ..Message::try_new_with_fees(
            caller,
            vec![(caller, Authority::None), (callee, Authority::None)],
            nonces,
            callee,
            fee,
        )
        .unwrap()
    };
    let zone = wallet_core.zone().await.unwrap();
    let witness_set = wallet_core
        .sign_and_spend_leaves(signing_keys.into(), |signers| {
            WitnessSet::sign(&message, &zone, signers)
        })
        .unwrap();
    let tx = PublicTransaction::new(message, witness_set);

    // Submit the transaction
    let _response = wallet_core
        .client_owned()
        .send_transaction(LeeTransaction::Public(tx))
        .await
        .unwrap();
}
