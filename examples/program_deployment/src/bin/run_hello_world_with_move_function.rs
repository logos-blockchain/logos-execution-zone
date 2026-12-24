use std::collections::BTreeMap;

use clap::{Parser, Subcommand};
use common::transaction::LeeTransaction;
use lee::{
    AccountId, Actor, Authority, PublicTransaction,
    privacy_preserving_transaction::circuit::ProgramCatalog, program::Program, public_transaction,
};
use program_deployment::{admission_evidence, deploy_or_reuse, fee_paid_by};
use sequencer_service_rpc::SequencerClient;
use wallet::{AccountIdentity, WalletCore, WalletSequencerClient as _};

// Before running this example, compile the `hello_world_with_move_function.rs` guest program with:
//
//   cargo risczero build --manifest-path examples/program_deployment/methods/guest/Cargo.toml
//
// Note: you must run the above command from the root of the `logos-execution-zone` repository.
// Note: The compiled binary file is stored in
// methods/guest/target/riscv32im-risc0-zkvm-elf/docker/hello_world_with_move_function.bin
//
//
// Usage:
//   cargo run --bin run_hello_world_with_move_function \
//     /path/to/guest/binary <payer_account_id> [--program-id <program_id>] <function> <params>
//
// Note: each run without --program-id deploys a new instance of the program, which has its own
// actor states. To work on the same data across runs, pass the program ID the first run printed.
//
// Example:
//   cargo run --bin run_hello_world_with_move_function \
//     methods/guest/target/riscv32im-risc0-zkvm-elf/docker/hello_world_with_move_function.bin \
//     <funded payer account_id> \
//     write-public Ds8q5PjLcKwwV97Zi7duhRVF9uwA2PuYMoLL7FwCzsXE Hola

// The guest's `Message::Write(data)`, `Message::MoveData { data, to }` and `Message::Append(data)`,
// borsh-encoded as a variant index followed by the fields.
const WRITE_FUNCTION_ID: u8 = 0;
const MOVE_DATA_FUNCTION_ID: u8 = 1;

#[derive(Parser, Debug)]
struct Cli {
    /// Path to program binary.
    program_path: String,

    /// An existing, funded account to pay the deployment fee.
    payer: AccountId,

    /// An already deployed instance of the program to call, instead of deploying a new one.
    #[arg(long)]
    program_id: Option<AccountId>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Write instruction into one account.
    WritePublic {
        account_id: String,
        greeting: String,
    },
    WritePrivate {
        account_id: String,
        greeting: String,
    },
    /// Move data between two accounts.
    MoveDataPublicToPublic {
        from: String,
        to: String,
    },
    MoveDataPublicToPrivate {
        from: String,
        to: String,
    },
}

async fn actor_state_bytes(
    wallet_core: &WalletCore<SequencerClient>,
    account_id: AccountId,
    program_account_id: AccountId,
) -> Vec<u8> {
    wallet_core
        .get_account_view(Actor::new(account_id, program_account_id))
        .await
        .unwrap()
        .unwrap_or_default()
        .data
        .actor_state(program_account_id)
        .as_ref()
        .to_vec()
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Initialize wallet
    let mut wallet_core = WalletCore::from_env().unwrap();

    // Deploy the program through `program_loader`; `program` is also needed directly below, as
    // the local proving bundle for the private-tx arms.
    let bytecode: Vec<u8> = std::fs::read(cli.program_path).unwrap();
    let program = Program::new(bytecode.clone().into()).unwrap();
    let program_account_id = deploy_or_reuse(&mut wallet_core, bytecode, cli.payer, cli.program_id)
        .await
        .unwrap();
    let programs = ProgramCatalog::from([(program_account_id, program)]);

    match cli.command {
        Command::WritePublic {
            account_id,
            greeting,
        } => {
            let message = (WRITE_FUNCTION_ID, greeting.into_bytes());
            let account_id = account_id.parse().unwrap();
            let account = Actor::new(account_id, program_account_id);
            let (fee, payer_nonce, payer_signer) =
                fee_paid_by(&wallet_core, cli.payer).await.unwrap();
            let nonces = BTreeMap::from([(cli.payer, payer_nonce)]);
            let message = public_transaction::Message {
                admission_evidence: admission_evidence(&wallet_core, account_id)
                    .into_iter()
                    .collect(),
                ..public_transaction::Message::try_new_with_fees(
                    account,
                    vec![(account, Authority::None)],
                    nonces,
                    message,
                    fee,
                )
                .unwrap()
            };
            let zone = wallet_core.zone().await.unwrap();
            let witness_set = wallet_core
                .sign_and_spend_leaves(vec![payer_signer], |signers| {
                    public_transaction::WitnessSet::sign(&message, &zone, signers)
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
        Command::WritePrivate {
            account_id,
            greeting,
        } => {
            let message = (WRITE_FUNCTION_ID, greeting.into_bytes());
            let account = AccountIdentity::PrivateOwned(account_id.parse().unwrap())
                .select_program_actor_state(program_account_id);

            wallet_core
                .send_privacy_preserving_tx(
                    vec![account],
                    0,
                    Program::serialize_message(message).unwrap(),
                    &programs,
                )
                .await
                .unwrap();
        }
        Command::MoveDataPublicToPublic { from, to } => {
            let from = from.parse().unwrap();
            let to = to.parse().unwrap();
            let moved = actor_state_bytes(&wallet_core, from, program_account_id).await;
            let source = Actor::new(from, program_account_id);
            let destination = Actor::new(to, program_account_id);
            let message = (MOVE_DATA_FUNCTION_ID, moved, to);
            let (fee, payer_nonce, payer_signer) =
                fee_paid_by(&wallet_core, cli.payer).await.unwrap();
            let nonces = BTreeMap::from([(cli.payer, payer_nonce)]);
            let message = public_transaction::Message {
                admission_evidence: [from, to]
                    .into_iter()
                    .filter_map(|account_id| admission_evidence(&wallet_core, account_id))
                    .collect(),
                ..public_transaction::Message::try_new_with_fees(
                    source,
                    vec![(source, Authority::None), (destination, Authority::None)],
                    nonces,
                    message,
                    fee,
                )
                .unwrap()
            };
            let zone = wallet_core.zone().await.unwrap();
            let witness_set = wallet_core
                .sign_and_spend_leaves(vec![payer_signer], |signers| {
                    public_transaction::WitnessSet::sign(&message, &zone, signers)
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
        Command::MoveDataPublicToPrivate { from, to } => {
            let from = from.parse().unwrap();
            let to = to.parse().unwrap();
            let moved = actor_state_bytes(&wallet_core, from, program_account_id).await;
            let source =
                AccountIdentity::Public(from).select_program_actor_state(program_account_id);
            let destination =
                AccountIdentity::PrivateOwned(to).select_program_actor_state(program_account_id);
            let accounts = vec![source, destination];
            let message = (MOVE_DATA_FUNCTION_ID, moved, to);

            wallet_core
                .send_privacy_preserving_tx(
                    accounts,
                    0,
                    Program::serialize_message(message).unwrap(),
                    &programs,
                )
                .await
                .unwrap();
        }
    }
}
