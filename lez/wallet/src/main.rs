#![expect(
    clippy::print_stdout,
    reason = "This is a CLI application, printing to stdout is expected and convenient"
)]

use anyhow::{Context as _, Result};
use clap::{CommandFactory as _, Parser as _};
use wallet::{
    ExecutionFailureKind, FeeParams, WalletCore,
    cli::{Args, Command, execute_continuous_run, execute_subcommand},
    config::WalletConfig,
    utils::{
        fetch_config_path, fetch_persistent_storage_path, read_new_password, read_password, warn,
    },
};

// TODO #169: We have sample configs for sequencer, but not for wallet
// TODO #168: Why it requires config as a directory? Maybe better to deduce directory from config
// file path?
// TODO #172: Why it requires config as env var while sequencer_service accepts as
// argument?
#[tokio::main]
async fn main() -> Result<()> {
    let Args {
        continuous_run,
        dry_run,
        allow_revert,
        gas_limit,
        max_fee,
        tip,
        fee_headroom,
        fee_payer,
        refund_to,
        next_key_type,
        command,
    } = Args::parse();
    let fee_params = FeeParams {
        gas_limit,
        max_fee,
        tip,
        headroom_blocks: fee_headroom,
        payer: fee_payer,
        refund_to,
    };

    logging::init();

    let config_path = fetch_config_path().context("Could not fetch config path")?;
    let storage_path =
        fetch_persistent_storage_path().context("Could not fetch persistent storage path")?;

    if let Some(command) = command {
        let mut wallet = if storage_path.exists() {
            let password = read_password(&storage_path)?;
            WalletCore::new_update_chain(config_path, storage_path, None, &password)?
        } else {
            // TODO: Maybe move to `WalletCore::from_env()` or similar?

            println!("Persistent storage not found, need to execute setup");

            // Setup starts the sync cursor at the chain tip, so a first `change-network` must
            // apply before it: another network's tip can lie past the end of this chain.
            if let Command::ChangeNetwork { network } = &command {
                let sequencer_addr = network
                    .clone()
                    .try_into()
                    .context("Invalid sequencer URL")?;
                WalletConfig::set_sequencer_at_path(&config_path, sequencer_addr)?;
            }

            let password = read_new_password()?;
            let (mut wallet, mnemonic) =
                WalletCore::new_init_storage(config_path, storage_path, None, &password)?;

            match wallet.start_at_chain_tip().await {
                Ok(chain_tip) => println!("New wallet starts synced at block {chain_tip}"),
                Err(err) => warn(&format!(
                    "Could not read the chain tip, syncing from block 0: {err:#}"
                )),
            }

            println!();
            println!("IMPORTANT: Write down your recovery phrase and store it securely.");
            println!("This is the only way to recover your wallet if you lose access.");
            println!();
            println!("Recovery phrase:");
            println!("  {mnemonic}");
            println!();

            wallet.store_persistent_data()?;
            wallet
        };
        wallet.set_dry_run(dry_run);
        wallet.set_allow_revert(allow_revert);
        wallet.set_confirm_resend(wallet::cli::confirm);
        wallet.set_next_key_type(next_key_type);
        wallet.set_fee_params(fee_params);
        match execute_subcommand(&mut wallet, command).await {
            // A dry run stops the command with its report; that is its success.
            //
            // TODO: a dry run travels on the error channel to stop the command deep inside
            // `WalletCore` without touching every send caller. Rework it into a typed send
            // outcome (sent hash or dry-run report) so that we dont need this ugly error to success
            // case.
            Err(err) => match err.root_cause().downcast_ref() {
                Some(ExecutionFailureKind::DryRun(report)) => {
                    println!("{report}");
                    Ok(())
                }
                _ => Err(err),
            },
            result => result.map(drop),
        }
    } else if continuous_run {
        let password = read_password(&storage_path)?;
        let mut wallet = WalletCore::new_update_chain(config_path, storage_path, None, &password)?;
        execute_continuous_run(&mut wallet).await
    } else {
        let help = Args::command().render_long_help();
        println!("{help}");
        Ok(())
    }
}
