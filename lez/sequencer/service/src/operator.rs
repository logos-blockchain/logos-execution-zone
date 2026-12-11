//! The `setup`, `stake`, `unstake`, `vote-params` and `withdraw-params-vote` commands.
#![expect(
    clippy::print_stdout,
    reason = "these commands report to the operator on stdout"
)]

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use lee::{AccountId, Actor, Balance};
use sequencer_service::SetupArgs;
use sequencer_service_rpc::SequencerClient;
use sequencer_stake_core::{
    ChannelParams, SequencerKey, SequencerStakeConfig, params_vote_threshold,
};
use wallet::{
    AccountIdentity, WalletCore, account::AccountIdWithPrivacy, cli::CliAccountMention,
    program_facades::sequencer_stake::SequencerStake,
};

/// Channel params to vote for; each one left out keeps the value in force.
#[derive(Debug, clap::Args)]
pub struct ParamsArgs {
    #[clap(long)]
    minimum_sequencer_stake: Option<Balance>,
    /// In slots.
    #[clap(long)]
    posting_timeframe: Option<u32>,
    /// In slots.
    #[clap(long)]
    posting_timeout: Option<u32>,
    /// In bytes.
    #[clap(long)]
    max_block_size: Option<u64>,
}

impl ParamsArgs {
    fn applied_to(&self, params: ChannelParams) -> ChannelParams {
        ChannelParams {
            minimum_sequencer_stake: self
                .minimum_sequencer_stake
                .unwrap_or(params.minimum_sequencer_stake),
            posting_timeframe: self.posting_timeframe.unwrap_or(params.posting_timeframe),
            posting_timeout: self.posting_timeout.unwrap_or(params.posting_timeout),
            max_block_size: self.max_block_size.unwrap_or(params.max_block_size),
            finality_depth: params.finality_depth,
        }
    }
}

/// Creates `home` with its config, channel signing key and Bedrock funding public key, and tells
/// the operator what to do with the key.
pub fn setup(home: &Path, args: &SetupArgs) -> Result<()> {
    let set_up = args.run(home)?;

    println!("{} is set up", set_up.home.display());
    println!(
        "  channel signing public key  {}",
        hex::encode(set_up.channel_public_key.to_bytes())
    );
    if args.create_channel {
        println!("`start` creates the channel if it does not exist yet.");
    }
    if set_up.staked_at_genesis {
        println!("Creating the channel stakes that key at genesis.");
    } else {
        println!("Pass that key to `stake --sequencer-key`.");
    }
    Ok(())
}

/// Parses the hex channel signing public key a stake accredits.
pub fn parse_sequencer_key(hex_key: &str) -> Result<SequencerKey> {
    let bytes: [u8; 32] = hex::decode(hex_key.trim_start_matches("0x"))
        .context("not hex")?
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow!("{} bytes, expected 32", bytes.len()))?;
    SequencerKey::new(bytes).context("not a valid ed25519 public key")
}

/// Stakes `key` from `from`, by default the minimum.
pub async fn stake(
    wallet_home: Option<PathBuf>,
    key: SequencerKey,
    from: CliAccountMention,
    amount: Option<Balance>,
) -> Result<()> {
    let mut wallet = open_wallet(wallet_home)?;
    let funding = public_account(&wallet, &from)?;
    let config = stake_config(&wallet).await?;
    let minimum = minimum_stake(&config)?;

    if let Some(entry) = config.entries.get(&key) {
        bail!(
            "This channel signing key is already staked ({})",
            entry.net_stake()
        );
    }
    let amount = amount.unwrap_or(minimum);
    ensure!(
        amount >= minimum,
        "A stake must be at least the minimum of {minimum}"
    );
    let balance = wallet.get_account_balance(funding).await?;
    ensure!(
        balance > amount,
        "{funding} holds {balance}, short of the {amount} to stake and its fee"
    );
    let (ownership, _) = wallet.create_new_account_public(None);
    wallet.store_persistent_data()?;

    let (tx_hash, _) = SequencerStake(&wallet)
        .send_stake(
            AccountIdentity::Public(ownership),
            from.into_public_identity(funding, true),
            key,
            amount,
        )
        .await
        .map_err(|err| anyhow!("Failed to submit the Stake transaction: {err:?}"))?;
    println!("Staking {amount} from {funding} into {ownership}: {tx_hash}");
    confirm(&wallet, tx_hash).await
}

/// Requests the release of `key`'s stake to `destination`, by default all of it.
pub async fn unstake(
    wallet_home: Option<PathBuf>,
    key: SequencerKey,
    destination: CliAccountMention,
    amount: Option<Balance>,
    fee_payer: Option<CliAccountMention>,
) -> Result<()> {
    let wallet = open_wallet(wallet_home)?;
    let destination = public_account(&wallet, &destination)?;
    let config = stake_config(&wallet).await?;
    let minimum = minimum_stake(&config)?;
    let entry = config
        .entries
        .get(&key)
        .context("This channel signing key has no stake")?;

    ensure!(
        entry.pending_unstake.is_none(),
        "An unstake request is already pending"
    );
    let amount = amount.unwrap_or_else(|| entry.net_stake());
    ensure!(amount > 0, "Nothing staked to release");
    let remaining = entry
        .net_stake()
        .checked_sub(amount)
        .with_context(|| format!("Only {} is staked", entry.net_stake()))?;
    ensure!(
        remaining == 0 || remaining >= minimum,
        "Releasing {amount} would leave {remaining}, under the minimum of {minimum}"
    );
    // The wallet drops a signature it holds no key for without saying so.
    ensure!(
        wallet.get_account_initial_key(entry.account_id).is_some(),
        "The wallet holds no key for the stake's ownership account {}; import it with `wallet \
         account import public`",
        entry.account_id
    );

    let payer = fee_payer_for(&wallet, entry.account_id, fee_payer).await?;

    let tx_hash = SequencerStake(&wallet)
        .send_unstake_request(entry.account_id, amount, destination, payer)
        .await
        .map_err(|err| anyhow!("Failed to submit the UnstakeRequest transaction: {err:?}"))?;
    println!("Releasing {amount} to {destination}: {tx_hash}");
    confirm(&wallet, tx_hash).await
}

/// Votes, as `key`'s stake owner, for the params in force with `changes` applied.
pub async fn vote_params(
    wallet_home: Option<PathBuf>,
    key: SequencerKey,
    changes: ParamsArgs,
    fee_payer: Option<CliAccountMention>,
) -> Result<()> {
    let wallet = open_wallet(wallet_home)?;
    let config = stake_config(&wallet).await?;
    let in_force = config
        .channel_params
        .context("The stake config has no channel params")?;
    let ownership = stake_owner(&wallet, &config, &key)?;
    ensure!(
        config.is_accredited_committee_member(&key),
        "This channel signing key is not accredited, so it cannot vote"
    );
    let params = changes.applied_to(in_force);
    ensure!(
        params != in_force,
        "These params are already in force; `withdraw-params-vote` withdraws a vote"
    );

    let payer = fee_payer_for(&wallet, ownership, fee_payer).await?;

    let tx_hash = SequencerStake(&wallet)
        .send_params_vote(ownership, params, payer)
        .await
        .map_err(|err| anyhow!("Failed to submit the VoteChannelParams transaction: {err:?}"))?;
    println!("Voting for {params:?}: {tx_hash}");
    confirm(&wallet, tx_hash).await?;

    let after = stake_config(&wallet).await?;
    if after.channel_params == Some(params) {
        println!("The channel params are now {params:?}, by this vote or others that landed first");
    } else if after.params_votes.get(&key) == Some(&params) {
        let backing = after
            .params_votes
            .iter()
            .filter(|(voter, voted)| {
                **voted == params && after.is_accredited_committee_member(voter)
            })
            .count();
        let needed = params_vote_threshold(after.accredited_committee_members_count());
        println!("{backing} of the {needed} accredited keys these params need have voted for them");
    } else {
        bail!("The vote did not take effect; the transaction was likely rejected");
    }
    Ok(())
}

/// Withdraws `key`'s vote on channel params, as its stake owner.
pub async fn withdraw_params_vote(
    wallet_home: Option<PathBuf>,
    key: SequencerKey,
    fee_payer: Option<CliAccountMention>,
) -> Result<()> {
    let wallet = open_wallet(wallet_home)?;
    let config = stake_config(&wallet).await?;
    let ownership = stake_owner(&wallet, &config, &key)?;
    ensure!(
        config.params_votes.contains_key(&key),
        "This channel signing key has no vote to withdraw"
    );

    let payer = fee_payer_for(&wallet, ownership, fee_payer).await?;

    let tx_hash = SequencerStake(&wallet)
        .send_params_vote_withdrawal(ownership, payer)
        .await
        .map_err(|err| {
            anyhow!("Failed to submit the WithdrawChannelParamsVote transaction: {err:?}")
        })?;
    println!("Withdrawing this key's vote: {tx_hash}");
    confirm(&wallet, tx_hash).await?;

    ensure!(
        !stake_config(&wallet).await?.params_votes.contains_key(&key),
        "The withdrawal did not take effect; the transaction was likely rejected"
    );
    Ok(())
}

/// The account paying the fee of a transaction `ownership` signs: `fee_payer` if given, else
/// `ownership`, which must then hold a balance.
async fn fee_payer_for(
    wallet: &WalletCore<SequencerClient>,
    ownership: AccountId,
    fee_payer: Option<CliAccountMention>,
) -> Result<Option<AccountId>> {
    if let Some(fee_payer) = fee_payer {
        return public_account(wallet, &fee_payer).map(Some);
    }
    ensure!(
        wallet.get_account_balance(ownership).await? > 0,
        "The stake's ownership account {ownership} holds no balance to pay the fee; fund it or \
         pass `--fee-payer`"
    );
    Ok(None)
}

/// The ownership account of `key`'s stake, which the wallet must hold the key for.
fn stake_owner(
    wallet: &WalletCore<SequencerClient>,
    config: &SequencerStakeConfig,
    key: &SequencerKey,
) -> Result<AccountId> {
    let entry = config
        .entries
        .get(key)
        .context("This channel signing key has no stake")?;
    // The wallet drops a signature it holds no key for without saying so.
    ensure!(
        wallet.get_account_initial_key(entry.account_id).is_some(),
        "The wallet holds no key for the stake's ownership account {}; import it with `wallet \
         account import public`",
        entry.account_id
    );
    Ok(entry.account_id)
}

fn open_wallet(home: Option<PathBuf>) -> Result<WalletCore<SequencerClient>> {
    let home = match home {
        Some(home) => home,
        None => wallet::utils::get_home()?,
    };
    let storage_path = home.join("storage.json");
    wallet::utils::read_password(&storage_path)
        .and_then(|password| {
            WalletCore::new_update_chain(
                home.join("wallet_config.json"),
                storage_path,
                None,
                &password,
            )
        })
        .with_context(|| format!("Failed to open the wallet in {}", home.display()))
}

fn public_account(
    wallet: &WalletCore<SequencerClient>,
    mention: &CliAccountMention,
) -> Result<AccountId> {
    match mention.resolve(wallet.storage())? {
        AccountIdWithPrivacy::Public(account) => Ok(account),
        AccountIdWithPrivacy::Private(_) => bail!("{mention} is private; stakes move public funds"),
    }
}

async fn stake_config(wallet: &WalletCore<SequencerClient>) -> Result<SequencerStakeConfig> {
    let program_id = programs::sequencer_stake_account_id();
    let account = wallet
        .get_account_view(Actor::new(
            system_accounts::sequencer_stake_config_account_id(),
            program_id,
        ))
        .await
        .context("Failed to read the stake config")?
        .context("The stake config account does not exist")?;
    SequencerStakeConfig::from_bytes(account.data.actor_state(program_id).as_ref())
        .context("Failed to decode the stake config")
}

fn minimum_stake(config: &SequencerStakeConfig) -> Result<Balance> {
    Ok(config
        .channel_params
        .context("The stake config has no channel params")?
        .minimum_sequencer_stake)
}

async fn confirm(wallet: &WalletCore<SequencerClient>, tx_hash: common::HashType) -> Result<()> {
    let (_, block_id) = wallet
        .poll_transaction(tx_hash)
        .await
        .context("The transaction did not show up in a block")?;
    println!("Included in block {block_id}");
    Ok(())
}
