//! The `setup`, `genesis-stake`, `stake`, `approve-admission`, `unstake`, `vote-params` and
//! `withdraw-params-vote` commands.
#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "these commands report to the operator on stdout, and on stderr beside output meant \
              for a file"
)]

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use lee::{AccountId, Actor, Balance};
use lee_core::BlockId;
use sequencer_genesis::GenesisAction;
use sequencer_service::{SequencerConfig, SetupArgs};
use sequencer_service_rpc::SequencerClient;
use sequencer_stake_core::{
    ADMISSION_DOMAIN, Admission, ChannelParams, CommitteeApproval, MAX_ENTRIES, SequencerKey,
    SequencerStakeConfig, admission_payload, committee_approval_message,
    ed25519_dalek::{Signature, VerifyingKey},
    params_vote_threshold, possession_message, slash_approval_threshold,
};
use wallet::{
    AccountIdentity, WalletCore, account::AccountIdWithPrivacy, cli::CliAccountMention,
    program_facades::sequencer_stake::SequencerStake,
};

/// Blocks an admission approval stays usable by default.
const DEFAULT_ADMISSION_WINDOW: BlockId = 1_000;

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

pub struct StakeRequest {
    pub home: PathBuf,
    pub channel_signing_key_file: Option<PathBuf>,
    pub from: CliAccountMention,
    pub amount: Option<Balance>,
    pub ownership: Option<CliAccountMention>,
    pub approvals: Vec<String>,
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
        println!("Pass this home to `stake --home`.");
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

fn channel_key(
    home: &Path,
    file: Option<&Path>,
) -> Result<(sequencer_bedrock_actor::protocol::Ed25519Key, SequencerKey)> {
    let path = file.map_or_else(
        || home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
        Path::to_path_buf,
    );
    let key = sequencer_core::load_signing_key(&path)?;
    let sequencer_key = SequencerKey::new(key.public_key().to_bytes())
        .context("The channel signing key is not a valid sequencer key")?;
    Ok((key, sequencer_key))
}

/// Prints [`genesis_stake`] as JSON, and what it signs on stderr.
pub fn print_genesis_stake(
    home: &Path,
    config: &Path,
    index: usize,
    channel_signing_key_file: Option<&Path>,
) -> Result<()> {
    let network = SequencerConfig::from_path(config)
        .with_context(|| format!("Failed to read {}", config.display()))?;
    let minimum_stake = network
        .genesis
        .context("The config has no genesis to stake in")?
        .channel_params
        .minimum_sequencer_stake;
    let channel_id = network.bedrock_config.channel_id;
    let stake = genesis_stake(
        home,
        channel_id.as_ref(),
        minimum_stake,
        index,
        channel_signing_key_file,
    )?;
    eprintln!("Founder {index} on channel {channel_id}, staking {minimum_stake}");
    println!("{}", serde_json::to_string_pretty(&stake)?);
    Ok(())
}

/// The founding stake of `home`'s channel signing key, the `index`th genesis stake on
/// `channel_id`, owned by the home's stake secret.
pub fn genesis_stake(
    home: &Path,
    channel_id: &[u8; 32],
    minimum_stake: Balance,
    index: usize,
    channel_signing_key_file: Option<&Path>,
) -> Result<GenesisAction> {
    ensure!(
        index < MAX_ENTRIES,
        "Genesis stakes at most {MAX_ENTRIES} founders"
    );
    // The home keeps the key owning the stake, so a mistyped home must not get a fresh key.
    ensure!(home.is_dir(), "The home {} does not exist", home.display());
    let key_path = channel_signing_key_file.map_or_else(
        || home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
        Path::to_path_buf,
    );
    let channel_secret = sequencer_core::load_key_bytes(&key_path)?;
    let owner_path = home.join(sequencer_core::STAKE_SIGNING_KEY_FILE);
    let owner_existed = owner_path.exists();
    let owner = sequencer_core::load_or_create_stake_secret(&owner_path)?;
    if !owner_existed {
        eprintln!(
            "Created {}, which owns this stake and is needed to unstake it; back it up",
            owner_path.display()
        );
    }
    Ok(sequencer_genesis::founding_stake(
        index,
        &channel_secret,
        channel_id,
        &owner,
        minimum_stake,
    ))
}

/// Stakes the key in `home`; without approvals it only prepares the ownership account.
pub async fn stake(wallet_home: Option<PathBuf>, request: StakeRequest) -> Result<()> {
    let StakeRequest {
        home,
        channel_signing_key_file,
        from,
        amount,
        ownership,
        approvals,
    } = request;
    let (channel_key, key) = channel_key(&home, channel_signing_key_file.as_deref())?;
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
    ensure!(
        !config.slashed.contains(&key),
        "This channel signing key was slashed and cannot stake again"
    );
    ensure!(
        config.entries.len() < MAX_ENTRIES,
        "The committee holds the most entries it may"
    );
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
    let committee = config.accredited_committee_members_count();
    let threshold = slash_approval_threshold(committee);
    ensure!(
        threshold <= committee,
        "A committee of {committee} keys cannot admit one; it takes {threshold} approvals"
    );
    ensure!(
        approvals.is_empty() || ownership.is_some(),
        "Approvals name an ownership account; pass it with `--ownership`"
    );
    let ownership = if let Some(mention) = &ownership {
        public_account(&wallet, mention)?
    } else {
        let (created, _) = wallet.create_new_account_public(None);
        wallet.store_persistent_data()?;
        created
    };
    if approvals.is_empty() {
        println!(
            "A new key needs the committee's admission. Ask {threshold} of its {committee} \
             members to run `approve-admission --sequencer-key {} --ownership {ownership}`, then \
             run `stake` again with `--ownership Public/{ownership}` and each `--approval`.",
            hex::encode(key.to_bytes()),
        );
        return Ok(());
    }
    let approvals = approvals
        .iter()
        .map(|approval| {
            let bytes = hex::decode(approval).context("not hex")?;
            borsh::from_slice(&bytes).context("not an approval")
        })
        .collect::<Result<Vec<CommitteeApproval>>>()
        .context("Failed to read an --approval")?;
    let channel_id = config
        .channel_id
        .context("The stake config has no channel id")?;
    // Checked here, so a bad approval does not cost a fee.
    let tip = wallet
        .get_last_block_id()
        .await
        .context("Failed to read the chain's tip")?;
    let payload = admission_payload(key, ownership);
    let mut signers = std::collections::BTreeSet::new();
    for approval in &approvals {
        ensure!(
            approval.valid_until > tip,
            "An approval expired at block {}",
            approval.valid_until
        );
        ensure!(
            config.is_accredited_committee_member(&approval.signer),
            "An approval is from a key the committee does not accredit"
        );
        let message = committee_approval_message(
            ADMISSION_DOMAIN,
            channel_id,
            config.salt,
            &payload,
            approval.valid_until,
        );
        VerifyingKey::from_bytes(&approval.signer.to_bytes())
            .ok()
            .zip(Signature::from_slice(&approval.signature).ok())
            .filter(|(signer, signature)| signer.verify_strict(&message, signature).is_ok())
            .context("An approval is not for this key and ownership account")?;
        ensure!(
            signers.insert(approval.signer),
            "Two approvals are from the same key"
        );
    }
    ensure!(
        signers.len() >= threshold,
        "{} distinct approvals, short of the {threshold} the committee needs",
        signers.len()
    );
    let admission = Admission {
        possession: channel_key
            .sign_payload(&possession_message(channel_id, ownership))
            .to_bytes()
            .to_vec(),
        approvals: threshold_approvals(approvals, threshold),
    };

    let (tx_hash, _) = SequencerStake(&wallet)
        .send_stake(
            AccountIdentity::Public(ownership),
            from.into_public_identity(funding, true),
            key,
            amount,
            Some(admission),
        )
        .await
        .map_err(|err| anyhow!("Failed to submit the Stake transaction: {err:?}"))?;
    println!("Staking {amount} from {funding} into {ownership}: {tx_hash}");
    confirm(&wallet, tx_hash).await
}

/// The `threshold` approvals expiring last: each extra costs a signature check in the guest and
/// can run the stake out of gas, and the admission lasts until the earliest expiry sent.
fn threshold_approvals(
    mut approvals: Vec<CommitteeApproval>,
    threshold: usize,
) -> Vec<CommitteeApproval> {
    approvals.sort_by_key(|approval| std::cmp::Reverse(approval.valid_until));
    approvals.truncate(threshold);
    approvals
}

pub async fn approve_admission(
    wallet_home: Option<PathBuf>,
    home: &Path,
    channel_signing_key_file: Option<&Path>,
    sequencer_key: SequencerKey,
    ownership: AccountId,
    valid_until: Option<BlockId>,
) -> Result<()> {
    let (channel_key, signer) = channel_key(home, channel_signing_key_file)?;
    let wallet = open_wallet(wallet_home)?;
    let tip = wallet
        .get_last_block_id()
        .await
        .context("Failed to read the chain's tip")?;
    let valid_until = valid_until.unwrap_or_else(|| tip.saturating_add(DEFAULT_ADMISSION_WINDOW));
    ensure!(
        valid_until > tip,
        "valid_until {valid_until} has passed at the tip {tip}"
    );
    let config = stake_config(&wallet).await?;
    ensure!(
        config.is_accredited_committee_member(&signer),
        "This home's channel signing key is not an accredited committee member"
    );
    let committee = config.accredited_committee_members_count();
    ensure!(
        slash_approval_threshold(committee) <= committee,
        "A committee of {committee} keys cannot admit one"
    );
    ensure!(
        !config.entries.contains_key(&sequencer_key),
        "That key is already staked"
    );
    ensure!(
        !config.slashed.contains(&sequencer_key),
        "That key was slashed and cannot stake again"
    );
    ensure!(
        config.entries.len() < MAX_ENTRIES,
        "The committee holds the most entries it may"
    );
    let channel_id = config
        .channel_id
        .context("The stake config has no channel id")?;
    let message = committee_approval_message(
        ADMISSION_DOMAIN,
        channel_id,
        config.salt,
        &admission_payload(sequencer_key, ownership),
        valid_until,
    );
    let approval = CommitteeApproval {
        signer,
        valid_until,
        signature: channel_key.sign_payload(&message).to_bytes().to_vec(),
    };
    println!("{}", hex::encode(borsh::to_vec(&approval)?));
    Ok(())
}

/// Requests the release of `key`'s stake to `destination`, by default all of it, or with `redirect`
/// sends the release already pending there.
pub async fn unstake(
    wallet_home: Option<PathBuf>,
    key: SequencerKey,
    destination: CliAccountMention,
    amount: Option<Balance>,
    redirect: bool,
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

    let pending = entry.pending_unstake;
    let amount = if redirect {
        let pending = pending.context("No release is pending to redirect")?;
        ensure!(
            pending.destination != destination,
            "The pending release already goes to {destination}"
        );
        pending.amount
    } else {
        ensure!(
            pending.is_none(),
            "An unstake request is already pending; pass --redirect to change its destination"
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
        amount
    };
    // The wallet drops a signature it holds no key for without saying so.
    ensure!(
        wallet.get_account_initial_key(entry.account_id).is_some(),
        "The wallet holds no key for the stake's ownership account {}; import it with `wallet \
         account import public`",
        entry.account_id
    );

    let payer = fee_payer_for(&wallet, entry.account_id, fee_payer).await?;

    let stake = SequencerStake(&wallet);
    let tx_hash = if redirect {
        stake
            .send_replace_unstake_destination(entry.account_id, destination, payer)
            .await
            .map_err(|err| {
                anyhow!("Failed to submit the ReplaceUnstakeDestination transaction: {err:?}")
            })?
    } else {
        stake
            .send_unstake_request(entry.account_id, amount, destination, payer)
            .await
            .map_err(|err| anyhow!("Failed to submit the UnstakeRequest transaction: {err:?}"))?
    };
    let verb = if redirect { "Redirecting" } else { "Releasing" };
    println!("{verb} {amount} to {destination}: {tx_hash}");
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

#[cfg(test)]
mod tests {
    use sequencer_stake_core::ed25519_dalek::SigningKey;

    use super::*;

    fn approval(seed: u8, valid_until: BlockId) -> CommitteeApproval {
        CommitteeApproval {
            signer: SequencerKey::new(
                SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap(),
            valid_until,
            signature: vec![0; 64],
        }
    }

    #[test]
    fn founders_genesis_stakes_build_a_genesis_staking_them_all() {
        let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("networks/testnet.json");
        let network = SequencerConfig::from_path(&config).unwrap();
        let channel_id = network.bedrock_config.channel_id.as_ref();
        let minimum = network
            .genesis
            .as_ref()
            .unwrap()
            .channel_params
            .minimum_sequencer_stake;
        let homes: Vec<_> = (1..=3_u8)
            .map(|seed| {
                let home = tempfile::tempdir().unwrap();
                std::fs::write(
                    home.path().join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
                    [seed; 32],
                )
                .unwrap();
                home
            })
            .collect();
        let stakes: Vec<_> = homes
            .iter()
            .enumerate()
            .map(|(index, home)| {
                genesis_stake(home.path(), channel_id, minimum, index, None).unwrap()
            })
            .collect();
        let mut supplies = sequencer_genesis::test_account_supplies().into_iter();
        let actions = vec![
            supplies.next().unwrap(),
            stakes[0].clone(),
            supplies.next().unwrap(),
            stakes[1].clone(),
            stakes[2].clone(),
        ];

        let printed = serde_json::to_string(&stakes).unwrap();
        for (seed, home) in (1..=3_u8).zip(&homes) {
            let owner =
                std::fs::read(home.path().join(sequencer_core::STAKE_SIGNING_KEY_FILE)).unwrap();
            for secret in [vec![seed; 32], owner] {
                assert!(!printed.contains(&hex::encode(&secret)));
                assert!(!printed.contains(&serde_json::to_string(&secret).unwrap()));
            }
        }
        assert!(genesis_stake(homes[0].path(), channel_id, minimum, MAX_ENTRIES, None).is_err());
        let (_, state, _) =
            sequencer_genesis::genesis_block_and_state(&sequencer_genesis::GenesisSpec {
                channel_id: *network.bedrock_config.channel_id.as_ref(),
                salt: [9; 32],
                channel_params: network.genesis.unwrap().channel_params,
                actions,
            });
        let staked = sequencer_stake_core::SequencerStakeConfig::from_bytes(
            state
                .get_account_by_id(system_accounts::sequencer_stake_config_account_id())
                .data
                .actor_state(programs::sequencer_stake_account_id()),
        )
        .unwrap();
        assert_eq!(staked.accredited_committee_members_count(), 3);
    }

    #[test]
    fn a_genesis_stake_from_a_missing_home_fails_without_creating_an_owner_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("channel_key");
        std::fs::write(&key_file, [1_u8; 32]).unwrap();
        let mistyped_home = dir.path().join("sequencer_servce");

        assert!(genesis_stake(&mistyped_home, &[0; 32], 1, 0, Some(&key_file)).is_err());
        assert!(!mistyped_home.exists());
    }

    #[test]
    fn a_stake_sends_only_the_threshold_of_approvals_expiring_last() {
        let approvals: Vec<_> = (1..=9_u8)
            .map(|seed| approval(seed, BlockId::from(seed).saturating_mul(10)))
            .collect();
        let threshold = slash_approval_threshold(approvals.len());

        let sent = threshold_approvals(approvals, threshold);

        assert_eq!(sent.len(), 6);
        assert_eq!(
            sent.iter()
                .map(|approval| approval.valid_until)
                .collect::<Vec<_>>(),
            vec![90, 80, 70, 60, 50, 40]
        );
    }
}
