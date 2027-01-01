//! Chain access shared by the stake lifecycle steps: account and config
//! queries, submission bookkeeping and the inclusion wait.

use std::time::Duration;

use common::HashType;
use futures::future::try_join_all;
use lee::{Account, AccountId, program::Program, test_utils::TestSigner};
use lee_core::{account::ActorState, program::MessageData};
use sequencer_service_rpc::RpcClient as _;
use sequencer_stake_core::{SequencerEntry, SequencerKey, SequencerStakeConfig, stake_funds_seed};
use wallet::{AccountIdentity, AccountMention};

use super::super::wait_until;
use crate::cucumber::{
    context::LezScenarioContext,
    error::{StepError, StepResult},
    stake_scenario::{AccountsSnapshot, SubmissionRecord, sequencer_secret, stake_message},
    world::CucumberWorld,
};

/// Cadence of the inclusion poll.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Reads one account from the sequencer; an untouched account comes back with
/// default values.
pub(super) async fn get_account(
    context: &LezScenarioContext,
    account_id: AccountId,
) -> Result<Account, StepError> {
    context
        .sequencer_client()
        .get_account(account_id, None)
        .await
        .map(Option::unwrap_or_default)
        .map_err(StepError::query_failed)
}

/// The `sequencer_stake` actor state of `account`.
pub(super) fn stake_state(account: &Account) -> &ActorState {
    account
        .data
        .actor_state(programs::sequencer_stake_account_id())
}

/// The native balance of `account`.
pub(super) fn native_balance(account: &Account) -> Result<u128, StepError> {
    account
        .data
        .native_balance()
        .map_err(|error| StepError::LogicalError {
            message: format!("the native balance does not decode: {error}"),
        })
}

/// Whether `ownership_id` already holds a `sequencer_stake` record.
pub(super) async fn has_stake_record(
    context: &LezScenarioContext,
    ownership_id: AccountId,
) -> Result<bool, StepError> {
    Ok(!stake_state(&get_account(context, ownership_id).await?).is_empty())
}

/// The accounts a `Stake` reaches, as the wallet's staking facade declares them: the signing
/// ownership account's stake actor, which the message is delivered to, the stake funds PDA of the
/// ownership account, the signing funding account and the unsigned config account.
pub(super) fn stake_accounts(
    funding_id: AccountId,
    ownership_id: AccountId,
) -> Vec<AccountMention> {
    let stake_id = programs::sequencer_stake_account_id();
    vec![
        AccountIdentity::Public(ownership_id).select_program_actor_state(stake_id),
        AccountIdentity::PublicPda {
            program: stake_id,
            seed: stake_funds_seed(&ownership_id),
        }
        .balance(),
        AccountIdentity::Public(funding_id).balance(),
        AccountIdentity::PublicNoSign(system_accounts::sequencer_stake_config_account_id())
            .select_program_actor_state(stake_id),
    ]
}

/// Approved by two founders.
pub(super) async fn admission_for(
    context: &LezScenarioContext,
    sequencer_key: SequencerKey,
    ownership_id: AccountId,
) -> Result<Option<sequencer_stake_core::Admission>, StepError> {
    if stake_config(context)
        .await?
        .entries
        .contains_key(&sequencer_key)
    {
        return Ok(None);
    }
    let secret = sequencer_secret(sequencer_key).ok_or_else(|| StepError::LogicalError {
        message: "the scenario holds no secret for this sequencer key".to_owned(),
    })?;
    crate::admission(context.sequencer_client(), &secret, ownership_id, &[0, 1])
        .await
        .map(Some)
        .map_err(|source| StepError::QueryFailedSource { source })
}

/// Reads and decodes the `sequencer_stake` config account.
pub(super) async fn stake_config(
    context: &LezScenarioContext,
) -> Result<SequencerStakeConfig, StepError> {
    let account = get_account(
        context,
        system_accounts::sequencer_stake_config_account_id(),
    )
    .await?;
    SequencerStakeConfig::from_bytes(stake_state(&account).as_ref()).ok_or_else(|| {
        StepError::LogicalError {
            message: "the config account does not decode as a SequencerStakeConfig".to_owned(),
        }
    })
}

/// Returns the config entry backing `sequencer_key`, if any.
pub(super) async fn config_entry(
    context: &LezScenarioContext,
    sequencer_key: SequencerKey,
) -> Result<Option<SequencerEntry>, StepError> {
    Ok(stake_config(context)
        .await?
        .entries
        .get(&sequencer_key)
        .copied())
}

/// Returns the genesis-funded public accounts configured into the scenario
/// wallet, in fixture order, identified by their fixture-derived ids so the
/// choice does not depend on the wallet's account iteration order.
async fn configured_public_accounts(
    context: &LezScenarioContext,
) -> Result<Vec<AccountId>, StepError> {
    let existing = context.existing_public_accounts().await?;
    Ok(crate::config::default_public_accounts_for_wallet()
        .iter()
        .map(|(private_key, _balance)| TestSigner::from(private_key).account_id())
        .filter(|account_id| existing.contains(account_id))
        .collect())
}

/// Returns the first genesis-funded public account configured into the
/// scenario wallet: the supply every scenario funds from, signs its plain
/// transfers with and pays its fees from, so the accounts a Stake moves hold
/// only what the scenario names.
pub(super) async fn first_configured_public_account(
    context: &LezScenarioContext,
) -> Result<AccountId, StepError> {
    configured_public_accounts(context)
        .await?
        .first()
        .copied()
        .ok_or(StepError::MissingSelectedAccount)
}

/// Snapshots the config account plus every scenario account introduced so
/// far, including the stake funds PDA of the ownership account, immediately
/// before a submission. The assertion step names which of these it compares.
pub(super) async fn scenario_snapshot(
    world: &CucumberWorld,
) -> Result<AccountsSnapshot, StepError> {
    let scenario = world.stake()?;
    let context = world.lez()?;
    let mut account_ids = vec![system_accounts::sequencer_stake_config_account_id()];
    account_ids.extend(scenario.funding_id().ok());
    account_ids.extend(scenario.ownership_id().ok());
    account_ids.extend(scenario.funds_id().ok());
    account_ids.extend(scenario.second_ownership_id().ok());

    let accounts = try_join_all(account_ids.into_iter().map(|account_id| async move {
        Ok::<_, StepError>((account_id, get_account(context, account_id).await?))
    }))
    .await?;
    Ok(AccountsSnapshot::new(accounts))
}

/// Snapshots the touchable accounts, submits one transaction delivering
/// `message` to the first of `accounts` through the scenario wallet, paid for
/// by the supply account, and records it for the inclusion assertions.
pub(super) async fn submit_and_record(
    world: &mut CucumberWorld,
    accounts: Vec<AccountMention>,
    message: MessageData,
    amount: u128,
) -> StepResult {
    let payer = first_configured_public_account(world.lez()?).await?;
    submit_and_record_paid_by(world, accounts, 0, message, Some(payer), amount).await
}

/// Like [`submit_and_record`], delivering `message` to the actor of
/// `accounts[root]` (an actor state under a compiled-in program's account, or
/// under the header account a runtime deployment claimed), with `payer`
/// covering the fee if given: a separately funded account the wallet has the
/// key for co-signs without joining the declared accounts.
pub(super) async fn submit_and_record_paid_by(
    world: &mut CucumberWorld,
    accounts: Vec<AccountMention>,
    root: usize,
    message: MessageData,
    payer: Option<AccountId>,
    amount: u128,
) -> StepResult {
    let snapshot = scenario_snapshot(world).await?;
    let context = world.lez()?;
    let hash = context
        .send_program_transaction(accounts, root, message, payer)
        .await?;

    let scenario = world.stake_mut()?;
    scenario.set_snapshot(snapshot);
    scenario.record_submission(SubmissionRecord { hash, amount });
    Ok(())
}

/// Deploys `program` at runtime through `program_loader`, paid for by the
/// first genesis supply account, and returns the header account the deployment
/// claimed: the account the program is addressed by from then on. Test guests
/// are not in the node's compiled-in program set, so scenarios that exercise
/// one deploy it first. The wallet waits for every deployment transaction to
/// land before returning.
pub(super) async fn deploy_program(
    context: &LezScenarioContext,
    program: &Program,
) -> Result<AccountId, StepError> {
    let payer_id = first_configured_public_account(context).await?;
    context.deploy_program(program.clone(), payer_id).await
}

/// Waits until `hash` appears in a block and returns that block's id, giving
/// up after `timeout`.
pub(super) async fn wait_for_inclusion(
    context: &LezScenarioContext,
    hash: HashType,
    timeout: Duration,
) -> Result<u64, StepError> {
    wait_until(
        POLL_INTERVAL,
        timeout,
        format!("transaction {hash} to be included"),
        || async move {
            Ok(context
                .sequencer_client()
                .get_transaction(hash)
                .await
                .map_err(StepError::query_failed)?
                .map(|(_transaction, block_id)| block_id))
        },
    )
    .await
}

/// Submits a fully signed, well-formed `Stake` and waits for its inclusion,
/// giving up after `timeout`. Used by setup steps whose registrations must
/// succeed; the submission is not recorded as the one under test.
pub(super) async fn submit_accepted_stake(
    context: &LezScenarioContext,
    funding_id: AccountId,
    ownership_id: AccountId,
    sequencer_key: SequencerKey,
    amount: u128,
    timeout: Duration,
) -> StepResult {
    let has_record = has_stake_record(context, ownership_id).await?;
    let admission = admission_for(context, sequencer_key, ownership_id).await?;
    let payer = first_configured_public_account(context).await?;
    let hash = context
        .send_program_transaction(
            stake_accounts(funding_id, ownership_id),
            0,
            stake_message(sequencer_key, amount, has_record, funding_id, admission)?,
            Some(payer),
        )
        .await?;
    wait_for_inclusion(context, hash, timeout).await?;
    Ok(())
}
