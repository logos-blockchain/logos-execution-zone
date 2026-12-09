#![expect(
    clippy::needless_pass_by_ref_mut,
    reason = "Cucumber step handlers use the framework's mutable-world signature"
)]

use std::str::FromStr;

use common::block::TransactionReceipt;
use cucumber::{Parameter, gherkin::Step, then};
use futures::future::try_join_all;
use lee::Account;
use sequencer_service_rpc::RpcClient as _;
use sequencer_stake_core::{SequencerEntry, SequencerKey, StakeRecord};

use super::{
    super::log_step,
    helpers::{config_entry, get_account, native_balance, stake_state, wait_for_inclusion},
};
use crate::cucumber::{
    error::{StepError, StepResult},
    stake_scenario::{AccountRole, raw_key_message_fails_to_decode},
    world::CucumberWorld,
};

/// Comma-and-`and`-separated list of account roles as written in a feature
/// file, for example `config, funding and ownership`.
#[derive(Debug, Parameter)]
#[param(name = "account_roles", regex = r"[a-z ,]+")]
struct AccountRoles(Vec<AccountRole>);

impl FromStr for AccountRoles {
    type Err = StepError;

    fn from_str(list: &str) -> Result<Self, Self::Err> {
        list.split(',')
            .flat_map(|part| part.split(" and "))
            .map(AccountRole::from_str)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }
}

/// Returns the config entry backing the scenario's sequencer key, or an
/// assertion failure if there is none.
async fn required_entry(world: &CucumberWorld) -> Result<SequencerEntry, StepError> {
    config_entry(world.lez()?, world.stake()?.sequencer_key())
        .await?
        .ok_or_else(|| StepError::AssertionFailed {
            message: "the config has no entry for the sequencer key".to_owned(),
        })
}

/// Waits for the last submission to land and returns its receipt.
async fn included_receipt(world: &CucumberWorld) -> Result<TransactionReceipt, StepError> {
    let context = world.lez()?;
    let scenario = world.stake()?;
    let hash = scenario.last_submission()?.hash;
    wait_for_inclusion(context, hash, scenario.wait_timeout()?).await?;
    context
        .sequencer_client()
        .get_transaction_receipt(hash)
        .await
        .map_err(StepError::query_failed)?
        .ok_or_else(|| StepError::AssertionFailed {
            message: format!("transaction {hash} landed without a receipt"),
        })
}

#[then("the stake transaction is accepted")]
#[then("the donation transaction is accepted")]
async fn stake_transaction_accepted(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let receipt = included_receipt(world).await?;
    if !receipt.success {
        return Err(StepError::AssertionFailed {
            message: format!("the transaction reverted, expected it to apply: {receipt:?}"),
        });
    }
    Ok(())
}

#[then("the stake transaction is included as a charged revert")]
async fn stake_transaction_reverted(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let receipt = included_receipt(world).await?;
    if receipt.success || receipt.fee.fee_base == 0 {
        return Err(StepError::AssertionFailed {
            message: format!("expected a reverted transaction that paid its fee: {receipt:?}"),
        });
    }
    Ok(())
}

#[then("the config entry tracks the staked amount with no pending unstake")]
async fn entry_tracks_staked_amount(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let amount = world.stake()?.last_submission()?.amount;
    let entry = required_entry(world).await?;
    if entry.total_staked != amount || entry.pending_unstake.is_some() {
        return Err(StepError::AssertionFailed {
            message: format!(
                "the entry tracks {} staked with pending unstake {:?}, expected {amount} and none",
                entry.total_staked, entry.pending_unstake
            ),
        });
    }
    Ok(())
}

#[then("the config entry points at the ownership account")]
async fn entry_points_at_ownership_account(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let ownership_id = world.stake()?.ownership_id()?;
    let entry = required_entry(world).await?;
    if entry.account_id != ownership_id {
        return Err(StepError::AssertionFailed {
            message: format!(
                "the entry points at {:?}, expected the ownership account {ownership_id:?}",
                entry.account_id
            ),
        });
    }
    Ok(())
}

#[then("the config has no entry for the sequencer key")]
async fn config_has_no_entry(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let sequencer_key = world.stake()?.sequencer_key();
    if config_entry(world.lez()?, sequencer_key).await?.is_some() {
        return Err(StepError::AssertionFailed {
            message: "the config carries an entry for the sequencer key, expected none".to_owned(),
        });
    }
    Ok(())
}

#[then("the ownership account is claimed by sequencer_stake backing the sequencer key")]
async fn ownership_account_is_claimed(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let scenario = world.stake()?;
    let account = get_account(world.lez()?, scenario.ownership_id()?).await?;
    let state = stake_state(&account);
    if state.is_empty() {
        return Err(StepError::AssertionFailed {
            message: "the ownership account holds no sequencer_stake record".to_owned(),
        });
    }
    let record =
        StakeRecord::from_bytes(state.as_ref()).ok_or_else(|| StepError::AssertionFailed {
            message: "the ownership account's stake actor state does not decode as a StakeRecord"
                .to_owned(),
        })?;
    if record.sequencer_key != scenario.sequencer_key() {
        return Err(StepError::AssertionFailed {
            message: format!("the StakeRecord does not carry the sequencer key: {record:?}"),
        });
    }
    Ok(())
}

#[then("the ownership account is not claimed")]
async fn ownership_account_is_not_claimed(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let ownership_id = world.stake()?.ownership_id()?;
    let account = get_account(world.lez()?, ownership_id).await?;
    if !stake_state(&account).is_empty() {
        return Err(StepError::AssertionFailed {
            message: "the ownership account holds a sequencer_stake record, expected none"
                .to_owned(),
        });
    }
    Ok(())
}

/// Asserts that the `role` account's balance moved by exactly the amount of
/// the last submission relative to the pre-submission snapshot.
#[then(regex = "^the ([a-z ]+) account balance increased by the (?:staked|donated) amount$")]
async fn account_balance_increased(
    world: &mut CucumberWorld,
    step: &Step,
    role: AccountRole,
) -> StepResult {
    log_step(step);
    let scenario = world.stake()?;
    let account_id = scenario.account_id(role)?;
    let balance_before = native_balance(scenario.snapshot()?.account(account_id)?)?;
    let expected = balance_before
        .checked_add(scenario.last_submission()?.amount)
        .ok_or_else(|| StepError::AssertionFailed {
            message: format!("expected {role:?} balance overflows"),
        })?;
    let observed = native_balance(&get_account(world.lez()?, account_id).await?)?;
    if observed != expected {
        return Err(StepError::AssertionFailed {
            message: format!("the {role:?} balance is {observed}, expected {expected}"),
        });
    }
    Ok(())
}

/// Asserts that the `role` account's balance equals its pre-submission
/// snapshot, whatever happened to its other actor states.
#[then(regex = "^the ([a-z ]+) account balance is unchanged$")]
async fn account_balance_unchanged(
    world: &mut CucumberWorld,
    step: &Step,
    role: AccountRole,
) -> StepResult {
    log_step(step);
    let scenario = world.stake()?;
    let account_id = scenario.account_id(role)?;
    let expected = native_balance(scenario.snapshot()?.account(account_id)?)?;
    let observed = native_balance(&get_account(world.lez()?, account_id).await?)?;
    if observed != expected {
        return Err(StepError::AssertionFailed {
            message: format!("the {role:?} balance is {observed}, expected {expected}"),
        });
    }
    Ok(())
}

#[then("the funding account balance decreased by the staked amount")]
async fn funding_balance_decreased(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let scenario = world.stake()?;
    let funding_id = scenario.funding_id()?;
    let balance_before = native_balance(scenario.snapshot()?.account(funding_id)?)?;
    let expected = balance_before
        .checked_sub(scenario.last_submission()?.amount)
        .ok_or_else(|| StepError::AssertionFailed {
            message: "expected funding balance underflows".to_owned(),
        })?;
    let observed = native_balance(&get_account(world.lez()?, funding_id).await?)?;
    if observed != expected {
        return Err(StepError::AssertionFailed {
            message: format!("the funding balance is {observed}, expected {expected}"),
        });
    }
    Ok(())
}

#[then(expr = "the {account_roles} accounts are unchanged")]
async fn accounts_are_unchanged(
    world: &mut CucumberWorld,
    step: &Step,
    roles: AccountRoles,
) -> StepResult {
    log_step(step);
    assert_accounts_kept(world, roles, |before, after| before == after).await
}

/// A reverted transaction still advances its signers' nonces and records their
/// keys, so only the native balance and the stake state are compared.
#[then(expr = "the {account_roles} accounts keep their pre-submission state")]
async fn accounts_keep_their_state(
    world: &mut CucumberWorld,
    step: &Step,
    roles: AccountRoles,
) -> StepResult {
    log_step(step);
    assert_accounts_kept(world, roles, |before, after| {
        before.data.native_balance().ok() == after.data.native_balance().ok()
            && stake_state(before) == stake_state(after)
    })
    .await
}

/// Asserts each of `roles`' accounts is `same` as its pre-submission snapshot.
async fn assert_accounts_kept(
    world: &CucumberWorld,
    roles: AccountRoles,
    same: fn(&Account, &Account) -> bool,
) -> StepResult {
    let context = world.lez()?;
    let scenario = world.stake()?;
    let snapshot = scenario.snapshot()?;
    let current = try_join_all(roles.0.into_iter().map(|role| async move {
        let account_id = scenario.account_id(role)?;
        let before = snapshot.account(account_id)?;
        Ok::<_, StepError>((role, before, get_account(context, account_id).await?))
    }))
    .await?;
    for (role, before, after) in current {
        if !same(before, &after) {
            return Err(StepError::AssertionFailed {
                message: format!(
                    "the {role:?} account differs from its pre-submission snapshot: \
                     {before:?} -> {after:?}"
                ),
            });
        }
    }
    Ok(())
}

#[then("the bytes are not decodable as a SequencerKey")]
fn bytes_are_not_a_sequencer_key(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let key_bytes = world.stake()?.off_curve_bytes()?;
    if SequencerKey::new(key_bytes).is_some() {
        return Err(StepError::AssertionFailed {
            message: "the off-curve bytes decode as a SequencerKey".to_owned(),
        });
    }
    Ok(())
}

#[then("a StakeRecord carrying the bytes fails to decode")]
fn stake_record_with_bytes_fails_to_decode(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let key_bytes = world.stake()?.off_curve_bytes()?;
    if StakeRecord::from_bytes(&key_bytes).is_some() {
        return Err(StepError::AssertionFailed {
            message: "a StakeRecord carrying the off-curve bytes decodes".to_owned(),
        });
    }
    Ok(())
}

#[then("a Stake message carrying the bytes fails to deserialize")]
fn message_with_bytes_fails_to_deserialize(world: &mut CucumberWorld, step: &Step) -> StepResult {
    log_step(step);
    let scenario = world.stake()?;
    let key_bytes = scenario.off_curve_bytes()?;
    if !raw_key_message_fails_to_decode(
        key_bytes,
        scenario.minimum_stake(),
        scenario.funding_id()?,
    )? {
        return Err(StepError::AssertionFailed {
            message: "a Stake message carrying the off-curve bytes deserializes".to_owned(),
        });
    }
    Ok(())
}
