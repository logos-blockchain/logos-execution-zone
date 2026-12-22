//! Multi-recipient fanout: one funded supply pays 10 distinct recipients.

use anyhow::{Result, bail};
use test_fixtures::{TestContext, public_mention};
use wallet::cli::{
    Command, SubcommandReturnValue,
    account::{AccountSubcommand, NewSubcommand},
    programs::native_token_transfer::AuthTransferSubcommand,
};

use crate::harness::ScenarioOutput;

const FANOUT_COUNT: usize = 10;
const AMOUNT_PER_TRANSFER: u128 = 100;

pub async fn run(ctx: &mut TestContext) -> Result<ScenarioOutput> {
    let mut output = ScenarioOutput::new("multi_recipient_fanout");

    // Preconfigured account with a lot of native tokens.
    let supply_id = *ctx
        .existing_public_accounts()
        .first()
        .ok_or_else(|| anyhow::anyhow!("At least one public account must exist"))?;

    let mut recipients = Vec::with_capacity(FANOUT_COUNT);
    for i in 0..FANOUT_COUNT {
        let id = new_public_account(ctx, &mut output, &format!("create_recipient_{i:02}")).await?;
        recipients.push(id);
    }

    for (i, recipient_id) in recipients.iter().copied().enumerate() {
        output
            .step(ctx, format!("transfer_{i:02}"), async |ctx| {
                wallet::cli::execute_subcommand(
                    ctx.wallet_mut(),
                    Command::AuthTransfer(AuthTransferSubcommand::Send {
                        from: public_mention(supply_id),
                        to: Some(public_mention(recipient_id)),
                        to_npk: None,
                        to_vpk: None,
                        to_keys: None,
                        to_initial_key: None,
                        to_shared: false,
                        amount: AMOUNT_PER_TRANSFER,
                    }),
                )
                .await
            })
            .await?;
    }

    Ok(output)
}

async fn new_public_account(
    ctx: &mut TestContext,
    output: &mut ScenarioOutput,
    label: &str,
) -> Result<lee::AccountId> {
    let ret = output
        .step(ctx, label, async |ctx| {
            wallet::cli::execute_subcommand(
                ctx.wallet_mut(),
                Command::Account(AccountSubcommand::New(NewSubcommand::Public {
                    cci: None,
                    label: None,
                })),
            )
            .await
        })
        .await?;
    match ret {
        SubcommandReturnValue::RegisterAccount { account_id } => Ok(account_id),
        other => bail!("expected RegisterAccount, got {other:?}"),
    }
}
