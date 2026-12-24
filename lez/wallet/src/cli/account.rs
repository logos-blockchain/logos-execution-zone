use std::str::FromStr;

use anyhow::{Context as _, Result};
use clap::Subcommand;
use itertools::Itertools as _;
use key_protocol::key_management::{KeyChain, key_tree::chain_index::ChainIndex};
use lee::{
    Account, AccountId, Actor,
    signature::{PublicAccountSecret, public_account_id},
};
use lee_core::{account::AccountIdError, native_token::NATIVE_TOKEN_PROGRAM_ID};

use crate::{
    WalletCore, WalletSequencerClient,
    account::{AccountIdWithPrivacy, HumanReadableAccount, Label},
    cli::{CliAccountMention, SubcommandReturnValue, WalletSubcommand, confirm},
    program_facades::signature::Signature,
};

#[derive(Debug, Clone)]
pub enum ReadScope {
    Balance,
    ActorState(AccountId),
    All,
}

impl FromStr for ReadScope {
    type Err = AccountIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "balance" => Ok(Self::Balance),
            "all" => Ok(Self::All),
            _ => AccountId::from_str(s).map(Self::ActorState),
        }
    }
}

/// Represents generic chain CLI subcommand.
#[derive(Subcommand, Debug, Clone)]
pub enum AccountSubcommand {
    /// Resolve an account mention and print just the account ID (no privacy prefix).
    Id {
        /// Account id with privacy prefix, label, or BIP-32 key path.
        #[arg(long)]
        account_id: CliAccountMention,
    },
    /// Get account data.
    Get {
        /// Flag to get raw account data.
        #[arg(short, long)]
        raw: bool,
        /// Display keys (initial key for public accounts, npk, vpk and initial key for private
        /// accounts).
        #[arg(short, long)]
        keys: bool,
        /// Either 32 byte base58 account id string with privacy prefix or a label.
        #[arg(short, long)]
        account_id: CliAccountMention,
        #[arg(
            long,
            default_value = "balance",
            help = "Read scope: balance, all, or a program account id"
        )]
        scope: ReadScope,
    },
    /// Produce new public or private account.
    #[command(subcommand)]
    New(NewSubcommand),
    /// Sync private accounts.
    SyncPrivate {
        /// Rediscover private accounts from genesis instead, keeping every other record and the
        /// sync cursor.
        #[arg(long)]
        rescan: bool,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// List all accounts owned by the wallet.
    #[command(visible_alias = "ls")]
    List {
        /// Show detailed account information (like `account get`).
        #[arg(short, long)]
        long: bool,
    },
    /// Set a label for an account.
    Label {
        /// Either 32 byte base58 account id string with privacy prefix or a label.
        #[arg(short, long)]
        account_id: CliAccountMention,
        /// The label to assign to the account.
        #[arg(short, long)]
        label: Label,
    },
    /// Import external account.
    #[command(subcommand)]
    Import(ImportSubcommand),
    /// Print the npk, vpk and initial key for a private account, one per line.
    ///
    /// Outputs three lines: npk (hex), vpk (hex), then the initial key (hex). Save to a file
    /// and share it with senders so they can reference it with `--to-keys /path/to/file`.
    ///
    /// ```text
    /// wallet account show-keys --account-id Private/... > alice.keys
    /// ```
    #[command(name = "show-keys")]
    ShowKeys {
        /// Either 32 byte base58 account id string with privacy prefix or a label.
        #[arg(long)]
        account_id: CliAccountMention,
    },
    /// Replace the keys of public or private accounts without signing with them, in one privacy
    /// transaction: for a key that is exhausted or unsafe. A public account's nonce does not
    /// change. Public and private accounts rotate in separate transactions.
    #[command(name = "rotate-key")]
    RotateKey {
        /// An account this wallet holds, all public or all private; repeat to rotate several at
        /// once. Public accounts rotated together are linked to each other on chain.
        #[arg(long = "account", required = true)]
        accounts: Vec<CliAccountMention>,
        /// A private account this wallet holds, which pays the fee and runs the rotation.
        #[arg(long)]
        fee_payer: CliAccountMention,
    },
}

/// Represents generic register CLI subcommand.
#[derive(Subcommand, Debug, Clone)]
pub enum NewSubcommand {
    /// Register new public account.
    Public {
        #[arg(long)]
        /// Chain index of a parent node.
        cci: Option<ChainIndex>,
        #[arg(short, long)]
        /// Label to assign to the new account.
        label: Option<Label>,
    },
    /// Creates a key node and registers its private account.
    Private {
        #[arg(long)]
        /// Chain index of a parent node.
        cci: Option<ChainIndex>,
        #[arg(short, long)]
        /// Label to assign to the new account.
        label: Option<Label>,
    },
    /// Create a shared private account from a group's GMS.
    PrivateGms {
        /// Group name to derive keys from.
        group: Label,
        #[arg(short, long)]
        /// Label to assign to the new account.
        label: Option<Label>,
        #[arg(long)]
        /// Create a PDA account (requires --seed and --actor).
        pda: bool,
        #[arg(long, requires = "pda")]
        /// PDA seed as 64-character hex string.
        seed: Option<String>,
        #[arg(long, requires = "pda")]
        /// Account id of the actor that owns the PDA.
        actor: Option<AccountId>,
        #[arg(long, conflicts_with = "pda")]
        /// Derivation id selecting the shared regular account, as a 64-character hex string.
        /// Co-owners must supply the same value to derive the same account.
        /// Defaults to a random value if not specified.
        derivation_id: Option<String>,
    },
    /// Creates a key node and prints its npk, vpk and initial key, for senders who address its
    /// account by keys.
    PrivateAccountsKey {
        #[arg(long)]
        /// Chain index of a parent node.
        cci: Option<ChainIndex>,
    },
}

impl NewSubcommand {
    fn handle_public<C: WalletSequencerClient>(
        cci: Option<ChainIndex>,
        label: Option<Label>,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        if let Some(label) = &label {
            wallet_core.storage().check_label_availability(label)?;
        }

        let (account_id, chain_index) = wallet_core.create_new_account_public(cci);

        let initial_key = wallet_core
            .storage
            .key_chain()
            .pub_account_initial_key(account_id)
            .expect("the account was just created");

        if let Some(label) = label {
            wallet_core
                .storage_mut()
                .add_label(label, AccountIdWithPrivacy::Public(account_id))?;
        }

        println!("Generated new account with account_id Public/{account_id} at path {chain_index}");
        println!("With initial key {initial_key}");

        wallet_core.store_persistent_data()?;

        Ok(SubcommandReturnValue::RegisterAccount { account_id })
    }

    fn handle_private<C: WalletSequencerClient>(
        cci: Option<ChainIndex>,
        label: Option<Label>,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        if let Some(label) = &label {
            wallet_core.storage().check_label_availability(label)?;
        }

        let (account_id, chain_index) = wallet_core.create_new_account_private(cci);

        if let Some(label) = label {
            wallet_core
                .storage_mut()
                .add_label(label, AccountIdWithPrivacy::Private(account_id))?;
        }

        let found_acc = wallet_core
            .storage()
            .key_chain()
            .private_account(account_id)
            .expect("Account should exist after creation");
        let key_chain = found_acc.key_chain;

        println!(
            "Generated new account with account_id Private/{account_id} at path {chain_index}"
        );
        println!("With npk {}", hex::encode(key_chain.nullifier_public_key.0));
        println!(
            "With vpk {}",
            hex::encode(key_chain.viewing_public_key.to_bytes())
        );
        println!("With initial key {}", key_chain.initial_signing_key());

        wallet_core.store_persistent_data()?;

        Ok(SubcommandReturnValue::RegisterAccount { account_id })
    }

    async fn handle_private_gms<C: WalletSequencerClient>(
        group: &Label,
        label: Option<Label>,
        pda: bool,
        seed: Option<String>,
        actor: Option<AccountId>,
        derivation_id: Option<String>,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        if let Some(label) = &label {
            wallet_core.storage().check_label_availability(label)?;
        }

        let info = if pda {
            let seed_hex = seed.context("--seed is required for PDA accounts")?;
            let actor = actor.context("--actor is required for PDA accounts")?;

            let seed_bytes: [u8; 32] = hex::decode(&seed_hex)
                .context("Invalid seed hex")?
                .try_into()
                .map_err(|_err| anyhow::anyhow!("Seed must be exactly 32 bytes"))?;
            let pda_seed = lee_core::program::PdaSeed::new(seed_bytes);

            wallet_core
                .create_shared_pda_account(group.clone(), pda_seed, actor)
                .await?
        } else {
            let derivation_id = match derivation_id {
                Some(hex) => <[u8; 32] as hex::FromHex>::from_hex(hex)
                    .context("Derivation id must be 32 bytes of hex")?,
                None => rand::random(),
            };
            wallet_core
                .create_shared_regular_account(group.clone(), derivation_id)
                .await?
        };

        if let Some(label) = label {
            wallet_core
                .storage_mut()
                .add_label(label, AccountIdWithPrivacy::Private(info.account_id))?;
        }

        println!("Shared account from group '{group}'");
        println!("AccountId: Private/{}", info.account_id);
        println!("NPK: {}", hex::encode(info.npk.0));
        println!("VPK: {}", hex::encode(info.vpk.to_bytes()));

        wallet_core.store_persistent_data()?;
        Ok(SubcommandReturnValue::RegisterAccount {
            account_id: info.account_id,
        })
    }

    fn handle_private_accounts_key<C: WalletSequencerClient>(
        cci: Option<ChainIndex>,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let chain_index = wallet_core.create_private_accounts_key(cci);
        let key_chain = wallet_core
            .storage()
            .key_chain()
            .private_account_key_chain_by_index(&chain_index)
            .expect("Key chain should exist after creation");

        println!("Generated new private key node at path {chain_index}");
        println!("With npk {}", hex::encode(key_chain.nullifier_public_key.0));
        println!(
            "With vpk {}",
            hex::encode(key_chain.viewing_public_key.to_bytes())
        );
        println!("With initial key {}", key_chain.initial_signing_key());

        wallet_core.store_persistent_data()?;

        Ok(SubcommandReturnValue::Empty)
    }
}

impl WalletSubcommand for NewSubcommand {
    async fn handle_subcommand<C: WalletSequencerClient>(
        self,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        match self {
            Self::Public { cci, label } => Self::handle_public(cci, label, wallet_core),
            Self::Private { cci, label } => Self::handle_private(cci, label, wallet_core),
            Self::PrivateGms {
                group,
                label,
                pda,
                seed,
                actor,
                derivation_id,
            } => {
                Self::handle_private_gms(
                    &group,
                    label,
                    pda,
                    seed,
                    actor,
                    derivation_id,
                    wallet_core,
                )
                .await
            }
            Self::PrivateAccountsKey { cci } => Self::handle_private_accounts_key(cci, wallet_core),
        }
    }
}

impl AccountSubcommand {
    async fn handle_rotate_key<C: WalletSequencerClient>(
        accounts: &[CliAccountMention],
        fee_payer: &CliAccountMention,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let mut public = Vec::new();
        let mut private = Vec::new();
        for mention in accounts {
            match mention.resolve(wallet_core.storage())? {
                AccountIdWithPrivacy::Public(account) => public.push(account),
                AccountIdWithPrivacy::Private(account) => private.push(account),
            }
        }
        if !public.is_empty() && !private.is_empty() {
            anyhow::bail!(
                "Rotate public and private accounts in separate transactions: one manual rotation \
                 takes one kind"
            );
        }
        let AccountIdWithPrivacy::Private(fee_payer) = fee_payer.resolve(wallet_core.storage())?
        else {
            anyhow::bail!(
                "The fee payer must be a private account: a public one would link itself to the \
                 rotated accounts"
            );
        };
        let tx_hash = if private.is_empty() {
            Signature(wallet_core)
                .manual_rotation(&public, fee_payer)
                .await?
        } else {
            Signature(wallet_core)
                .private_manual_rotation(&private, fee_payer)
                .await?
        };
        wallet_core.finish_transaction(tx_hash).await
    }

    fn confirm_scan(blocks: u64, scan: &str) -> Result<()> {
        if blocks == 0
            || confirm(&format!(
                "{scan} will read {blocks} blocks, which may take a while. Continue?"
            ))?
        {
            Ok(())
        } else {
            anyhow::bail!("Sync cancelled")
        }
    }

    async fn handle_get<C: WalletSequencerClient>(
        raw: bool,
        keys: bool,
        account_id: CliAccountMention,
        scope: ReadScope,
        wallet_core: &WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let resolved = account_id.resolve(wallet_core.storage())?;
        wallet_core
            .storage()
            .labels_for_account(resolved)
            .for_each(|label| {
                println!("Label: {label}");
            });

        let account = match resolved {
            AccountIdWithPrivacy::Public(id) => match &scope {
                ReadScope::All => wallet_core
                    .get_account_public(id)
                    .await?
                    .unwrap_or_default(),
                ReadScope::Balance => wallet_core
                    .get_account_view(Actor::native_balance(id))
                    .await?
                    .unwrap_or_default(),
                ReadScope::ActorState(program) => wallet_core
                    .get_account_view(Actor::new(id, *program))
                    .await?
                    .unwrap_or_default(),
            },
            AccountIdWithPrivacy::Private(id) => {
                let Some(account) = wallet_core.private_account_state(id) else {
                    anyhow::bail!("Private account with id {id} not found in storage");
                };
                match &scope {
                    ReadScope::All => account.clone(),
                    ReadScope::Balance => account.project([NATIVE_TOKEN_PROGRAM_ID]),
                    ReadScope::ActorState(program) => account.project([*program]),
                }
            }
        };

        // Helper closure to display keys for the account
        let display_keys = |wallet_core: &WalletCore<C>| -> Result<()> {
            match resolved {
                AccountIdWithPrivacy::Public(account_id) => {
                    let initial_key = wallet_core
                        .storage
                        .key_chain()
                        .pub_account_initial_key(account_id)
                        .context("Public account not found in storage")?;
                    println!("initial key {initial_key}");
                }
                AccountIdWithPrivacy::Private(account_id) => {
                    let acc = wallet_core
                        .storage
                        .key_chain()
                        .private_account(account_id)
                        .context("Private account not found in storage")?;

                    println!("npk {}", hex::encode(acc.key_chain.nullifier_public_key.0));
                    println!(
                        "vpk {}",
                        hex::encode(acc.key_chain.viewing_public_key.to_bytes())
                    );
                    println!("initial key {}", acc.key_chain.initial_signing_key());
                }
            }
            Ok(())
        };

        if matches!(scope, ReadScope::All) && account == Account::default() {
            println!("Account is Uninitialized");

            if keys {
                display_keys(wallet_core)?;
            }

            return Ok(SubcommandReturnValue::Empty);
        }

        if raw {
            let account_hr: HumanReadableAccount = account.into();
            println!("{account_hr}");

            return Ok(SubcommandReturnValue::Empty);
        }

        let balance_read = match &scope {
            ReadScope::All | ReadScope::Balance => true,
            ReadScope::ActorState(program) => *program == NATIVE_TOKEN_PROGRAM_ID,
        };
        print_account_details(&account, "", balance_read);

        if keys {
            display_keys(wallet_core)?;
        }

        Ok(SubcommandReturnValue::Empty)
    }

    fn format_with_label<C: WalletSequencerClient>(
        wallet_core: &WalletCore<C>,
        id: AccountIdWithPrivacy,
        chain_index: Option<&ChainIndex>,
    ) -> String {
        let id_str = chain_index.map_or_else(|| id.to_string(), |cci| format!("{cci} {id}"));

        let labels = wallet_core
            .storage()
            .labels_for_account(id)
            .format(", ")
            .to_string();
        if labels.is_empty() {
            id_str
        } else {
            format!("{id_str} [{labels}]")
        }
    }

    async fn handle_list<C: WalletSequencerClient>(
        long: bool,
        wallet_core: &WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let (public_account_ids, private_account_ids) = {
            let key_chain = &wallet_core.storage.key_chain();

            if !long {
                let accounts = key_chain
                    .account_ids()
                    .map(|(id, idx)| Self::format_with_label(wallet_core, id, idx))
                    .format("\n");
                println!("{accounts}");

                return Ok(SubcommandReturnValue::Empty);
            }

            let public_account_ids: Vec<_> = key_chain
                .public_account_ids()
                .map(|(id, chain_index)| (id, chain_index.cloned()))
                .collect();
            let private_account_ids: Vec<_> = key_chain
                .private_account_ids()
                .map(|(id, chain_index)| (id, chain_index.cloned()))
                .collect();

            (public_account_ids, private_account_ids)
        };

        // Detailed listing with --long flag

        for (id, chain_index) in public_account_ids {
            println!(
                "{}",
                Self::format_with_label(
                    wallet_core,
                    AccountIdWithPrivacy::Public(id),
                    chain_index.as_ref()
                )
            );
            match wallet_core
                .get_account_view(Actor::native_balance(id))
                .await
            {
                Ok(account) => print_account_details(&account.unwrap_or_default(), "  ", true),
                Err(e) => println!("  Error fetching account: {e}"),
            }
        }

        // Private key tree accounts
        for (id, chain_index) in private_account_ids {
            println!(
                "{}",
                Self::format_with_label(
                    wallet_core,
                    AccountIdWithPrivacy::Private(id),
                    chain_index.as_ref()
                )
            );
            match wallet_core.private_account_state(id) {
                Some(account) => {
                    print_account_details(&account.project([NATIVE_TOKEN_PROGRAM_ID]), "  ", true);
                }
                None => println!("  Not found in local storage"),
            }
        }

        Ok(SubcommandReturnValue::Empty)
    }

    fn handle_label<C: WalletSequencerClient>(
        account_id: &CliAccountMention,
        label: &Label,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let account_id = account_id.resolve(wallet_core.storage())?;

        wallet_core
            .storage_mut()
            .add_label(label.clone(), account_id)?;

        wallet_core.store_persistent_data()?;

        println!("Label '{label}' set for account {account_id}");

        Ok(SubcommandReturnValue::Empty)
    }

    fn handle_show_keys<C: WalletSequencerClient>(
        account_id: &CliAccountMention,
        wallet_core: &WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        let resolved = account_id.resolve(wallet_core.storage())?;
        let AccountIdWithPrivacy::Private(account_id) = resolved else {
            anyhow::bail!(
                "wallet::cli::account::AccountSubcommand::ShowKeys: show-keys is only available for private accounts"
            );
        };
        let entry = wallet_core
            .storage()
            .key_chain()
            .private_account(account_id)
            .ok_or_else(|| anyhow::anyhow!("wallet::cli::account::AccountSubcommand::ShowKeys: private account not found in wallet"))?;
        println!("{}", hex::encode(entry.key_chain.nullifier_public_key.0));
        println!(
            "{}",
            hex::encode(entry.key_chain.viewing_public_key.to_bytes())
        );
        println!("{}", entry.key_chain.initial_signing_key());
        Ok(SubcommandReturnValue::Empty)
    }
}

impl WalletSubcommand for AccountSubcommand {
    async fn handle_subcommand<C: WalletSequencerClient>(
        self,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        match self {
            Self::Id { account_id } => {
                let resolved = account_id.resolve(wallet_core.storage())?;
                let id = match resolved {
                    AccountIdWithPrivacy::Public(id) | AccountIdWithPrivacy::Private(id) => id,
                };
                println!("{id}");
                Ok(SubcommandReturnValue::Empty)
            }
            Self::Get {
                raw,
                keys,
                account_id,
                scope,
            } => Self::handle_get(raw, keys, account_id, scope, wallet_core).await,
            Self::New(new_subcommand) => new_subcommand.handle_subcommand(wallet_core).await,
            Self::SyncPrivate { rescan: true, yes } => {
                if !yes {
                    let blocks = wallet_core.get_last_block_id().await?;
                    Self::confirm_scan(blocks, "Rescanning from genesis")?;
                }
                wallet_core.rescan_private_accounts().await?;
                Ok(SubcommandReturnValue::Empty)
            }
            Self::SyncPrivate { rescan: false, yes } => {
                if !yes {
                    let from = wallet_core.storage().last_synced_block();
                    let blocks = wallet_core.get_last_block_id().await?.saturating_sub(from);
                    Self::confirm_scan(blocks, "Syncing")?;
                }
                let curr_last_block = wallet_core.sync_to_latest_block().await?;
                Ok(SubcommandReturnValue::SyncedToBlock(curr_last_block))
            }
            Self::List { long } => Self::handle_list(long, wallet_core).await,
            Self::Label { account_id, label } => {
                Self::handle_label(&account_id, &label, wallet_core)
            }
            Self::Import(import_subcommand) => {
                import_subcommand.handle_subcommand(wallet_core).await
            }
            Self::ShowKeys { account_id } => Self::handle_show_keys(&account_id, wallet_core),
            Self::RotateKey {
                accounts,
                fee_payer,
            } => Self::handle_rotate_key(&accounts, &fee_payer, wallet_core).await,
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum ImportSubcommand {
    /// Import a public account secret.
    Public {
        /// Public account secret in hex format.
        #[arg(long)]
        secret: PublicAccountSecret,
    },
    /// Import a private account keychain and account state.
    Private {
        /// Private account keychain JSON.
        #[arg(long)]
        key_chain_json: String,
        /// Private account state JSON (`HumanReadableAccount`).
        #[arg(long)]
        account_state: HumanReadableAccount,
        /// Chain index.
        #[arg(long)]
        chain_index: Option<ChainIndex>,
    },
}

impl WalletSubcommand for ImportSubcommand {
    async fn handle_subcommand<C: WalletSequencerClient>(
        self,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        match self {
            Self::Public { secret } => {
                let account_id = public_account_id(&secret);

                wallet_core
                    .storage_mut()
                    .key_chain_mut()
                    .add_imported_public_account(secret);
                wallet_core.mark_foreign_account(account_id).await?;

                wallet_core.store_persistent_data()?;

                println!("Imported public account Public/{account_id}");

                Ok(SubcommandReturnValue::Empty)
            }
            Self::Private {
                key_chain_json,
                account_state,
                chain_index,
            } => {
                let key_chain: KeyChain = serde_json::from_str(&key_chain_json)
                    .map_err(|err| anyhow::anyhow!("Invalid key chain JSON: {err}"))?;
                let account = lee::Account::from(account_state);
                let account_id = key_chain.regular_account_id();

                wallet_core
                    .storage_mut()
                    .key_chain_mut()
                    .add_imported_private_account(key_chain, chain_index, account);
                wallet_core.storage_mut().rewind_skipped_history();
                wallet_core.mark_foreign_private_account(account_id)?;

                wallet_core.store_persistent_data()?;

                println!("Imported private account Private/{account_id}");

                Ok(SubcommandReturnValue::Empty)
            }
        }
    }
}

fn print_account_details(account: &Account, indent: &str, balance_read: bool) {
    if balance_read {
        let balance = account.data.native_balance().map_or_else(
            |_error| "<malformed>".to_owned(),
            |balance| balance.to_string(),
        );
        println!("{indent}Balance {balance}, nonce {}", account.nonce.0);
    } else {
        println!("{indent}Balance not read, nonce {}", account.nonce.0);
    }
    for (program, data) in account
        .data
        .actor_states
        .iter()
        .filter(|(program, data)| **program != NATIVE_TOKEN_PROGRAM_ID && !data.is_empty())
    {
        let (description, json_view) = (format!("Record of program {program}"), hex::encode(data));
        println!("{indent}{description}");
        println!("{indent}{json_view}");
    }
}
