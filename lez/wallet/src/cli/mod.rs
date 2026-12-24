use std::{
    io::{IsTerminal as _, Write as _},
    str::FromStr,
};

use anyhow::{Context as _, Result};
use bip39::Mnemonic;
use clap::{Parser, Subcommand};
use common::HashType;
use derive_more::Display;
use lee_core::{
    BlockId, NullifierPublicKey, PrivateAccountKind, encryption::ViewingPublicKey,
    signing_key::SigningKeyState,
};

pub use crate::utils::{read_mnemonic, read_pin};
use crate::{
    AccountIdentity, WalletCore, WalletSequencerClient,
    account::{AccountIdWithPrivacy, Label},
    cli::{
        account::AccountSubcommand,
        chain::ChainSubcommand,
        config::ConfigSubcommand,
        group::GroupSubcommand,
        network::NetworkAlias,
        pending::PendingSubcommand,
        programs::{
            bridge::BridgeSubcommand, native_token_transfer::AuthTransferSubcommand,
            program::ProgramSubcommand, program_loader::ProgramLoaderSubcommand,
        },
    },
    config::SequencerConnectionData,
    storage::Storage,
};

pub mod account;
pub mod chain;
pub mod config;
pub mod group;
#[cfg(keycard)]
pub mod keycard;
pub mod network;
pub mod pending;
pub mod programs;

pub(crate) trait WalletSubcommand {
    async fn handle_subcommand<C: WalletSequencerClient>(
        self,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue>;
}

/// Represents CLI command for a wallet.
#[derive(Subcommand, Debug, Clone)]
#[clap(about)]
pub enum Command {
    /// Authenticated transfer subcommand.
    #[command(subcommand)]
    AuthTransfer(AuthTransferSubcommand),
    /// Generic chain info subcommand.
    #[command(subcommand)]
    ChainInfo(ChainSubcommand),
    /// Account view and sync subcommand.
    #[command(subcommand)]
    Account(AccountSubcommand),
    /// Bridge program interaction subcommand.
    #[command(subcommand)]
    Bridge(BridgeSubcommand),
    /// `program_loader` program interaction subcommand (deploy/update a program).
    #[command(subcommand)]
    ProgramLoader(ProgramLoaderSubcommand),
    /// Call any program with a message you encoded yourself.
    #[command(subcommand)]
    Program(ProgramSubcommand),
    /// Group key management (create, invite, join, derive keys).
    #[command(subcommand)]
    Group(GroupSubcommand),
    /// Pending messages sent to this wallet's accounts (list, receive).
    #[command(subcommand)]
    Pending(PendingSubcommand),
    /// Check the wallet can connect to the node and builtin local programs
    /// match the remote versions.
    CheckHealth,
    /// Command to setup config, get and set config fields.
    #[command(subcommand)]
    Config(ConfigSubcommand),
    /// Change the network the wallet points to.
    ChangeNetwork {
        /// `testnet`, `local`, or a custom sequencer URL.
        network: NetworkAlias,
    },
    /// Set the password the wallet storage is encrypted under; an empty one leaves it
    /// unencrypted.
    SetPassword,
    /// Restoring keys from a mnemonic phrase at given `depth`.
    ///
    /// !!!WARNING!!! will rewrite current storage.
    RestoreKeys {
        #[arg(short, long)]
        /// Indicates, how deep in tree accounts may be. Affects command complexity.
        depth: u32,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// Keycard hardware wallet management.
    #[cfg(keycard)]
    #[command(subcommand)]
    Keycard(keycard::KeycardSubcommand),
}

/// To execute commands, env var `LEE_WALLET_HOME_DIR` must be set into directory with config.
///
/// All account addresses must be valid 32 byte base58 strings.
///
/// All account `account_ids` must be provided as {`privacy_prefix}/{account_id`},
/// where valid options for `privacy_prefix` is `Public` and `Private`.
#[derive(Parser, Debug)]
#[clap(version, about)]
pub struct Args {
    /// Continious run flag.
    #[arg(short, long)]
    pub continuous_run: bool,
    /// Simulate the transaction a command would send and report its cost instead of sending it.
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Send a public transaction even though its simulation reverts; it still pays its fee.
    #[arg(long, global = true)]
    pub allow_revert: bool,
    /// Declare this execution gas limit on a public transaction for this command, instead of the
    /// cycles a simulation measures plus the configured margin. A proof paid by a public signer
    /// adds its verification gas on top.
    #[arg(long, global = true, value_name = "GAS")]
    pub gas_limit: Option<u64>,
    /// Cap a public transaction's fee at this amount for this command, instead of its reserve at
    /// the headroom's base fees. The sequencer rejects a cap below the reserve a dry run reports.
    #[arg(long, global = true, value_name = "AMOUNT")]
    pub max_fee: Option<u128>,
    /// Tip a transaction this amount on top of its base fees for this command, declared or paid
    /// inside the proof.
    #[arg(long, global = true, value_name = "AMOUNT", default_value_t = 0)]
    pub tip: u64,
    /// Price a transaction's fee (a public `max_fee`, a privacy-preserving reserve) at the base
    /// fees this many blocks of the steepest climb past the quote for this command, instead of
    /// the configured headroom.
    #[arg(long, global = true, value_name = "BLOCKS")]
    pub fee_headroom: Option<u64>,
    /// Pay a privacy-preserving transaction's fee from this account for this command:
    /// `Private/<id>`, an owned private account, whether or not the transaction mentions it, or
    /// `Public/<id>`, a public account the transaction already signs with.
    #[arg(long, global = true, value_name = "ACCOUNT_ID_WITH_PRIVACY")]
    pub fee_payer: Option<AccountIdWithPrivacy>,
    /// Refund a privacy-preserving transaction's fee surplus to this public account for this
    /// command, instead of the payer's blinded alias. Meant for a transaction that already
    /// credits that account publicly, such as a deshield; any other target links the transaction
    /// to it.
    #[arg(long, global = true, value_name = "ACCOUNT_ID")]
    pub refund_to: Option<lee::AccountId>,
    /// Rotate each account signing a transaction of this command, and each account a manual
    /// rotation names, to a key of this type (`wots` or `schnorr`), instead of one of its current
    /// type.
    #[arg(long, global = true, value_name = "TYPE", value_parser = parse_key_type)]
    pub next_key_type: Option<lee::signature::KeyType>,
    /// Wallet command.
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone)]
pub enum SubcommandReturnValue {
    TransactionExecuted { tx_hash: HashType },
    RegisterAccount { account_id: lee::AccountId },
    Account(lee::Account),
    Empty,
    SyncedToBlock(BlockId),
}

#[derive(Debug, Display, Clone, PartialEq, Eq, Hash)]
pub enum CliAccountMention {
    #[display("{_0}")]
    Id(AccountIdWithPrivacy),
    #[display("{_0}")]
    Label(Label),
    #[display("{_0}")]
    KeyPath(String),
}

impl CliAccountMention {
    pub fn resolve(&self, storage: &Storage) -> Result<AccountIdWithPrivacy> {
        match self {
            Self::Id(account_id) => Ok(*account_id),
            Self::Label(label) => storage
                .resolve_label(label)
                .ok_or_else(|| anyhow::anyhow!("No account found for label `{label}`")),
            Self::KeyPath(_) => Err(crate::keycard_support::unsupported()),
        }
    }

    #[must_use]
    pub fn key_path(&self) -> Option<&str> {
        match self {
            Self::KeyPath(path) => Some(path),
            Self::Id(_) | Self::Label(_) => None,
        }
    }

    /// Convert to an [`crate::AccountIdentity`] for use in a public transaction.
    ///
    /// The `sign` flag indicates whether to sign or not with the account keys.
    #[must_use]
    pub fn into_public_identity(
        self,
        account_id: lee::AccountId,
        sign: bool,
    ) -> crate::AccountIdentity {
        match self {
            Self::KeyPath(key_path) => crate::AccountIdentity::PublicKeycard {
                account_id,
                key_path,
            },
            Self::Id(_) | Self::Label(_) if sign => crate::AccountIdentity::Public(account_id),
            Self::Id(_) | Self::Label(_) => crate::AccountIdentity::PublicNoSign(account_id),
        }
    }

    // An account that signs where public, with its keycard when named by a key path.
    pub(crate) fn signer(self, storage: &Storage) -> Result<AccountIdentity> {
        match self {
            Self::KeyPath(_) => Err(crate::keycard_support::unsupported()),
            Self::Id(_) | Self::Label(_) => self.stored(storage, AccountIdentity::Public),
        }
    }

    // An account that does not sign.
    pub(crate) fn unsigned(self, storage: &Storage) -> Result<AccountIdentity> {
        match self {
            Self::KeyPath(_) => Err(crate::keycard_support::unsupported()),
            Self::Id(_) | Self::Label(_) => self.stored(storage, AccountIdentity::PublicNoSign),
        }
    }

    fn stored(
        &self,
        storage: &Storage,
        public: fn(lee::AccountId) -> AccountIdentity,
    ) -> Result<AccountIdentity> {
        Ok(match self.resolve(storage)? {
            AccountIdWithPrivacy::Public(account_id) => public(account_id),
            AccountIdWithPrivacy::Private(account_id) => AccountIdentity::PrivateOwned(account_id),
        })
    }
}

impl FromStr for CliAccountMention {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        if s.starts_with("m/") {
            return Ok(Self::KeyPath(s.to_owned()));
        }
        AccountIdWithPrivacy::from_str(s).map_or_else(
            |_| Ok(Self::Label(Label::new(s.to_owned()))),
            |account_id| Ok(Self::Id(account_id)),
        )
    }
}

impl From<Label> for CliAccountMention {
    fn from(label: Label) -> Self {
        Self::Label(label)
    }
}

impl Default for CliAccountMention {
    fn default() -> Self {
        Self::Label(Label::new(String::new()))
    }
}

pub async fn execute_subcommand<C: WalletSequencerClient>(
    wallet_core: &mut WalletCore<C>,
    command: Command,
) -> Result<SubcommandReturnValue> {
    let subcommand_ret = match command {
        Command::AuthTransfer(transfer_subcommand) => {
            transfer_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::ChainInfo(chain_subcommand) => {
            chain_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::Account(account_subcommand) => {
            account_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::CheckHealth => {
            let remote_program_ids = wallet_core
                .get_program_ids()
                .await
                .expect("Error fetching program ids");
            let Some(circuit_id) = remote_program_ids.get("privacy_preserving_circuit") else {
                panic!("Missing privacy preserving circuit ID from remote");
            };
            assert!(
                circuit_id == &lee::PRIVACY_PRESERVING_CIRCUIT_ID,
                "Local ID for privacy preserving circuit is different from remote"
            );

            println!("\u{2705}All looks good!");

            SubcommandReturnValue::Empty
        }
        Command::Bridge(bridge_subcommand) => {
            bridge_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::ProgramLoader(program_loader_subcommand) => {
            program_loader_subcommand
                .handle_subcommand(wallet_core)
                .await?
        }
        Command::Program(program_subcommand) => {
            program_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::Group(group_subcommand) => group_subcommand.handle_subcommand(wallet_core).await?,
        Command::Pending(pending_subcommand) => {
            pending_subcommand.handle_subcommand(wallet_core).await?
        }
        #[cfg(keycard)]
        Command::Keycard(keycard_subcommand) => {
            keycard_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::Config(config_subcommand) => {
            config_subcommand.handle_subcommand(wallet_core).await?
        }
        Command::ChangeNetwork { network } => {
            let sequencer_addr: url::Url = network.try_into().context("Invalid sequencer URL")?;

            let mut config = wallet_core.config().clone();
            config.sequencer = SequencerConnectionData {
                sequencer_addr,
                basic_auth: None,
            };

            wallet_core.set_config(config);
            wallet_core.store_config_changes().await?;

            SubcommandReturnValue::Empty
        }
        Command::SetPassword => {
            let password = crate::utils::prompt_new_password()?;
            wallet_core.set_password(&password)?;

            SubcommandReturnValue::Empty
        }
        Command::RestoreKeys { depth, yes } => {
            execute_restore_keys(wallet_core, depth, yes).await?;

            SubcommandReturnValue::Empty
        }
    };

    Ok(subcommand_ret)
}

pub async fn execute_continuous_run<C: WalletSequencerClient>(
    wallet_core: &mut WalletCore<C>,
) -> Result<()> {
    loop {
        wallet_core.sync_to_latest_block().await?;
        tokio::time::sleep(wallet_core.config().seq_poll_timeout).await;
    }
}

async fn execute_restore_keys<C: WalletSequencerClient>(
    wallet_core: &mut WalletCore<C>,
    depth: u32,
    yes: bool,
) -> Result<()> {
    if !yes {
        let blocks = wallet_core.get_last_block_id().await?;
        let question = format!(
            "Restoring overwrites this wallet and scans {blocks} blocks, which may take a while. \
             Continue?"
        );
        if !confirm(&question)? {
            anyhow::bail!("Restore cancelled");
        }
    }

    let mnemonic = read_mnemonic_from_stdin()?;
    wallet_core.restore_storage(&mnemonic);
    wallet_core.restore_keys(depth).await
}

fn parse_key_type(name: &str) -> Result<lee::signature::KeyType> {
    match name.to_lowercase().as_str() {
        "wots" => Ok(lee::signature::KeyType::Wots),
        "schnorr" => Ok(lee::signature::KeyType::Schnorr),
        _ => anyhow::bail!("Unknown key type {name}, expected wots or schnorr"),
    }
}

/// Asks on stderr; true without a terminal, so scripts never block.
pub fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(true);
    }

    eprint!("{question} [y/N]: ");
    std::io::stderr().flush()?;

    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;

    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Parse a keys file exported by `wallet account show-keys`.
///
/// The file format is three lines:
/// - Line 1: npk as hex (64 chars, 32 bytes).
/// - Line 2: vpk as hex (2368 chars, 1184 bytes).
/// - Line 3: initial key as hex (66 chars, 33 bytes).
///
/// Returns `(npk, vpk, initial_key)`.
pub fn read_keys_file(
    path: &str,
) -> Result<(NullifierPublicKey, ViewingPublicKey, SigningKeyState)> {
    let content = std::fs::read_to_string(path).with_context(|| {
        format!("wallet::cli::read_keys_file: failed to read keys file: {path}")
    })?;
    let mut lines = content.lines().filter(|l| !l.trim().is_empty());
    let npk_hex = lines.next().ok_or_else(|| {
        anyhow::anyhow!("wallet::cli::read_keys_file: keys file is missing npk (line 1)")
    })?;
    let vpk_hex = lines.next().ok_or_else(|| {
        anyhow::anyhow!("wallet::cli::read_keys_file: keys file is missing vpk (line 2)")
    })?;
    let initial_key_hex = lines.next().ok_or_else(|| {
        anyhow::anyhow!("wallet::cli::read_keys_file: keys file is missing initial key (line 3)")
    })?;
    let (npk, vpk) = decode_npk_vpk(npk_hex.trim(), vpk_hex.trim())?;
    let initial_key = SigningKeyState::from_str(initial_key_hex.trim())
        .map_err(|err| anyhow::anyhow!("initial key must be a hex key state: {err}"))?;
    Ok((npk, vpk, initial_key))
}

// The destination a command names: an account, a private account's npk, vpk and initial key or a
// keys file holding them, or the initial key alone of a public account not used yet.
pub(crate) fn destination(
    storage: &Storage,
    account: Option<CliAccountMention>,
    npk: Option<String>,
    vpk: Option<String>,
    keys_file: Option<String>,
    initial_key: Option<SigningKeyState>,
) -> Result<AccountIdentity> {
    let (npk, vpk, initial_key) = match (account, npk, vpk, keys_file, initial_key) {
        (None, None, None, None, Some(initial_key)) => {
            return AccountIdentity::public_foreign(initial_key)
                .context("The recipient's key is not an initial key: it names no account");
        }
        (Some(account), None, None, None, None) => return account.unsigned(storage),
        (None, Some(npk), Some(vpk), None, Some(initial_key)) => {
            let (npk, vpk) = decode_npk_vpk(&npk, &vpk)?;
            (npk, vpk, initial_key)
        }
        (None, None, None, Some(path), None) => read_keys_file(&path)?,
        (None, None, None, None, None) => {
            anyhow::bail!("Provide either account account_id of receiver or their public keys")
        }
        (_, Some(_), None, _, _)
        | (_, None, Some(_), _, _)
        | (None, Some(_), Some(_), None, None) => {
            anyhow::bail!("List of public keys is uncomplete")
        }
        (Some(_), _, _, _, _) | (None, _, _, Some(_), _) => anyhow::bail!(
            "Provide only one variant: either account account_id of receiver or their public keys"
        ),
    };
    Ok(AccountIdentity::PrivateForeign {
        npk,
        vpk,
        kind: PrivateAccountKind::Regular { initial_key },
    })
}

pub(crate) fn decode_npk_vpk(
    npk_hex: &str,
    vpk_hex: &str,
) -> Result<(NullifierPublicKey, ViewingPublicKey)> {
    let npk_bytes: [u8; 32] = hex::decode(npk_hex)
        .context("npk must be valid hex")?
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("npk must be exactly 32 bytes, got {}", v.len()))?;

    let vpk = ViewingPublicKey::from_bytes(&hex::decode(vpk_hex).context("vpk must be valid hex")?)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok((NullifierPublicKey(npk_bytes), vpk))
}

pub fn read_mnemonic_from_stdin() -> Result<Mnemonic> {
    let mut phrase = String::new();

    print!("Input recovery phrase: ");
    std::io::stdout().flush()?;
    std::io::stdin().read_line(&mut phrase)?;

    Mnemonic::from_str(phrase.trim()).context("Invalid mnemonic phrase")
}

#[cfg(test)]
mod tests {
    use lee::signature::KeyType;
    use lee_core::{encryption::MlKem768EncapsulationKey, signing_key::TEST_INITIAL_KEY};

    use super::*;

    #[test]
    fn next_key_type_names_either_scheme_in_any_case() {
        assert_eq!(parse_key_type("wots").unwrap(), KeyType::Wots);
        assert_eq!(parse_key_type("Schnorr").unwrap(), KeyType::Schnorr);
        assert_eq!(
            parse_key_type("ed25519").unwrap_err().to_string(),
            "Unknown key type ed25519, expected wots or schnorr"
        );
    }

    #[test]
    fn read_keys_file_roundtrip() {
        let npk = [0xab_u8; 32];
        let vpk = MlKem768EncapsulationKey::from_seed(&[42; 32], &[43; 32]).to_bytes();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.keys");

        // Simulate what `wallet account show-keys` writes.
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n{TEST_INITIAL_KEY}\n",
                hex::encode(npk),
                hex::encode(vpk.clone())
            ),
        )
        .unwrap();

        let (parsed_npk, parsed_vpk, parsed_initial_key) =
            read_keys_file(path.to_str().unwrap()).unwrap();

        assert_eq!(
            parsed_npk.0, npk,
            "npk must round-trip through the keys file"
        );
        assert_eq!(
            parsed_vpk.to_bytes(),
            vpk,
            "vpk must round-trip through the keys file"
        );
        assert_eq!(parsed_initial_key, TEST_INITIAL_KEY);
    }

    #[test]
    fn read_keys_file_missing_initial_key_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("two_lines.keys");
        let vpk = MlKem768EncapsulationKey::from_seed(&[42; 32], &[43; 32]).to_bytes();
        std::fs::write(
            &path,
            format!("{}\n{}\n", hex::encode([0xab_u8; 32]), hex::encode(vpk)),
        )
        .unwrap();

        let result = read_keys_file(path.to_str().unwrap());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("missing initial key")
        );
    }

    #[test]
    fn read_keys_file_missing_vpk_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incomplete.keys");
        std::fs::write(&path, format!("{}\n", hex::encode([0xab_u8; 32]))).unwrap();

        let result = read_keys_file(path.to_str().unwrap());
        assert!(result.is_err(), "missing vpk line must return an error");
        assert!(
            result.unwrap_err().to_string().contains("missing vpk"),
            "error must mention missing vpk"
        );
    }

    #[test]
    fn read_keys_file_invalid_hex_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("badhex.keys");
        std::fs::write(&path, "not-hex\nalso-not-hex\nnor-this\n").unwrap();

        let result = read_keys_file(path.to_str().unwrap());
        assert!(result.is_err(), "invalid hex must return an error");
    }

    #[test]
    fn read_keys_file_ignores_blank_lines() {
        let npk = [0x11_u8; 32];
        let vpk = [0x22_u8; 1184];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blanks.keys");

        // Extra blank lines around the data should be tolerated.
        std::fs::write(
            &path,
            format!(
                "\n{}\n\n{}\n\n{TEST_INITIAL_KEY}\n\n",
                hex::encode(npk),
                hex::encode(vpk)
            ),
        )
        .unwrap();

        let (parsed_npk, parsed_vpk, _) = read_keys_file(path.to_str().unwrap()).unwrap();
        assert_eq!(parsed_npk.0, npk);
        assert_eq!(parsed_vpk.to_bytes(), vpk);
    }

    #[test]
    fn a_destination_is_one_account_one_set_of_keys_or_one_public_key() {
        let (storage, _) = Storage::new();
        let npk = NullifierPublicKey([1; 32]);
        let vpk = ViewingPublicKey::from_seed(&[2; 32], &[3; 32]);
        let (npk_hex, vpk_hex) = (hex::encode(npk.0), hex::encode(vpk.to_bytes()));
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("recipient.keys");
        std::fs::write(
            &keys_path,
            format!("{npk_hex}\n{vpk_hex}\n{TEST_INITIAL_KEY}\n"),
        )
        .unwrap();
        let keys_file = keys_path.to_str().unwrap().to_owned();
        let account_id = lee::AccountId::new([4; 32]);
        let initial_key =
            lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([5; 32]));
        let mention = |prefix: &str| {
            Some(CliAccountMention::from_str(&format!("{prefix}/{account_id}")).unwrap())
        };
        let foreign = AccountIdentity::PrivateForeign {
            npk,
            vpk,
            kind: PrivateAccountKind::Regular {
                initial_key: TEST_INITIAL_KEY,
            },
        };

        for (account, npk, vpk, keys, key, expected) in [
            (
                None,
                Some(&npk_hex),
                Some(&vpk_hex),
                None,
                Some(TEST_INITIAL_KEY),
                foreign.clone(),
            ),
            (None, None, None, Some(&keys_file), None, foreign),
            (
                None,
                None,
                None,
                None,
                Some(initial_key),
                AccountIdentity::public_foreign(initial_key).unwrap(),
            ),
            (
                mention("Public"),
                None,
                None,
                None,
                None,
                AccountIdentity::PublicNoSign(account_id),
            ),
            (
                mention("Private"),
                None,
                None,
                None,
                None,
                AccountIdentity::PrivateOwned(account_id),
            ),
        ] {
            let named = destination(
                &storage,
                account,
                npk.cloned(),
                vpk.cloned(),
                keys.cloned(),
                key,
            );
            assert_eq!(named.unwrap(), expected);
        }

        // Missing, incomplete or competing material names no destination.
        for (account, npk, vpk, keys, key) in [
            (None, None, None, None, None),
            (None, Some(&npk_hex), None, None, Some(TEST_INITIAL_KEY)),
            (None, Some(&npk_hex), Some(&vpk_hex), None, None),
            (None, None, None, Some(&keys_file), Some(TEST_INITIAL_KEY)),
            (
                mention("Public"),
                Some(&npk_hex),
                Some(&vpk_hex),
                None,
                Some(TEST_INITIAL_KEY),
            ),
            (mention("Public"), None, None, Some(&keys_file), None),
            (mention("Public"), None, None, None, Some(initial_key)),
        ] {
            assert!(
                destination(
                    &storage,
                    account,
                    npk.cloned(),
                    vpk.cloned(),
                    keys.cloned(),
                    key
                )
                .is_err()
            );
        }
    }
}
