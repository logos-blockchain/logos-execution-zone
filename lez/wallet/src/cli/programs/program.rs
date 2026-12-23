use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use clap::Subcommand;
use lee::AccountId;
use lee_core::{program::PdaSeed, signing_key::SigningKeyState};

use crate::{
    AccountIdentity, AccountMention, WalletCore, WalletSequencerClient,
    account::AccountIdWithPrivacy,
    cli::{CliAccountMention, SubcommandReturnValue, WalletSubcommand},
    storage::Storage,
};

/// Represents CLI subcommand for calling any program.
#[derive(Subcommand, Debug, Clone)]
pub enum ProgramSubcommand {
    /// Send one public transaction to any program, its message already Borsh-encoded.
    ///
    /// Nothing is inferred: the root actor and every other actor the call touches are named, and
    /// so is which of them the signatures authorize. An actor is `<account>[@program][:sign]`,
    /// `pda:[<owner>/]<seed>[@program]` for a public PDA (admitted by its seed), or
    /// `ik:<hex>[@program]` for an account known by its initial key (admitted by it). `@program`
    /// selects that program's state of the account and defaults to `--program`, as does a PDA's
    /// owner. An account is base58, `Public/<id>`, a label, or a keycard key path; a program or
    /// owner is base58, `Public/<id>`, or a label; a seed is 0x hex or base58.
    Call {
        /// The program the message is for, unless an actor says otherwise.
        #[arg(long)]
        program: String,
        /// The message, Borsh-encoded, as hex.
        #[arg(long)]
        message_hex: String,
        /// The root actor: the message goes to it.
        #[arg(long)]
        to: CliActor,
        /// Another actor to declare. Repeatable.
        #[arg(long)]
        actor: Vec<CliActor>,
        /// A funded account to pay the fee. It signs, but authorizes only actors marked `:sign`.
        /// If omitted, the wallet selects a payer from the transaction's signing accounts.
        #[arg(long)]
        payer: Option<PublicMention>,
    },
}

impl WalletSubcommand for ProgramSubcommand {
    async fn handle_subcommand<C: WalletSequencerClient>(
        self,
        wallet_core: &mut WalletCore<C>,
    ) -> Result<SubcommandReturnValue> {
        match self {
            Self::Call {
                program,
                message_hex,
                to,
                actor,
                payer,
            } => {
                let storage = wallet_core.storage();
                let program = public_id(&program, storage)?;
                let payer = payer
                    .map(|payer| match payer.0.resolve(storage)? {
                        AccountIdWithPrivacy::Public(account_id) => Ok(account_id),
                        AccountIdWithPrivacy::Private(_) => bail!("the payer must be public"),
                    })
                    .transpose()?;
                let message = hex::decode(message_hex.trim_start_matches("0x"))
                    .context("--message-hex isn't hex")?;
                let mentions = std::iter::once(to)
                    .chain(actor)
                    .map(|actor| actor.mention(program, payer, storage))
                    .collect::<Result<Vec<_>>>()?;

                let tx_hash = wallet_core
                    .send_pub_tx_paid_by(mentions, 0, message, payer)
                    .await?;
                wallet_core.finish_transaction(tx_hash).await
            }
        }
    }
}

/// An actor of a call: an account, and the program whose state of it is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliActor {
    pub account: CliActorAccount,
    /// `@program`; the call's `--program` when absent.
    pub program: Option<String>,
    /// `:sign`: the account signs and authorizes this actor.
    pub sign: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliActorAccount {
    Mention(CliAccountMention),
    /// `pda:[<owner>/]<seed>`; the owner is the call's `--program` when absent.
    Pda {
        owner: Option<String>,
        seed: PdaSeed,
    },
    /// `ik:<hex>`: a public account by its initial key (key type byte, then key commitment).
    Key(SigningKeyState),
}

impl FromStr for CliActor {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        let (text, sign) = text
            .strip_suffix(":sign")
            .map_or((text, false), |text| (text, true));
        let (account, program) = match text.rsplit_once('@') {
            Some((account, program)) => (account, Some(program.to_owned())),
            None => (text, None),
        };
        let account = if let Some(pda) = account.strip_prefix("pda:") {
            // The owner may itself be `Public/<id>`: the seed is after the last `/`.
            let (owner, seed) = match pda.rsplit_once('/') {
                Some((owner, seed)) => (Some(owner.to_owned()), seed),
                None => (None, pda),
            };
            CliActorAccount::Pda {
                owner,
                seed: parse_seed(seed)?,
            }
        } else if let Some(key) = account.strip_prefix("ik:") {
            CliActorAccount::Key(
                key.parse()
                    .with_context(|| format!("{key:?} isn't an initial key (66 hex digits)"))?,
            )
        } else {
            let Ok(PublicMention(mention)) = account.parse();
            CliActorAccount::Mention(mention)
        };
        Ok(Self {
            account,
            program,
            sign,
        })
    }
}

impl CliActor {
    // The payer signs wherever it's declared, but authorizes only actors marked `:sign`; its
    // signature authorizes the fee.
    fn mention(
        self,
        program: AccountId,
        payer: Option<AccountId>,
        storage: &Storage,
    ) -> Result<AccountMention> {
        let actor_program = match &self.program {
            Some(text) => public_id(text, storage)?,
            None => program,
        };
        let identity = match self.account {
            CliActorAccount::Mention(mention) if mention.key_path().is_some() => {
                if self.sign {
                    mention.signer(storage)?
                } else {
                    mention.unsigned(storage)?
                }
            }
            CliActorAccount::Mention(mention) => match mention.resolve(storage)? {
                AccountIdWithPrivacy::Public(account_id)
                    if self.sign || payer == Some(account_id) =>
                {
                    AccountIdentity::Public(account_id)
                }
                AccountIdWithPrivacy::Public(account_id) => {
                    AccountIdentity::PublicNoSign(account_id)
                }
                AccountIdWithPrivacy::Private(_) => {
                    bail!("{mention} is private: a call is a public transaction")
                }
            },
            CliActorAccount::Pda { owner, seed } => {
                ensure!(!self.sign, "a PDA has no key to sign with");
                AccountIdentity::PublicPda {
                    program: match owner {
                        Some(owner) => public_id(&owner, storage)?,
                        None => program,
                    },
                    seed,
                }
            }
            CliActorAccount::Key(initial_key) => {
                lee::signature::KeyType::try_from(initial_key.key_type)
                    .context("an account cannot start on a key of this type")?;
                let account_id = AccountId::for_initial_key(&initial_key);
                if self.sign || payer == Some(account_id) {
                    AccountIdentity::Public(account_id)
                } else {
                    AccountIdentity::PublicForeign {
                        account_id,
                        initial_key,
                    }
                }
            }
        };
        let mention = identity.select_program_actor_state(actor_program);
        Ok(if self.sign {
            mention
        } else {
            mention.without_authorization()
        })
    }
}

/// An account named by base58, `Public/<id>`, `Private/<id>`, a label, or a keycard key path.
///
/// A call is a public transaction, so bare base58 is a public account id; anything else that
/// isn't an id or a key path is a label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicMention(CliAccountMention);

impl FromStr for PublicMention {
    type Err = std::convert::Infallible;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        Ok(Self(AccountId::from_str(text).map_or_else(
            |_| {
                let Ok(mention) = CliAccountMention::from_str(text);
                mention
            },
            |account_id| CliAccountMention::Id(AccountIdWithPrivacy::Public(account_id)),
        )))
    }
}

/// A public account named by base58, `Public/<id>`, or a label.
fn public_id(text: &str, storage: &Storage) -> Result<AccountId> {
    let Ok(PublicMention(mention)) = text.parse();
    ensure!(
        mention.key_path().is_none(),
        "{text} is a key path: name a program or owner by its id or a label"
    );
    match mention
        .resolve(storage)
        .with_context(|| format!("{text} isn't an account id (base58 or Public/<id>) or a label"))?
    {
        AccountIdWithPrivacy::Public(account_id) => Ok(account_id),
        AccountIdWithPrivacy::Private(_) => bail!("{text} is private, not a public account"),
    }
}

/// 0x and 64 hex digits, or base58.
fn parse_seed(text: &str) -> Result<PdaSeed> {
    let mut bytes = [0_u8; 32];
    if let Some(hex) = text.strip_prefix("0x") {
        hex::decode_to_slice(hex, &mut bytes)
            .with_context(|| format!("{text:?} isn't a seed: 0x and 64 hex digits"))?;
    } else {
        bytes = *AccountId::from_str(text)
            .with_context(|| format!("{text:?} isn't a seed: 0x hex or base58"))?
            .value();
    }
    Ok(PdaSeed::new(bytes))
}

#[cfg(test)]
mod tests {
    use lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID;

    use super::*;

    const ID: &str = "6iArKUXxhUJqS7kCaPNhwMWt3ro71PDyBj7jwAyE2VQV";

    #[test]
    fn parses_accounts_with_program_and_sign() {
        let actor: CliActor = format!("Public/{ID}@{ID}:sign").parse().unwrap();
        assert!(actor.sign);
        assert_eq!(actor.program.as_deref(), Some(ID));
        assert!(matches!(
            actor.account,
            CliActorAccount::Mention(CliAccountMention::Id(AccountIdWithPrivacy::Public(_)))
        ));

        let actor: CliActor = format!("{ID}:sign").parse().unwrap();
        assert!(actor.sign);
        assert_eq!(
            actor.account,
            CliActorAccount::Mention(CliAccountMention::Id(AccountIdWithPrivacy::Public(
                AccountId::from_str(ID).unwrap()
            )))
        );

        let actor: CliActor = "alice".parse().unwrap();
        assert!(!actor.sign);
        assert_eq!(actor.program, None);
        assert!(matches!(
            actor.account,
            CliActorAccount::Mention(CliAccountMention::Label(_))
        ));
    }

    #[test]
    fn the_payer_authorizes_only_its_signed_actors() {
        let (storage, _) = Storage::new();
        let payer = AccountId::from_str(ID).unwrap();
        let program = AccountId::new([5; 32]);
        let mention = |text: String| {
            text.parse::<CliActor>()
                .unwrap()
                .mention(program, Some(payer), &storage)
                .unwrap()
        };

        let unsigned = mention(ID.to_owned());
        assert!(matches!(unsigned.identity, AccountIdentity::Public(id) if id == payer));
        assert!(!unsigned.authorizes);
        assert!(!mention(format!("{ID}@{NATIVE_TOKEN_PROGRAM_ID}")).authorizes);
        assert!(mention(format!("{ID}@{NATIVE_TOKEN_PROGRAM_ID}:sign")).authorizes);
        assert!(mention(format!("{ID}:sign")).authorizes);
    }

    #[test]
    fn parses_pdas() {
        let seed = format!("0x{}", "01".repeat(32));
        let actor: CliActor = format!("pda:Public/{ID}/{seed}").parse().unwrap();
        assert_eq!(
            actor.account,
            CliActorAccount::Pda {
                owner: Some(format!("Public/{ID}")),
                seed: PdaSeed::new([1; 32]),
            }
        );

        let actor: CliActor = format!("pda:{ID}@{ID}").parse().unwrap();
        assert_eq!(
            actor.account,
            CliActorAccount::Pda {
                owner: None,
                seed: PdaSeed::new(*AccountId::from_str(ID).unwrap().value()),
            }
        );
        assert_eq!(actor.program.as_deref(), Some(ID));

        assert!("pda:0x01".parse::<CliActor>().is_err());
    }

    #[test]
    fn parses_initial_keys() {
        let key = lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([1; 32]));
        let actor: CliActor = format!("ik:{key}").parse().unwrap();
        assert_eq!(actor.account, CliActorAccount::Key(key));
        assert!("ik:00".parse::<CliActor>().is_err());
    }
}
