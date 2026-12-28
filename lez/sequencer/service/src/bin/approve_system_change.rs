//! Signs a committee member's approval of a `system_upgrader` change, offline.
//!
//! Reads `<home>/channel_signing_key` (the node's sequencer key) and the zone's channel id from the
//! given sequencer config, takes the zone's genesis salt from `--salt`, else the config's genesis,
//! else `<home>/genesis_salt`, and prints the signed approval as hex-encoded borsh, ready to submit
//! to the nodes, and the proposal's hash on stderr, for committee members to compare. Never touches
//! the network, and never creates a key.
//!
//! A `Schedule` must land before its activation height, so its height must lead the chain's tip
//! (`--tip`) by at least `--min-lead` blocks; one that misses it must be signed again at a new
//! height. An approval of a `Schedule` or `Cancel` is useless from that height on, so
//! `--valid-until` defaults to the block before it.

use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail, ensure};
use clap::{Parser, Subcommand};
use lee::{AccountId, ProgramId};
use lee_core::BlockId;
use system_upgrader_core::{
    Approval, MIN_UPGRADE_DELAY, Proposal, SequencerKey, SignedApproval, SystemProgramName,
};

/// Several producer rotations and a reorg's worth of blocks, for a `Schedule` to land in.
const DEFAULT_MIN_LEAD: BlockId = 100;

#[derive(Debug, Parser)]
#[clap(version)]
struct Args {
    #[clap(name = "config")]
    config_path: PathBuf,
    /// Override the config's home directory, matching the sequencer's --home.
    #[clap(long)]
    home: Option<PathBuf>,
    /// The chain's current height.
    #[clap(long)]
    tip: BlockId,
    /// The last block at which the approval may be used. Defaults to the last block the change
    /// can land in; required for `install`.
    #[clap(long)]
    valid_until: Option<BlockId>,
    /// The fewest blocks a `Schedule` has to land in, on top of `MIN_UPGRADE_DELAY`.
    #[clap(long, default_value_t = DEFAULT_MIN_LEAD)]
    min_lead: BlockId,
    /// The zone's genesis salt as 64 hex digits, as the `sequencer_stake` config records it.
    /// Defaults to the config's `genesis.salt`, else `<home>/genesis_salt`, which only the node
    /// that created the channel has.
    #[clap(long, value_parser = parse_salt)]
    salt: Option<[u8; 32]>,
    #[clap(subcommand)]
    proposal: ProposalArgs,
}

#[derive(Debug, Subcommand)]
enum ProposalArgs {
    /// Switch `name` to the segment chain at `first_segment`, at block `activation_height`.
    Schedule {
        #[clap(long, value_parser = parse_name)]
        name: SystemProgramName,
        #[clap(long)]
        first_segment: AccountId,
        /// The chain's image ID, from a reproducible build, as 64 hex digits.
        #[clap(long, value_parser = parse_image_id)]
        image_id: ProgramId,
        /// Freeze the program once the upgrade applies.
        #[clap(long)]
        immutable: bool,
        #[clap(long)]
        activation_height: BlockId,
    },
    /// Withdraw `name`'s pending upgrade, if it is exactly this one. Approvals are checked when the
    /// change lands, so a cancel needs the current committee's signatures.
    Cancel {
        #[clap(long, value_parser = parse_name)]
        name: SystemProgramName,
        #[clap(long)]
        first_segment: AccountId,
        #[clap(long)]
        activation_height: BlockId,
    },
    /// Deploy a new system program `name` from the segment chain at `first_segment`.
    Install {
        #[clap(long, value_parser = parse_name)]
        name: SystemProgramName,
        #[clap(long)]
        first_segment: AccountId,
        /// The chain's image ID, from a reproducible build, as 64 hex digits.
        #[clap(long, value_parser = parse_image_id)]
        image_id: ProgramId,
        /// Install the program frozen.
        #[clap(long)]
        immutable: bool,
    },
}

impl From<ProposalArgs> for Proposal {
    fn from(args: ProposalArgs) -> Self {
        match args {
            ProposalArgs::Schedule {
                name,
                first_segment,
                image_id,
                immutable,
                activation_height,
            } => Self::Schedule {
                name,
                first_segment,
                image_id,
                immutable,
                activation_height,
            },
            ProposalArgs::Cancel {
                name,
                first_segment,
                activation_height,
            } => Self::Cancel {
                name,
                first_segment,
                activation_height,
            },
            ProposalArgs::Install {
                name,
                first_segment,
                image_id,
                immutable,
            } => Self::Install {
                name,
                first_segment,
                image_id,
                immutable,
            },
        }
    }
}

fn parse_name(name: &str) -> Result<SystemProgramName> {
    ensure!(
        !name.is_empty() && name.len() <= 32,
        "a system program name is 1 to 32 bytes"
    );
    Ok(SystemProgramName::new(name.as_bytes()))
}

/// An image ID as RISC Zero prints a digest: 32 bytes in hex, each word little-endian.
fn parse_image_id(hex: &str) -> Result<ProgramId> {
    let bytes: [u8; 32] = hex::decode(hex)?
        .try_into()
        .map_err(|_bytes| anyhow!("an image ID is 32 bytes"))?;
    let mut image_id = ProgramId::default();
    for (word, chunk) in image_id.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    Ok(image_id)
}

fn parse_salt(hex: &str) -> Result<[u8; 32]> {
    hex::decode(hex)?
        .try_into()
        .map_err(|_bytes| anyhow!("a salt is 32 bytes"))
}

/// The salt to sign with: `--salt`, else the config's, else the one the creating node drew into
/// its home.
fn genesis_salt(
    flag: Option<[u8; 32]>,
    genesis: Option<&sequencer_core::config::GenesisConfig>,
    home: &Path,
) -> Result<[u8; 32]> {
    match (flag, genesis) {
        (Some(salt), _) => Ok(salt),
        (None, Some(genesis)) => genesis.salt.map_or_else(|| read_genesis_salt(home), Ok),
        (None, None) => bail!("the config has no genesis, so --salt is required"),
    }
}

fn read_genesis_salt(home: &Path) -> Result<[u8; 32]> {
    let path = home.join(sequencer_core::GENESIS_SALT_FILE);
    std::fs::read(&path)
        .map_err(|err| {
            anyhow!(
                "no salt in the config and none at {}, so --salt is required: {err}",
                path.display()
            )
        })?
        .try_into()
        .map_err(|_bytes| anyhow!("{} does not hold a 32-byte salt", path.display()))
}

/// The `valid_until` to sign, refusing one that is useless or a `Schedule` that can't land in
/// time.
fn valid_until(
    proposal: &Proposal,
    tip: BlockId,
    valid_until: Option<BlockId>,
    min_lead: BlockId,
) -> Result<BlockId> {
    let activation_height = match proposal {
        Proposal::Schedule {
            activation_height, ..
        } => {
            let lead = min_lead.saturating_add(MIN_UPGRADE_DELAY);
            ensure!(
                *activation_height >= tip.saturating_add(lead),
                "activation height {activation_height} leads the tip {tip} by less than {lead} \
                 blocks"
            );
            Some(*activation_height)
        }
        Proposal::Cancel {
            activation_height, ..
        } => Some(*activation_height),
        Proposal::Install { .. } => None,
    };
    let valid_until = match (valid_until, activation_height) {
        (Some(valid_until), _) => valid_until,
        (None, Some(_)) => proposal
            .landing_deadline()
            .expect("a change with an activation height has a deadline")
            .saturating_sub(1),
        (None, None) => return Err(anyhow!("an install needs --valid-until")),
    };
    if let Some(deadline) = proposal.landing_deadline() {
        ensure!(
            valid_until < deadline,
            "valid_until {valid_until} isn't before block {deadline}, past which the change \
             can't land"
        );
    }
    ensure!(
        valid_until > tip,
        "valid_until {valid_until} has passed at the tip {tip}"
    );
    Ok(valid_until)
}

#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the signed approval on stdout is this binary's output, the proposal hash on stderr \
              is for its operator"
)]
fn main() -> Result<()> {
    let Args {
        config_path,
        home,
        tip,
        valid_until: requested,
        min_lead,
        salt,
        proposal,
    } = Args::parse();

    let proposal = Proposal::from(proposal);
    let valid_until = valid_until(&proposal, tip, requested, min_lead)?;

    let config = sequencer_service::SequencerConfig::from_path(&config_path)?;
    let home = home.unwrap_or(config.home);
    let key =
        sequencer_core::load_signing_key(&home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE))?;
    let channel_id: [u8; 32] = config.bedrock_config.channel_id.into();
    let salt = genesis_salt(salt, config.genesis.as_ref(), &home)?;

    let message = system_upgrader_core::approval_message(channel_id, salt, &proposal, valid_until);
    let signed = SignedApproval {
        proposal,
        approval: Approval {
            signer: SequencerKey::new(key.public_key().to_bytes())
                .ok_or_else(|| anyhow!("the signing key is not a valid sequencer key"))?,
            valid_until,
            signature: key.sign_payload(&message).to_bytes().to_vec(),
        },
    };
    eprintln!("proposal {}", hex::encode(signed.proposal.hash()));
    println!("{}", hex::encode(borsh::to_vec(&signed)?));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis(salt: Option<[u8; 32]>) -> sequencer_core::config::GenesisConfig {
        sequencer_core::config::GenesisConfig {
            channel_params: sequencer_core::config::default_channel_params(),
            salt,
            actions: Vec::new(),
        }
    }

    #[test]
    fn the_salt_is_the_flag_then_the_config_then_the_home_file() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join(sequencer_core::GENESIS_SALT_FILE), [3; 32]).unwrap();
        let unsalted = genesis(None);
        let salted = genesis(Some([2; 32]));

        assert_eq!(
            genesis_salt(Some([1; 32]), Some(&salted), home.path()).unwrap(),
            [1; 32]
        );
        assert_eq!(
            genesis_salt(None, Some(&salted), home.path()).unwrap(),
            [2; 32]
        );
        assert_eq!(
            genesis_salt(None, Some(&unsalted), home.path()).unwrap(),
            [3; 32]
        );
        assert!(
            genesis_salt(None, None, home.path()).is_err(),
            "a joiner's config has no genesis, so a home file is not trusted"
        );
    }

    #[test]
    fn a_missing_or_short_salt_file_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let unsalted = genesis(None);
        assert!(genesis_salt(None, Some(&unsalted), home.path()).is_err());

        std::fs::write(home.path().join(sequencer_core::GENESIS_SALT_FILE), [3; 31]).unwrap();
        assert!(genesis_salt(None, Some(&unsalted), home.path()).is_err());
    }

    fn schedule(activation_height: BlockId) -> Proposal {
        Proposal::Schedule {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([1; 32]),
            image_id: [2; 8],
            immutable: false,
            activation_height,
        }
    }

    fn cancel(activation_height: BlockId) -> Proposal {
        Proposal::Cancel {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([1; 32]),
            activation_height,
        }
    }

    #[test]
    fn an_approval_defaults_to_the_last_block_its_change_can_land_in() {
        assert_eq!(valid_until(&schedule(300), 100, None, 100).unwrap(), 199);
        assert_eq!(valid_until(&cancel(200), 190, None, 100).unwrap(), 199);
    }

    #[test]
    fn a_schedule_without_enough_lead_is_refused() {
        assert!(valid_until(&schedule(299), 100, None, 100).is_err());
        assert!(valid_until(&schedule(300), 100, None, 100).is_ok());
    }

    #[test]
    fn a_cancel_needs_no_lead() {
        assert_eq!(valid_until(&cancel(200), 198, None, 100).unwrap(), 199);
    }

    #[test]
    fn a_useless_valid_until_is_refused() {
        assert!(
            valid_until(&schedule(300), 100, Some(200), 100).is_err(),
            "at the deadline"
        );
        assert!(valid_until(&cancel(200), 199, None, 100).is_err(), "passed");
        let install = Proposal::Install {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([1; 32]),
            image_id: [2; 8],
            immutable: false,
        };
        assert!(valid_until(&install, 100, None, 100).is_err(), "none");
        assert_eq!(valid_until(&install, 100, Some(120), 100).unwrap(), 120);
    }

    #[test]
    fn an_image_id_parses_as_risc_zero_prints_it() {
        let image_id: ProgramId = [1, 2, 3, 4, 5, 6, 7, 0xdead_beef];
        let bytes: Vec<u8> = image_id
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(parse_image_id(&hex::encode(&bytes)).unwrap(), image_id);
        assert!(parse_image_id(&hex::encode(&bytes[1..])).is_err());
    }
}
