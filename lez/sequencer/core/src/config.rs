use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZero,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};
pub use bridge_core::DepositRecipient;
use common::config::BasicAuth;
use humantime_serde;
use logos_blockchain_zone_sdk::{
    core::mantle::ops::channel::ChannelId, key_management_system_service::keys::ZkPublicKey,
};
pub use sequencer_genesis::GenesisAction;
use sequencer_genesis::GenesisSpec;
pub use sequencer_stake_core::ChannelParams;
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use url::Url;

/// Bytes reserved out of `max_block_size` for the block header plus the forced
/// fee and clock tail transactions; RPC and gossip cap a single transaction at
/// `max_block_size - BLOCK_OVERHEAD`.
pub const BLOCK_OVERHEAD: u64 = 2_048;

/// The largest usable `max_block_size`, 7/8 of 2 MiB.
///
/// An L2 block is published to Bedrock as a single inscription, which an era
/// caps at its `max_op_data_size`. Bedrock sets its limits per era, so this is
/// the smallest one in the era schedule of the `logos-blockchain-node` default
/// deployment.
pub const MAX_PUBLISHABLE_BLOCK_SIZE: u64 = 0x001C_0000;

const _: () = assert!(
    sequencer_stake_core::MAX_MAX_BLOCK_SIZE == MAX_PUBLISHABLE_BLOCK_SIZE,
    "the sequencer_stake program must bound max_block_size at Bedrock's inscription limit"
);

/// The largest Bedrock transaction, 2 MiB.
///
/// An era caps a block's transactions at its `max_transactions_size` bytes; this
/// is the smallest one in the era schedule of the `logos-blockchain-node`
/// default deployment.
pub const MAX_BEDROCK_TX_SIZE: u64 = 0x0020_0000;

/// Smallest nonzero `stale_refund_slots`, since a shorter window orphans blocks before L1 can
/// mine them.
const MIN_STALE_REFUND_SLOTS: u64 = 50;

/// Sequencer p2p gossip configuration. Absent (`None`) disables gossip
/// entirely: no sockets, no background tasks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipConfig {
    /// Multiaddr to listen on.
    #[serde(default = "default_gossip_listen_addr")]
    pub listen_addr: libp2p::Multiaddr,
    /// Peer multiaddrs to dial at startup, optionally with `/p2p/<peer_id>`.
    #[serde(default)]
    pub bootstrap_peers: Vec<libp2p::Multiaddr>,
    /// Where other nodes can reach this one, with a public IP or a forwarded port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_addr: Option<libp2p::Multiaddr>,
}

// TODO: Provide default values
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencerConfig {
    /// Home dir of sequencer storage. Holds `channel_signing_key`, and
    /// `sequencer_stake_signing_key` when this home stakes at genesis.
    ///
    /// `sequencer_service`'s `setup` and `start` always set it to the home they are given, so a
    /// config passed to them may leave it out.
    #[serde(default)]
    pub home: PathBuf,
    /// Maximum number of user transactions in a block (excludes the mandatory clock transaction).
    pub max_num_tx_in_block: usize,
    /// Mempool maximum size.
    pub mempool_max_size: usize,
    /// Most pending transactions one account may have in the mempool, across its nonces.
    #[serde(default = "default_mempool_max_per_account")]
    pub mempool_max_per_account: usize,
    /// How long a transaction may wait in the mempool, e.g. on a nonce gap that never fills.
    #[serde(default = "default_mempool_ttl", with = "humantime_serde")]
    pub mempool_ttl: Duration,
    /// How far, in percent, a transaction must raise the tip per declared gas of the pending one
    /// it evicts from a full mempool, so a dust raise cannot churn it.
    #[serde(default = "default_mempool_eviction_bump_percent")]
    pub mempool_eviction_bump_percent: u64,
    /// Interval in which blocks produced.
    #[serde(with = "humantime_serde")]
    pub block_create_timeout: Duration,
    /// Interval in which pending blocks are retried.
    #[serde(with = "humantime_serde")]
    pub retry_pending_blocks_timeout: Duration,
    /// Bedrock configuration options.
    pub bedrock_config: BedrockConfig,
    /// What creating the channel writes into genesis; only read when the channel does not exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<GenesisConfig>,
    /// Address the Prometheus metrics exporter binds to.
    #[serde(default = "default_metrics_listen_address")]
    pub metrics_listen_address: Option<SocketAddr>,
    /// Sequencer p2p gossip configuration. `None` disables gossip.
    #[serde(default)]
    pub gossip: Option<GossipConfig>,
    /// Overrides `<home>/channel_signing_key`.
    /// This is a "per-node" setting, and should not be read from a shared config.
    #[serde(skip)]
    pub channel_signing_key_file: Option<PathBuf>,
    /// Overrides `<home>/bedrock_funding_public_key`.
    /// This is a "per-node" setting, and should not be read from a shared config.
    #[serde(skip)]
    pub funding_public_key: Option<ZkPublicKey>,
    /// Without a `genesis`, waits for the channel's creator instead of failing when the channel
    /// does not exist yet.
    /// This is a "per-node" setting, and should not be read from a shared config.
    #[serde(skip)]
    pub wait_for_channel: bool,
    /// Lets the node start with `RISC0_DEV_MODE` set, which accepts fake proofs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure_dev_proofs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BedrockConfig {
    /// Bedrock channel ID.
    pub channel_id: ChannelId,
    /// Bedrock Url, or `logos-module://<module>` to go through that Logos module.
    pub node_url: Url,
    /// Bedrock auth.
    pub auth: Option<BasicAuth>,
    #[serde(default = "default_priority_fee_percent")]
    pub priority_fee_percent: u64,
    #[serde(default = "default_stale_refund_slots")]
    pub stale_refund_slots: u64,
    #[serde(default = "default_backfill_batch_slots")]
    pub backfill_batch_slots: NonZero<u64>,
}

/// The values a new channel is created with.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisConfig {
    /// The chain's initial params; every other node reads them from the chain.
    pub channel_params: ChannelParams,
    /// Gives this genesis its own zone; a chain created again on a channel needs a new salt, or
    /// the old chain's signatures replay on it. Without one, the salt in `<home>/genesis_salt`,
    /// drawn on first use; recreating a chain from a kept home means deleting that file.
    #[serde_as(as = "Option<Hex>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<[u8; 32]>,
    #[serde(default)]
    pub actions: Vec<GenesisAction>,
}

impl SequencerConfig {
    /// Address [`Self::metrics_listen_address`] falls back to when the config omits it.
    pub const DEFAULT_METRICS_LISTEN_ADDRESS: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9000);

    /// Refuses `RISC0_DEV_MODE`, read as risc0 reads it, unless [`Self::insecure_dev_proofs`].
    pub fn check_dev_mode(&self) -> anyhow::Result<()> {
        self.check_dev_mode_value(std::env::var("RISC0_DEV_MODE").ok().as_deref())
    }

    /// Fake proofs pass only when both `RISC0_DEV_MODE` and [`Self::insecure_dev_proofs`] allow.
    #[must_use]
    pub const fn dev_proofs(&self) -> lee::DevProofs {
        if self.insecure_dev_proofs {
            lee::DevProofs::Allowed
        } else {
            lee::DevProofs::Refused
        }
    }

    fn check_dev_mode_value(&self, value: Option<&str>) -> anyhow::Result<()> {
        let dev_mode = value
            .is_some_and(|value| ["1", "true", "yes"].contains(&value.to_lowercase().as_str()));
        anyhow::ensure!(
            !dev_mode || self.insecure_dev_proofs,
            "RISC0_DEV_MODE is set, under which the node accepts fake proofs; set \
             insecure_dev_proofs in the config to run so on purpose"
        );
        Ok(())
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn from_json(json: &str) -> Result<Self> {
        let config: Self = serde_json::from_str(json)?;
        if let Some(genesis) = &config.genesis {
            check_channel_params(&genesis.channel_params, config.block_create_timeout)?;
        }
        let stale_refund_slots = config.bedrock_config.stale_refund_slots;
        ensure!(
            stale_refund_slots == 0 || stale_refund_slots >= MIN_STALE_REFUND_SLOTS,
            "stale_refund_slots ({stale_refund_slots}) must be 0 or at least \
             {MIN_STALE_REFUND_SLOTS}"
        );
        Ok(config)
    }

    /// The genesis this config describes, or a placeholder with the default channel params when
    /// [`Self::genesis`] is absent.
    ///
    /// When [`Self::genesis`] stakes no sequencer, `bootstrap_sequencer_key` is staked by the
    /// secret in `<home>/sequencer_stake_signing_key`, created on first use.
    pub fn genesis_spec(
        &self,
        bootstrap_sequencer_key: Option<sequencer_stake_core::SequencerKey>,
    ) -> Result<GenesisSpec> {
        let mut spec = GenesisSpec {
            channel_id: *self.bedrock_config.channel_id.as_ref(),
            salt: [0; 32],
            channel_params: default_channel_params(),
            actions: Vec::new(),
        };
        let Some(genesis) = &self.genesis else {
            return Ok(spec);
        };

        spec.channel_params = genesis.channel_params;
        spec.salt = match genesis.salt {
            Some(salt) => salt,
            None => crate::load_or_create_genesis_salt(&self.home.join(crate::GENESIS_SALT_FILE))
                .context("Failed to load or create the genesis salt")?,
        };
        spec.actions.clone_from(&genesis.actions);
        if let Some(sequencer_key) = bootstrap_sequencer_key
            && !sequencer_genesis::stakes_any_sequencer(&spec.actions)
        {
            let channel_secret = crate::load_key_bytes(&self.channel_signing_key_path())
                .context("Failed to load the channel signing key")?;
            let secret =
                crate::load_or_create_stake_secret(&self.home.join(crate::STAKE_SIGNING_KEY_FILE))
                    .context("Failed to load or create the stake secret")?;
            let stake = sequencer_genesis::founding_stake(
                0,
                &channel_secret,
                &spec.channel_id,
                &secret,
                genesis.channel_params.minimum_sequencer_stake,
            );
            ensure!(
                matches!(stake, GenesisAction::StakeSequencer { sequencer_key: staked, .. } if staked == sequencer_key),
                "The channel signing key does not hold the bootstrap sequencer key"
            );
            spec.actions.push(stake);
            tracing::warn!(
                "This genesis stakes only this node's key, so no other key can ever join: \
                 admission takes at least two approvals. Stake the founders in the config instead."
            );
        }

        Ok(spec)
    }

    /// Where this sequencer's database lives, suffixed with the channel id
    /// , so several sequencers can share a home directory. Only the
    /// database is per-channel; `channel_signing_key` stays unsuffixed, so
    /// sequencers sharing a home share one channel signing key.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.home
            .join(format!("rocksdb-{}", self.bedrock_config.channel_id))
    }

    #[must_use]
    pub fn channel_signing_key_path(&self) -> PathBuf {
        self.channel_signing_key_file
            .clone()
            .unwrap_or_else(|| self.home.join(crate::CHANNEL_SIGNING_KEY_FILE))
    }

    pub fn load_funding_public_key(&self) -> Result<ZkPublicKey> {
        self.funding_public_key
            .map_or_else(|| crate::load_funding_public_key(&self.home), Ok)
    }
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_gossip_listen_addr(),
            bootstrap_peers: Vec::new(),
            external_addr: None,
        }
    }
}

/// Checks channel params against what this node and Bedrock can work with.
pub fn check_channel_params(params: &ChannelParams, block_create_timeout: Duration) -> Result<()> {
    ensure!(
        keeps_turn(params, block_create_timeout),
        "block_create_timeout ({block_create_timeout:?}) must be under posting_timeout ({}s)",
        params.posting_timeout
    );
    check_max_block_size(params)
}

/// Whether blocks every `block_create_timeout` hold a turn: one passes on after
/// `posting_timeout` idle slots (1 slot = 1s).
#[must_use]
pub fn keeps_turn(params: &ChannelParams, block_create_timeout: Duration) -> bool {
    block_create_timeout < Duration::from_secs(u64::from(params.posting_timeout))
}

/// Checks `max_block_size` against what a block must hold and what Bedrock can carry.
pub fn check_max_block_size(params: &ChannelParams) -> Result<()> {
    ensure!(
        (sequencer_stake_core::MIN_MAX_BLOCK_SIZE..=MAX_PUBLISHABLE_BLOCK_SIZE)
            .contains(&params.max_block_size),
        "max_block_size {} must be between {} and Bedrock's inscription limit of \
         {MAX_PUBLISHABLE_BLOCK_SIZE} bytes",
        params.max_block_size,
        sequencer_stake_core::MIN_MAX_BLOCK_SIZE
    );
    Ok(())
}

fn default_gossip_listen_addr() -> libp2p::Multiaddr {
    "/ip4/0.0.0.0/udp/0/quic-v1"
        .parse()
        .expect("hardcoded default gossip listen addr is a valid multiaddr")
}

#[must_use]
pub const fn default_mempool_max_per_account() -> usize {
    16
}

#[must_use]
pub const fn default_mempool_ttl() -> Duration {
    Duration::from_mins(10)
}

#[must_use]
pub const fn default_mempool_eviction_bump_percent() -> u64 {
    10
}

#[expect(clippy::unnecessary_wraps, reason = "Required by serde")]
const fn default_metrics_listen_address() -> Option<SocketAddr> {
    Some(SequencerConfig::DEFAULT_METRICS_LISTEN_ADDRESS)
}

/// Percentage of the mandatory fee reserved on every funded Bedrock
/// transaction, covering a gas price rise before it is mined.
#[must_use]
pub const fn default_priority_fee_percent() -> u64 {
    12
}

/// LIB slots an unmined own inscription waits before zone-sdk orphans it, or re-funds it if
/// zone-sdk funded it (5 minutes at 1s slots); zero disables both.
#[must_use]
pub const fn default_stale_refund_slots() -> u64 {
    300
}

/// Slots of finalized history each read covers by default. Bedrock slots follow the wall clock,
/// so history is mostly empty slots that wide batches cross in few requests.
#[must_use]
pub const fn default_backfill_batch_slots() -> NonZero<u64> {
    NonZero::new(10_000).expect("nonzero")
}

/// Production defaults for the values genesis sets.
#[must_use]
pub const fn default_channel_params() -> ChannelParams {
    ChannelParams {
        minimum_sequencer_stake: system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
        posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
        posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
        max_block_size: system_accounts::DEFAULT_MAX_BLOCK_SIZE,
        finality_depth: system_accounts::DEFAULT_FINALITY_DEPTH,
    }
}

#[cfg(test)]
mod tests {
    use super::SequencerConfig;

    #[test]
    fn dev_mode_needs_insecure_dev_proofs() {
        let mut config =
            SequencerConfig::from_json(include_str!("../../service/networks/testnet.json"))
                .unwrap();
        assert!(!config.insecure_dev_proofs);
        assert_eq!(config.dev_proofs(), lee::DevProofs::Refused);
        for unset in [None, Some("0"), Some("false")] {
            config.check_dev_mode_value(unset).unwrap();
        }
        for set in [Some("1"), Some("TRUE"), Some("yes")] {
            assert!(config.check_dev_mode_value(set).is_err());
        }
        config.insecure_dev_proofs = true;
        config.check_dev_mode_value(Some("1")).unwrap();
        assert_eq!(config.dev_proofs(), lee::DevProofs::Allowed);
    }
}
