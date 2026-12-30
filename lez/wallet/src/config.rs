use std::{io::Write as _, path::Path, time::Duration};

use anyhow::{Context as _, Result};
use common::config::BasicAuth;
use humantime_serde;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencerConnectionData {
    /// Connection data of all known sequencers.
    pub sequencer_addr: Url,
    /// Basic authentication credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_auth: Option<BasicAuth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasConfig {
    /// Gas spent per deploying one byte of data.
    pub gas_fee_per_byte_deploy: u64,
    /// Gas spent per reading one byte of data in VM.
    pub gas_fee_per_input_buffer_runtime: u64,
    /// Gas spent per one byte of contract data in runtime.
    pub gas_fee_per_byte_runtime: u64,
    /// Cost of one gas of runtime in public balance.
    pub gas_cost_runtime: u64,
    /// Cost of one gas of deployment in public balance.
    pub gas_cost_deploy: u64,
    /// Gas limit for deployment.
    pub gas_limit_deploy: u64,
    /// Gas limit for runtime.
    pub gas_limit_runtime: u64,
}

#[optfield::optfield(pub WalletConfigOverrides, rewrap, attrs = (derive(Debug, Default, Clone)))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletConfig {
    /// Connection data of known sequencer.
    pub sequencer: SequencerConnectionData,
    /// The zone to sign for. Unset, the sequencer's is trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<sequencer_service_protocol::ZoneId>,
    /// Sequencer polling duration for new blocks.
    #[serde(with = "humantime_serde")]
    pub seq_poll_timeout: Duration,
    /// Sequencer polling max number of blocks to find transaction.
    pub seq_tx_poll_max_blocks: usize,
    /// Sequencer polling max number error retries.
    pub seq_poll_max_retries: u64,
    /// Max amount of blocks to poll in one request.
    pub seq_block_poll_max_amount: u64,
    /// The most execution gas a public transaction declares, and the budget it is simulated
    /// within to measure its gas.
    #[serde(default = "default_gas_limit")]
    pub gas_limit: u64,
    /// The gas a public transaction declares above the cycles it measured, in percent.
    #[serde(default = "default_public_gas_margin_percent")]
    pub public_gas_margin_percent: u64,
    /// How many blocks of the steepest base fee climb a fee is priced to cover past the quote:
    /// a public transaction's `max_fee` and a privacy-preserving transaction's reserve. The
    /// surplus over the fee settled at inclusion is refunded.
    #[serde(
        default = "default_fee_headroom_blocks",
        alias = "private_fee_headroom_blocks"
    )]
    pub fee_headroom_blocks: u64,
}

impl Default for WalletConfig {
    fn default() -> Self {
        Self {
            sequencer: SequencerConnectionData {
                sequencer_addr: "https://testnet.lez.logos.co".parse().unwrap(),
                basic_auth: None,
            },
            zone_id: None,
            seq_poll_timeout: Duration::from_secs(12),
            seq_tx_poll_max_blocks: 5,
            seq_poll_max_retries: 5,
            seq_block_poll_max_amount: 100,
            gas_limit: default_gas_limit(),
            public_gas_margin_percent: default_public_gas_margin_percent(),
            fee_headroom_blocks: default_fee_headroom_blocks(),
        }
    }
}

impl WalletConfig {
    pub fn from_path_or_initialize_default(config_path: &Path) -> Result<Self> {
        let mut config = match std::fs::File::open(config_path) {
            Ok(file) => {
                let reader = std::io::BufReader::new(file);
                serde_json::from_reader(reader)?
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                println!("Config not found, setting up default config");

                let config_home = config_path.parent().ok_or_else(|| {
                    anyhow::anyhow!(
                        "Could not get parent directory of config file at {}",
                        config_path.display()
                    )
                })?;
                std::fs::create_dir_all(config_home)?;

                println!("Created configs dir at path {}", config_home.display());

                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(config_path)?;

                let config = Self::default();
                let default_config_serialized = serde_json::to_vec_pretty(&config).unwrap();

                file.write_all(&default_config_serialized)?;

                println!("Configs set up");
                config
            }
            Err(err) => return Err(err).context("IO error"),
        };

        // `LEZ_SEQUENCER_URL` replaces the configured sequencer list so
        // integration tests and CI can point the wallet at a standalone
        // sequencer without writing a config file — the same pattern as
        // `INDEXER_RPC_URL` on the explorer service and `LEE_WALLET_HOME_DIR`
        // here.
        if let Ok(url) = std::env::var("LEZ_SEQUENCER_URL") {
            let sequencer_addr =
                Url::parse(&url).context("LEZ_SEQUENCER_URL must be a valid URL")?;
            warn!("Overriding wallet config 'sequencers' from LEZ_SEQUENCER_URL={url}");
            config.sequencers = vec![SequencerConnectionData {
                sequencer_addr,
                basic_auth: None,
            }];
        }

        Ok(config)
    }

    /// Writes `sequencer_addr`, with no basic auth, into the config at `config_path`, creating the
    /// default first if there is none. Other fields are kept.
    pub fn set_sequencer_at_path(config_path: &Path, sequencer_addr: Url) -> Result<()> {
        let mut config = Self::from_path_or_initialize_default(config_path)?;
        config.sequencer = SequencerConnectionData {
            sequencer_addr,
            basic_auth: None,
        };
        std::fs::write(config_path, serde_json::to_vec_pretty(&config)?)?;
        Ok(())
    }

    pub fn apply_overrides(&mut self, overrides: WalletConfigOverrides) {
        let Self {
            sequencer,
            zone_id,
            seq_poll_timeout,
            seq_tx_poll_max_blocks,
            seq_poll_max_retries,
            seq_block_poll_max_amount,
            gas_limit,
            public_gas_margin_percent,
            fee_headroom_blocks,
        } = self;

        let WalletConfigOverrides {
            sequencer: o_sequencer,
            zone_id: o_zone_id,
            seq_poll_timeout: o_seq_poll_timeout,
            seq_tx_poll_max_blocks: o_seq_tx_poll_max_blocks,
            seq_poll_max_retries: o_seq_poll_max_retries,
            seq_block_poll_max_amount: o_seq_block_poll_max_amount,
            gas_limit: o_gas_limit,
            public_gas_margin_percent: o_public_gas_margin_percent,
            fee_headroom_blocks: o_fee_headroom_blocks,
        } = overrides;

        if let Some(v) = o_sequencer {
            tracing::warn!(value = ?v, "Overriding wallet config 'sequencer'");
            *sequencer = v;
        }
        if let Some(v) = o_zone_id {
            tracing::warn!(value = ?v, "Overriding wallet config 'zone_id'");
            *zone_id = v;
        }
        if let Some(v) = o_seq_poll_timeout {
            tracing::warn!(value = ?v, "Overriding wallet config 'seq_poll_timeout'");
            *seq_poll_timeout = v;
        }
        if let Some(v) = o_seq_tx_poll_max_blocks {
            tracing::warn!(value = %v, "Overriding wallet config 'seq_tx_poll_max_blocks'");
            *seq_tx_poll_max_blocks = v;
        }
        if let Some(v) = o_seq_poll_max_retries {
            tracing::warn!(value = %v, "Overriding wallet config 'seq_poll_max_retries'");
            *seq_poll_max_retries = v;
        }
        if let Some(v) = o_seq_block_poll_max_amount {
            tracing::warn!(value = %v, "Overriding wallet config 'seq_block_poll_max_amount'");
            *seq_block_poll_max_amount = v;
        }
        if let Some(v) = o_public_gas_margin_percent {
            tracing::warn!(value = %v, "Overriding wallet config 'public_gas_margin_percent'");
            *public_gas_margin_percent = v;
        }
        if let Some(v) = o_fee_headroom_blocks {
            tracing::warn!(value = %v, "Overriding wallet config 'fee_headroom_blocks'");
            *fee_headroom_blocks = v;
        }
        if let Some(v) = o_gas_limit {
            tracing::warn!(value = %v, "Overriding wallet config 'gas_limit'");
            *gas_limit = v;
        }
    }
}

const fn default_gas_limit() -> u64 {
    crate::DEFAULT_GAS_LIMIT
}

/// Covers a measured transaction whose state moves a little before inclusion.
const fn default_public_gas_margin_percent() -> u64 {
    25
}

/// A proof plus a block or two in the mempool; about 80% above the quote at the 12.5%
/// per-block cap.
const fn default_fee_headroom_blocks() -> u64 {
    5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointing_a_missing_config_at_a_sequencer_writes_the_default_with_that_address() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("wallet_config.json");
        let local: Url = "http://127.0.0.1:3040".parse().unwrap();

        WalletConfig::set_sequencer_at_path(&path, local.clone()).unwrap();

        let stored = WalletConfig::from_path_or_initialize_default(&path).unwrap();
        assert_eq!(stored.sequencer.sequencer_addr, local);
        assert_eq!(
            stored.fee_headroom_blocks,
            WalletConfig::default().fee_headroom_blocks
        );
    }

    #[test]
    fn pointing_a_config_at_a_sequencer_keeps_its_other_fields_and_drops_basic_auth() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("wallet_config.json");
        let mut config = WalletConfig {
            seq_poll_max_retries: 42,
            ..WalletConfig::default()
        };
        config.sequencer.basic_auth = Some(BasicAuth {
            username: "user".to_owned(),
            password: None,
        });
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let other: Url = "http://10.0.0.1:3040".parse().unwrap();

        WalletConfig::set_sequencer_at_path(&path, other.clone()).unwrap();

        let stored = WalletConfig::from_path_or_initialize_default(&path).unwrap();
        assert_eq!(stored.sequencer.sequencer_addr, other);
        assert_eq!(stored.seq_poll_max_retries, 42);
        assert!(stored.sequencer.basic_auth.is_none());
    }
}
