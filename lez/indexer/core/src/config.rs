use std::{
    collections::HashMap, fmt::Display, fs::File, io::BufReader, num::NonZero, path::Path,
    str::FromStr, time::Duration,
};

use anyhow::{Context as _, Result, ensure};
use chain_state::zone_indexer::DEFAULT_BACKFILL_BATCH_SLOTS;
use common::config::BasicAuth;
use humantime_serde;
use lee::AccountId;
pub use logos_blockchain_zone_sdk::core::mantle::ops::channel::ChannelId;
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use url::Url;

use crate::event_filter::{EventFilter, SelectorFilter};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub addr: Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<BasicAuth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexerConfig {
    #[serde(with = "humantime_serde")]
    pub consensus_info_polling_interval: Duration,
    pub bedrock_config: ClientConfig,
    pub channel_id: ChannelId,
    /// Slots of finalized history each channel read covers.
    #[serde(default = "default_backfill_batch_slots")]
    pub backfill_batch_slots: NonZero<u64>,
    /// Whether to wipe the indexer store and re-index from scratch when the startup
    /// chain-identity check finds the channel serving a different block than the one
    /// stored at the same id.
    ///
    /// Defaults to `false`: on mismatch the indexer refuses to start.
    #[serde(default)]
    pub allow_chain_reset: bool,
    /// Which emitted events this indexer persists.
    #[serde(default)]
    pub event_filter: EventFilterConfig,
    /// Blocks between two state snapshots in the store. A read of state at a
    /// block replays every block since the snapshot before it, so a smaller
    /// interval makes `getAccountAtBlock` faster at the cost of one stored
    /// state per interval.
    ///
    /// Fixed when the store is created: a store opens only with the interval it
    /// was created with. Defaults to 100.
    #[serde(default = "default_breakpoint_interval")]
    pub breakpoint_interval: NonZero<u64>,
}

impl IndexerConfig {
    pub fn from_path(config_path: &Path) -> Result<Self> {
        let file = File::open(config_path).with_context(|| {
            format!("Failed to open indexer config at {}", config_path.display())
        })?;
        let reader = BufReader::new(file);

        serde_json::from_reader(reader).with_context(|| {
            format!(
                "Failed to parse indexer config at {}",
                config_path.display()
            )
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventFilterConfig {
    /// Archival configuration persists all events.
    Archival,
    /// Specifies which events to persist based on selector and id.
    Sources(Vec<EventSourceConfig>),
}

impl Default for EventFilterConfig {
    fn default() -> Self {
        Self::Sources(Vec::new())
    }
}

/// Struct storing information on event-filtering.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventSourceConfig {
    /// The account of the program emitting an event.
    #[serde(rename = "program_id")]
    pub program_account_id: AccountId,
    /// The optional selectors that are being monitored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selectors: Option<Vec<Selector>>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, SerializeDisplay, DeserializeFromStr)]
pub struct Selector(pub [u8; 8]);

impl Display for Selector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl FromStr for Selector {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 8];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self(bytes))
    }
}

impl EventFilterConfig {
    pub fn to_filter(&self) -> Result<EventFilter> {
        let declared = match self {
            Self::Archival => return Ok(EventFilter::Archival),
            Self::Sources(sources) => sources,
        };
        let mut sources = HashMap::new();
        for source in declared {
            let selectors = match &source.selectors {
                None => SelectorFilter::All,
                Some(selectors) => {
                    ensure!(
                        !selectors.is_empty(),
                        "event_filter declares program {} with no selectors",
                        source.program_account_id
                    );
                    SelectorFilter::Only(selectors.iter().map(|selector| selector.0).collect())
                }
            };
            ensure!(
                sources
                    .insert(source.program_account_id, selectors)
                    .is_none(),
                "event_filter declares program {} twice",
                source.program_account_id
            );
        }
        Ok(EventFilter::Sources(sources))
    }
}

#[must_use]
pub const fn default_backfill_batch_slots() -> NonZero<u64> {
    DEFAULT_BACKFILL_BATCH_SLOTS
}

#[must_use]
pub const fn default_breakpoint_interval() -> NonZero<u64> {
    storage::DEFAULT_BREAKPOINT_INTERVAL
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const PROGRAM_ONES_BASE58: &str = "4uQeVjgVccFGKht1dTy7bqxH3WehditPsgHyN1FSvRM";
    const PROGRAM_TWOS_BASE58: &str = "8opHzUMzEDVXeQm2FvwECguZ62JQGSmnkMawj1Vtqqh";

    fn parse(json: &str) -> EventFilterConfig {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn selector_display_and_parse_are_pinned_to_hex() {
        let selector = Selector([1; 8]);
        assert_eq!(selector.to_string(), "0101010101010101");
        assert_eq!("0101010101010101".parse::<Selector>().unwrap(), selector);
    }

    #[test]
    fn omitted_filter_keeps_nothing() {
        assert_eq!(
            EventFilterConfig::default().to_filter().unwrap(),
            EventFilter::default()
        );
    }

    #[test]
    fn archival_config_maps_to_archival() {
        assert_eq!(
            parse(r#""archival""#).to_filter().unwrap(),
            EventFilter::Archival
        );
    }

    #[test]
    fn declared_sources_map_to_selector_filters() {
        let config = parse(&format!(
            r#"{{ "sources": [
                {{ "program_id": "{PROGRAM_ONES_BASE58}" }},
                {{ "program_id": "{PROGRAM_TWOS_BASE58}", "selectors": ["0303030303030303"] }}
            ] }}"#
        ));

        let expected = EventFilter::Sources(HashMap::from([
            (
                AccountId::from_builtin_program([1_u32; 8]),
                SelectorFilter::All,
            ),
            (
                AccountId::from_builtin_program([2_u32; 8]),
                SelectorFilter::Only(HashSet::from([[3; 8]])),
            ),
        ]));
        assert_eq!(config.to_filter().unwrap(), expected);
    }

    #[test]
    fn duplicate_program_declaration_is_rejected() {
        let config = parse(&format!(
            r#"{{ "sources": [
                {{ "program_id": "{PROGRAM_ONES_BASE58}" }},
                {{ "program_id": "{PROGRAM_ONES_BASE58}", "selectors": ["0303030303030303"] }}
            ] }}"#
        ));
        assert!(config.to_filter().is_err());
    }

    #[test]
    fn empty_selector_list_is_rejected() {
        let config = parse(&format!(
            r#"{{ "sources": [
                {{ "program_id": "{PROGRAM_ONES_BASE58}", "selectors": [] }}
            ] }}"#
        ));
        let err = config.to_filter().unwrap_err().to_string();
        assert!(err.contains("no selectors"));
    }

    #[test]
    fn unknown_source_field_is_rejected() {
        let json = format!(
            r#"{{ "sources": [
                {{ "program_id": "{PROGRAM_ONES_BASE58}", "selector": ["0303030303030303"] }}
            ] }}"#
        );
        assert!(serde_json::from_str::<EventFilterConfig>(&json).is_err());
    }

    #[test]
    fn breakpoint_interval_defaults_to_100_and_refuses_zero() {
        let base = r#""consensus_info_polling_interval": "1s",
            "bedrock_config": { "addr": "http://localhost:18080" },
            "channel_id": "0101010101010101010101010101010101010101010101010101010101010101""#;

        let default = serde_json::from_str::<IndexerConfig>(&format!("{{ {base} }}")).unwrap();
        assert_eq!(default.breakpoint_interval.get(), 100);

        let ten = serde_json::from_str::<IndexerConfig>(&format!(
            r#"{{ {base}, "breakpoint_interval": 10 }}"#
        ))
        .unwrap();
        assert_eq!(ten.breakpoint_interval.get(), 10);

        assert!(
            serde_json::from_str::<IndexerConfig>(&format!(
                r#"{{ {base}, "breakpoint_interval": 0 }}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn unknown_indexer_field_is_rejected() {
        let json = r#"{
            "consensus_info_polling_interval": "1s",
            "bedrock_config": { "addr": "http://localhost:18080" },
            "channel_id": "0101010101010101010101010101010101010101010101010101010101010101",
            "cross_zone": { "lock_target_zones": [] }
        }"#;
        let err = serde_json::from_str::<IndexerConfig>(json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field `cross_zone`"), "{err}");
    }
}
