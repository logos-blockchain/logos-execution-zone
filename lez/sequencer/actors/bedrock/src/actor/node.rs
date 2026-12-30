//! The node backend: HTTP, or the Logos module a `logos-module://` URL names.

use async_trait::async_trait;
use logos_blockchain_zone_sdk::{
    CommonHttpClient,
    adapter::{BoxStream, Node, NodeHttpClient},
    common_http_client::BasicAuthCredentials,
    node_types::{
        ApiBlock, BlockInfo, ChainServiceInfo, ChannelId, ChannelState, Error as NodeError, Events,
        HeaderId, LimitsResponseBody, ProcessedBlockEvent, SignedOps, Slot, StandardMode, TimeInfo,
        Unverified, WalletFundRequestBody, WalletFundResponseBody,
    },
};
#[cfg(lez_module_backend)]
use logos_blockchain_zone_sdk_module_backend::NodeModuleClient;
use tracing::warn;
use url::Url;

use crate::error::Error;

macro_rules! on_backend {
    ($self:ident, $node:ident => $call:expr) => {
        match $self {
            Self::Http($node) => $call,
            #[cfg(lez_module_backend)]
            Self::Module($node) => $call,
            #[cfg(test)]
            Self::Mock($node) => $call,
        }
    };
}

/// Node URL scheme naming a Logos module, as in `logos-module://blockchain_module`.
pub const MODULE_URL_SCHEME: &str = "logos-module";

#[derive(Clone)]
pub enum NodeBackend {
    Http(NodeHttpClient),
    #[cfg(lez_module_backend)]
    Module(NodeModuleClient),
    #[cfg(test)]
    Mock(super::tests::mock_node::MockNode),
}

impl NodeBackend {
    pub fn new(node_url: Url, basic_auth: Option<BasicAuthCredentials>) -> Result<Self, Error> {
        if node_url.scheme() != MODULE_URL_SCHEME {
            return Ok(Self::Http(NodeHttpClient::new(
                CommonHttpClient::new(basic_auth),
                node_url,
            )));
        }
        let module = node_url
            .host_str()
            .filter(|module| !module.is_empty())
            .ok_or_else(|| Error::InvalidNodeUrl(format!("{node_url} names no module")))?;
        if basic_auth.is_some() {
            warn!("Ignoring node basic auth: {node_url} goes through a module, not HTTP");
        }
        #[cfg(lez_module_backend)]
        return Ok(Self::Module(NodeModuleClient::bind(module)));
        #[cfg(not(lez_module_backend))]
        Err(Error::InvalidNodeUrl(format!(
            "{node_url} names module {module}, but this build has no module backend: it needs \
             `--cfg lez_module_backend`"
        )))
    }

    /// False for `blockchain_module`, which has no limits call.
    pub const fn reports_limits(&self) -> bool {
        match self {
            Self::Http(_) => true,
            #[cfg(lez_module_backend)]
            Self::Module(_) => false,
            #[cfg(test)]
            Self::Mock(_) => true,
        }
    }
}

#[async_trait]
impl Node for NodeBackend {
    async fn consensus_info(&self) -> Result<ChainServiceInfo, NodeError> {
        on_backend!(self, node => node.consensus_info().await)
    }

    async fn time_info(&self) -> Result<TimeInfo, NodeError> {
        on_backend!(self, node => node.time_info().await)
    }

    async fn limits(&self) -> Result<LimitsResponseBody, NodeError> {
        on_backend!(self, node => node.limits().await)
    }

    async fn channel_state(
        &self,
        channel_id: ChannelId,
    ) -> Result<Option<ChannelState>, NodeError> {
        on_backend!(self, node => node.channel_state(channel_id).await)
    }

    async fn block_stream(&self) -> Result<BoxStream<ProcessedBlockEvent>, NodeError> {
        on_backend!(self, node => node.block_stream().await)
    }

    async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, NodeError> {
        on_backend!(self, node => node.lib_stream().await)
    }

    async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, NodeError> {
        on_backend!(self, node => node.block(id).await)
    }

    async fn block_events(&self, id: HeaderId) -> Result<Option<Events>, NodeError> {
        on_backend!(self, node => node.block_events(id).await)
    }

    async fn immutable_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
    ) -> Result<Vec<ApiBlock>, NodeError> {
        on_backend!(self, node => node.immutable_blocks(slot_from, slot_to).await)
    }

    async fn post_transaction(
        &self,
        tx: SignedOps<Unverified, StandardMode>,
    ) -> Result<(), NodeError> {
        on_backend!(self, node => node.post_transaction(tx).await)
    }

    async fn fund_tx(
        &self,
        request: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, NodeError> {
        on_backend!(self, node => node.fund_tx(request).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(url: &str) -> Result<NodeBackend, Error> {
        NodeBackend::new(Url::parse(url).unwrap(), None)
    }

    #[test]
    fn http_url_gives_http_backend() {
        assert!(matches!(
            backend("http://localhost:18080"),
            Ok(NodeBackend::Http(_))
        ));
    }

    #[test]
    fn module_url_without_module_is_invalid() {
        assert!(matches!(
            backend("logos-module:"),
            Err(Error::InvalidNodeUrl(_))
        ));
    }

    #[cfg(not(lez_module_backend))]
    #[test]
    fn module_url_needs_module_backend() {
        assert!(matches!(
            backend("logos-module://blockchain_module"),
            Err(Error::InvalidNodeUrl(_))
        ));
    }
}
