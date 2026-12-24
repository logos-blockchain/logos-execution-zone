use std::{
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::Context as _;
use async_trait::async_trait;
use lee::signature::PublicAccountSecret;
use logos_blockchain_zone_sdk::{
    key_management_system_service::keys::UnsecuredEd25519Key,
    testing_framework_app::{AppDeployment, AppHostEnv, DeployContext},
    testing_framework_core::scenario::DynError,
};
use sequencer_service::SequencerHandle;
use sequencer_service_rpc::{SequencerClient, SequencerClientBuilder};
use tempfile::TempDir;

use crate::{
    config::{self, InitialPrivateAccountForWallet, SequencerPartialConfig, UrlProtocol},
    setup::SequencerSetup,
};

struct SequencerInstance {
    client: SequencerClient,
    addr: SocketAddr,
    public_accounts: Vec<(PublicAccountSecret, u128)>,
    private_accounts: Vec<InitialPrivateAccountForWallet>,
    service: Mutex<Option<SequencerHandle>>,
    _state_dir: Option<TempDir>,
    /// The other founding sequencers.
    followers: Mutex<Vec<SequencerHandle>>,
    _follower_dirs: Vec<Option<TempDir>>,
}

/// Client and lifetime handle for a deployed LEZ sequencer.
///
/// Clones share the existing sequencer client and keep the sequencer service
/// and its state directory alive until the final clone is dropped.
#[derive(Clone)]
pub struct LezSequencerClient(Arc<SequencerInstance>);

impl LezSequencerClient {
    pub(crate) fn new(
        client: SequencerClient,
        addr: SocketAddr,
        public_accounts: Vec<(PublicAccountSecret, u128)>,
        private_accounts: Vec<InitialPrivateAccountForWallet>,
        service: SequencerHandle,
        state_dir: Option<TempDir>,
    ) -> Self {
        Self::with_followers(
            client,
            addr,
            public_accounts,
            private_accounts,
            service,
            state_dir,
            Vec::new(),
        )
    }

    fn with_followers(
        client: SequencerClient,
        addr: SocketAddr,
        public_accounts: Vec<(PublicAccountSecret, u128)>,
        private_accounts: Vec<InitialPrivateAccountForWallet>,
        service: SequencerHandle,
        state_dir: Option<TempDir>,
        followers: Vec<(SequencerHandle, Option<TempDir>)>,
    ) -> Self {
        let (followers, follower_dirs) = followers.into_iter().unzip();
        Self(Arc::new(SequencerInstance {
            client,
            addr,
            public_accounts,
            private_accounts,
            service: Mutex::new(Some(service)),
            _state_dir: state_dir,
            followers: Mutex::new(followers),
            _follower_dirs: follower_dirs,
        }))
    }

    /// Returns the existing LEZ sequencer RPC client.
    #[must_use]
    pub fn client(&self) -> &SequencerClient {
        &self.0.client
    }

    /// Returns the sequencer RPC address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.0.addr
    }

    /// Stops the sequencer service and waits for its owned tasks and store to
    /// be released. Repeated calls are harmless.
    pub async fn shutdown(&self) -> Result<(), DynError> {
        let service = self
            .0
            .service
            .lock()
            .map_err(|error| anyhow::anyhow!("LEZ sequencer shutdown lock poisoned: {error}"))?
            .take();

        if let Some(service) = service {
            service.shutdown().await;
        }
        let followers =
            std::mem::take(&mut *self.0.followers.lock().map_err(|error| {
                anyhow::anyhow!("LEZ follower shutdown lock poisoned: {error}")
            })?);
        for follower in followers {
            follower.shutdown().await;
        }

        Ok(())
    }

    pub(super) fn public_accounts(&self) -> &[(PublicAccountSecret, u128)] {
        &self.0.public_accounts
    }

    pub(super) fn private_accounts(&self) -> &[InitialPrivateAccountForWallet] {
        &self.0.private_accounts
    }
}

/// Deployable LEZ sequencer configured with an explicit Bedrock API address.
#[derive(Clone)]
pub struct SequencerApp {
    config: SequencerPartialConfig,
    bedrock_addr: SocketAddr,
    state_dir: Option<PathBuf>,
    founders: u32,
}

impl SequencerApp {
    /// Creates a sequencer deployment connected to `bedrock_addr`.
    #[must_use]
    pub const fn new(config: SequencerPartialConfig, bedrock_addr: SocketAddr) -> Self {
        Self {
            config,
            bedrock_addr,
            state_dir: None,
            founders: 1,
        }
    }

    /// Stakes `founders` sequencers at genesis, with the fixture's node keys, and runs them all.
    #[must_use]
    pub const fn with_founders(mut self, founders: u32) -> Self {
        self.founders = founders;
        self
    }

    /// Places sequencer state and logs below the supplied scenario artifact
    /// directory.
    #[must_use]
    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    #[expect(
        clippy::manual_async_fn,
        reason = "Explicit Send future works around rust-lang/rust#100013"
    )]
    fn deploy_inner(
        self,
    ) -> impl Future<Output = Result<LezSequencerClient, DynError>> + Send + 'static {
        async move {
            let public_accounts = config::default_public_accounts_for_wallet();
            let private_accounts = config::default_private_accounts_for_wallet();
            let mut genesis = config::genesis_from_accounts(
                &public_accounts,
                config::private_funding_cost(&private_accounts),
            );
            let founder_keys: Vec<_> = (0..self.founders)
                .map(|node| UnsecuredEd25519Key::from_bytes(&crate::founding_signing_key(node)))
                .collect();
            if self.founders > 1 {
                let mut stakes = config::genesis_sequencer_stakes(
                    &founder_keys,
                    config::bedrock_channel_id(),
                    self.config.channel_params,
                )?;
                stakes.extend(genesis);
                genesis = stakes;
            }
            // If the sequencer moves to a separate process, create a `LocalProcessApp`
            // with its `LaunchSpec` here so TF owns the process lifecycle.
            let setup =
                SequencerSetup::new(self.config, self.bedrock_addr).with_genesis(genesis.clone());
            let setup = if self.founders > 1 {
                setup.with_channel_signing_key(founder_keys[0].clone())
            } else {
                setup
            };
            // Followers sit next to the leader's home, as `sequencer-<node>`.
            let follower_homes = self
                .state_dir
                .as_ref()
                .and_then(|home| home.parent().map(std::path::Path::to_path_buf));
            let (service, state_dir);
            if let Some(home) = self.state_dir {
                std::fs::create_dir_all(&home)
                    .context("failed to create LEZ sequencer state directory")?;
                service = setup
                    .setup_at(&home)
                    .await
                    .context("failed to set up LEZ sequencer")?;
                state_dir = None;
            } else {
                let (sequencer, temp_dir) = setup
                    .setup()
                    .await
                    .context("failed to set up LEZ sequencer")?;
                service = sequencer;
                state_dir = Some(temp_dir);
            }
            let addr = service.addr();
            let url = config::addr_to_url(UrlProtocol::Http, addr)?;
            let client = SequencerClientBuilder::default().build(url)?;

            let mut followers = Vec::new();
            if founder_keys.len() > 1 {
                // Followers must not start before the channel exists, or they race to create it.
                test_fixtures::wait_until_genesis(&client).await?;
                test_fixtures::wait_until_channel_exists(
                    self.bedrock_addr,
                    config::bedrock_channel_id(),
                )
                .await?;
            }
            for (node, key) in founder_keys.into_iter().enumerate().skip(1) {
                let follower = SequencerSetup::new(self.config, self.bedrock_addr)
                    .with_genesis(genesis.clone())
                    .with_channel_signing_key(key);
                followers.push(if let Some(root) = &follower_homes {
                    let home = root.join(format!("sequencer-{node}"));
                    std::fs::create_dir_all(&home)
                        .context("failed to create a founding LEZ sequencer's state directory")?;
                    let handle = follower
                        .setup_at(&home)
                        .await
                        .context("failed to set up a founding LEZ sequencer")?;
                    (handle, None)
                } else {
                    let (handle, dir) = follower
                        .setup()
                        .await
                        .context("failed to set up a founding LEZ sequencer")?;
                    (handle, Some(dir))
                });
            }

            Ok(LezSequencerClient::with_followers(
                client,
                addr,
                public_accounts,
                private_accounts,
                service,
                state_dir,
                followers,
            ))
        }
    }
}

#[async_trait]
impl AppDeployment<AppHostEnv> for SequencerApp {
    type Handle = LezSequencerClient;

    async fn deploy(self, _ctx: &mut DeployContext<AppHostEnv>) -> Result<Self::Handle, DynError> {
        self.deploy_inner().await
    }
}
