//! Testing-framework deployments and Cucumber support for LEZ tests.

/// Independently deployable LEZ applications.
pub use apps::{
    BedrockApp, BedrockCluster, LezRuntime, LezSequencerClient,
    LezSequencerRegistryApp, LezSequencerRegistryClient, SequencerApp, WalletApp,
};
/// Complete-stack deployment helpers.
pub use stack::{LezLocalApp, LezStackHandle, shutdown_lez_deployment};

mod apps;
mod stack;

pub const TARGET: &str = "testing_framework";
