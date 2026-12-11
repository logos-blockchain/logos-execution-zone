use anyhow::Result;
use clap::{Subcommand, ValueEnum};
use lee_core::signing_key::SigningKeyState;
use receive_codec::{Network, ReceiveCode};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ReceiveNetwork {
    Mainnet,
    Testnet,
}

impl From<ReceiveNetwork> for Network {
    fn from(network: ReceiveNetwork) -> Self {
        match network {
            ReceiveNetwork::Mainnet => Self::Mainnet,
            ReceiveNetwork::Testnet => Self::Testnet,
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum ReceiveCodeCommand {
    /// Encode a canonical initial signing key.
    Encode {
        #[arg(long, value_enum)]
        network: ReceiveNetwork,

        #[arg(long)]
        initial_key: SigningKeyState,
    },

    /// Decode and inspect a receive identifier.
    Decode {
        #[arg(long, value_enum)]
        network: ReceiveNetwork,

        #[arg(long)]
        code: String,
    },
}

impl ReceiveCodeCommand {
    pub(super) fn handle(self) -> Result<()> {
        let code = match self {
            Self::Encode {
                network,
                initial_key,
            } => ReceiveCode {
                network: network.into(),
                initial_key,
            },
            Self::Decode { network, code } => ReceiveCode::decode(&code, network.into())?,
        };

        println!("Experimental LEZ Code: {}", code.encode()?);
        println!("Account ID: {}", code.account_id()?);
        println!("Initial key: {}", code.initial_key);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Args;
    use clap::Parser;

    const CODE: &str = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";

    #[test]
    fn cli_accepts_receive_code_decode() {
        assert!(
            Args::try_parse_from([
                "wallet",
                "receive-code",
                "decode",
                "--network",
                "testnet",
                "--code",
                CODE,
            ])
            .is_ok()
        );
    }

    #[test]
    fn cli_requires_explicit_network() {
        assert!(
            Args::try_parse_from(["wallet", "receive-code", "decode", "--code", CODE,]).is_err()
        );
    }

    #[test]
    fn cli_rejects_unsupported_network() {
        assert!(
            Args::try_parse_from([
                "wallet",
                "receive-code",
                "decode",
                "--network",
                "local",
                "--code",
                CODE,
            ])
            .is_err()
        );
    }

    #[test]
    fn cli_rejects_wrong_network_before_use() {
        assert!(
            ReceiveCodeCommand::Decode {
                network: ReceiveNetwork::Mainnet,
                code: CODE.into(),
            }
            .handle()
            .is_err()
        );
    }

    #[test]
    fn cli_decodes_valid_receive_code() {
        assert!(
            ReceiveCodeCommand::Decode {
                network: ReceiveNetwork::Testnet,
                code: CODE.into(),
            }
            .handle()
            .is_ok()
        );
    }
}
