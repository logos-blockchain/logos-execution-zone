use std::io::{Read, Write};

use anyhow::{Context as _, Result, ensure};
use clap::{Subcommand, ValueEnum};
use lee_core::{NullifierPublicKey, account::AccountId, signing_key::SigningKeyState};
use receive_codec::{
    Network, ReceiveCode,
    private::{PRIVATE_CODE_LEN, PrivateReceiveCode, validate_viewing_public_key},
};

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
    /// Encode a regular private account (NPK and VPK hex lines on stdin).
    EncodePrivate {
        /// Independently trusted post-genesis LEZ ZoneId, 64 hex characters.
        #[arg(long)]
        zone: String,
        /// Known regular private account ID, in its existing Base58 form.
        #[arg(long)]
        account_id: AccountId,
    },

    /// Inspect a regular private LEZ Code from stdin.
    DecodePrivate {
        /// Independently trusted post-genesis LEZ ZoneId, 64 hex characters.
        #[arg(long)]
        zone: String,
    },
}

impl ReceiveCodeCommand {
    /// Offline encode/decode entry point; deliberately requires no wallet
    /// storage, configuration, sequencer, password, signing, or transaction.
    pub fn handle(self) -> Result<()> {
        self.handle_io(std::io::stdin().lock(), std::io::stdout().lock())
    }

    fn handle_io(self, input: impl Read, mut output: impl Write) -> Result<()> {
        let code = match self {
            Self::Encode {
                network,
                initial_key,
            } => ReceiveCode {
                network: network.into(),
                initial_key,
            },
            Self::Decode { network, code } => ReceiveCode::decode(&code, network.into())?,
            Self::EncodePrivate { zone, account_id } => {
                let zone = parse_zone(&zone)?;
                // 64 NPK hex chars, 2368 VPK hex chars, at most two CRLFs.
                let material = read_bounded(input, 2436)?;
                let mut lines = material.lines();
                let npk = lines.next().context("Missing NPK hex line")?;
                let vpk = lines.next().context("Missing VPK hex line")?;
                ensure!(
                    lines.next().is_none(),
                    "Expected exactly two public key lines"
                );
                ensure!(npk.len() == 64, "NPK must be 32 bytes in hex");
                ensure!(vpk.len() == 2368, "VPK must be 1184 bytes in hex");
                let npk_bytes = hex::decode(npk).context("Invalid NPK hex")?;
                let npk = NullifierPublicKey(
                    npk_bytes
                        .try_into()
                        .map_err(|_bytes| anyhow::anyhow!("NPK must be 32 bytes"))?,
                );
                let vpk_bytes = hex::decode(vpk).context("Invalid VPK hex")?;
                let vpk = validate_viewing_public_key(&vpk_bytes)?;
                let private_code = PrivateReceiveCode::from_account(zone, account_id, npk, &vpk)?;
                writeln!(
                    output,
                    "Experimental private LEZ Code: {}",
                    private_code.encode()
                )?;
                print_private_identity(&mut output, &private_code)?;
                return Ok(());
            }
            Self::DecodePrivate { zone } => {
                let zone = parse_zone(&zone)?;
                let text = read_bounded(input, PRIVATE_CODE_LEN + 2)?;
                // Permit one terminal line ending; the codec itself is canonical and strict.
                let text = text
                    .strip_suffix("\r\n")
                    .or_else(|| text.strip_suffix('\n'))
                    .unwrap_or(&text);
                let private_code = PrivateReceiveCode::decode(text, zone)?;
                print_private_identity(&mut output, &private_code)?;
                return Ok(());
            }
        };
        writeln!(output, "Experimental LEZ Code: {}", code.encode()?)?;
        writeln!(output, "Account ID: {}", code.account_id()?)?;
        writeln!(output, "Initial key: {}", code.initial_key)?;
        Ok(())
    }
}

fn parse_zone(zone: &str) -> Result<[u8; 32]> {
    ensure!(zone.len() == 64, "ZoneId must be 32 bytes in hex");
    let bytes = hex::decode(zone).context("Invalid ZoneId hex")?;
    bytes
        .try_into()
        .map_err(|_bytes| anyhow::anyhow!("ZoneId must be 32 bytes"))
}

fn read_bounded(input: impl Read, limit: usize) -> Result<String> {
    let mut text = String::new();
    input
        .take(u64::try_from(limit)? + 1)
        .read_to_string(&mut text)
        .context("Unable to read UTF-8 receive data")?;
    ensure!(text.len() <= limit, "Receive data exceeds maximum length");
    Ok(text)
}

fn print_private_identity(output: &mut impl Write, code: &PrivateReceiveCode) -> Result<()> {
    writeln!(output, "Account ID: {}", code.account_id())?;
    writeln!(output, "Zone: {}", hex::encode(code.zone()))?;
    writeln!(
        output,
        "Recipient fingerprint: {}",
        hex::encode(code.fingerprint())
    )?;
    Ok(())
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
    fn private_fixture() -> &'static str {
        include_str!("../../../receive_codec/tests/vectors/private-v1.txt")
            .lines()
            .next()
            .unwrap()
    }

    #[test]
    fn private_cli_requires_independent_zone_and_uses_stdin() {
        let zone = "22".repeat(32);
        assert!(
            Args::try_parse_from(["wallet", "receive-code", "decode-private", "--zone", &zone])
                .is_ok()
        );
        assert!(Args::try_parse_from(["wallet", "receive-code", "decode-private"]).is_err());
        assert!(
            Args::try_parse_from(["wallet", "receive-code", "encode-private", "--zone", &zone])
                .is_err()
        );
        let fixture = private_fixture();
        let mut out = Vec::new();
        ReceiveCodeCommand::DecodePrivate { zone: zone.clone() }
            .handle_io(format!("{fixture}\n").as_bytes(), &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        let expected = PrivateReceiveCode::decode(fixture, [0x22; 32]).unwrap();
        assert!(text.contains(&expected.account_id().to_string()));
        assert!(text.contains(&hex::encode(expected.fingerprint())));
        assert!(!text.contains(fixture)); // Inspection does not echo the full receive material.
        let mut out = Vec::new();
        assert!(
            ReceiveCodeCommand::DecodePrivate {
                zone: "23".repeat(32)
            }
            .handle_io(fixture.as_bytes(), &mut out)
            .is_err()
        );
        assert!(out.is_empty());
        assert!(
            ReceiveCodeCommand::DecodePrivate { zone }
                .handle_io("x".repeat(PRIVATE_CODE_LEN + 3).as_bytes(), &mut out)
                .is_err()
        );
        assert!(out.is_empty());
    }

    #[test]
    fn private_cli_encode_matches_vector_and_refuses_mismatch() {
        let fixture = private_fixture();
        let code = PrivateReceiveCode::decode(fixture, [0x22; 32]).unwrap();
        let material = format!(
            "{}\n{}\n",
            hex::encode(code.nullifier_public_key().0),
            hex::encode(code.viewing_public_key().to_bytes())
        );
        let mut out = Vec::new();
        ReceiveCodeCommand::EncodePrivate {
            zone: "22".repeat(32),
            account_id: code.account_id(),
        }
        .handle_io(material.as_bytes(), &mut out)
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains(fixture));
        let mut out = Vec::new();
        assert!(
            ReceiveCodeCommand::EncodePrivate {
                zone: "22".repeat(32),
                account_id: AccountId::new([0; 32]),
            }
            .handle_io(material.as_bytes(), &mut out)
            .is_err()
        );
        assert!(out.is_empty());
    }
}
