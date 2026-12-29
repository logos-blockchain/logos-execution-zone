use std::collections::{BTreeMap, BTreeSet};

use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_stake_core::SequencerKey;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

use crate::protocol::Offence;

/// Peers' signatures, by offence and then by signer.
pub type Approvals = BTreeMap<Offence, BTreeMap<SequencerKey, StakeSignature>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StakeSignature {
    pub serial: u64,
    pub signature: [u8; 64],
}

/// Offences this node found and peers' approvals of them.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct SlashRecord {
    pub found: BTreeSet<Offence>,
    pub approvals: Approvals,
}

impl Storable for SlashRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "slash";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    //! Samples fill every list.

    use std::collections::{BTreeMap, BTreeSet};

    use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;
    use sequencer_stake_core::SequencerKey;
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::{SlashRecord, StakeSignature};
    use crate::protocol::Offence;

    fn key(secret: u8) -> SequencerKey {
        SequencerKey::new(
            Ed25519Key::from_bytes(&[secret; 32])
                .public_key()
                .to_bytes(),
        )
        .expect("valid key")
    }

    fn offence(seed: u8) -> Offence {
        Offence {
            offender: key(seed),
            inscription: [seed.wrapping_add(1); 32],
        }
    }

    #[test]
    fn layout() {
        let approvals = |seed: u8| {
            BTreeMap::from([
                (
                    key(seed),
                    StakeSignature {
                        serial: seed.into(),
                        signature: [seed; 64],
                    },
                ),
                (
                    key(seed.wrapping_add(1)),
                    StakeSignature {
                        serial: seed.wrapping_add(1).into(),
                        signature: [seed.wrapping_add(1); 64],
                    },
                ),
            ])
        };

        assert_layout!(
            SingletonKey => SlashRecord {
                found: BTreeSet::from([offence(1), offence(3)]),
                approvals: BTreeMap::from([(offence(1), approvals(5)), (offence(7), approvals(9))]),
            },
        );
    }
}
