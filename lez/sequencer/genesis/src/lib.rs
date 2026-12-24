//! Genesis of a sequencer chain: the pre-genesis state and the genesis block every node replays.

use std::collections::BTreeMap;

use bridge_core::{BridgeAmount, DepositRecipient};
use common::{
    HashType,
    block::{Block, HashableBlockData, TransactionReceipt},
    transaction::{FeePayee, LeeTransaction, TxEvents, clock_invocation, fee_invocation},
};
use lee::{
    AccountId, Actor, Authority, GENESIS_BLOCK_ID, PublicAccountEvidence, PublicTransaction,
    public_transaction::{Message, WitnessEntry},
    signature::{
        INITIAL_KEY_TYPE, PublicAccountSecret, Signer, authenticate, current_key, initial_key,
        public_account_id,
    },
};
use lee_core::{account::Nonce, signing_key::SigningKeyState};
use sequencer_stake_core::{
    Admission, ChannelParams, MAX_ENTRIES, SequencerKey,
    ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey},
    possession_message,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

mod hex_witness_entry {
    use lee::public_transaction::WitnessEntry;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HexWitnessEntry {
        auth_data: String,
        next: String,
    }

    pub fn serialize<S: Serializer>(
        entry: &WitnessEntry,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        HexWitnessEntry {
            auth_data: hex::encode(&entry.auth_data),
            next: hex::encode(
                borsh::to_vec(&entry.next).expect("a signing key state encodes to 33 bytes"),
            ),
        }
        .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WitnessEntry, D::Error> {
        let HexWitnessEntry { auth_data, next } = HexWitnessEntry::deserialize(deserializer)?;
        Ok(WitnessEntry {
            auth_data: hex::decode(auth_data).map_err(D::Error::custom)?,
            next: borsh::from_slice(&hex::decode(next).map_err(D::Error::custom)?)
                .map_err(D::Error::custom)?,
        })
    }
}

mod hex_bytes {
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// Fixed, public secret behind a genesis-only funding account, the id of its nonce-0 key.
///
/// The bridge can only be called top-level, not from `Stake`, so this
/// account is a pass-through that receives the genesis deposit and then moves
/// it into the real stake account. Not kept secret: every node derives the same
/// account, and it holds nothing once genesis has run.
// TODO: replace the pass-through with a real Bedrock deposit, once that path
// exists. The genesis deposit funding it is synthetic, so this stays a fixed
// genesis-only key rather than a founding sequencer staking bridged funds.
pub const GENESIS_STAKE_FUNDING_KEY: PublicAccountSecret = PublicAccountSecret::new([9; 32]);

/// A transaction to be applied at genesis to supply initial balances.
///
/// Amounts are [`BridgeAmount`], not [`lee::Balance`]: every one is funded through the bridge's
/// `Deposit`, so it has the bridge's range, while the balance it credits stays a `Balance`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenesisAction {
    SupplyAccount {
        recipient: DepositRecipient,
        balance: BridgeAmount,
    },
    /// Stakes `sequencer_key` at genesis.
    StakeSequencer {
        sequencer_key: SequencerKey,
        /// The account owning the stake.
        ownership_id: AccountId,
        /// The ownership account's witness entry for its genesis `Stake`, from
        /// `sign_genesis_stake`: `{"auth_data": hex, "next": hex}`, the next key in its 33-byte
        /// encoding (key type byte, then key commitment). At nonce 0, `auth_data` starts with
        /// the account's initial key.
        #[serde(with = "hex_witness_entry")]
        stake_entry: WitnessEntry,
        /// The sequencer key's signature over its possession message, from `sign_possession`.
        #[serde(with = "hex_bytes")]
        possession: Vec<u8>,
    },
}

/// Everything a chain's genesis is built from.
#[derive(Clone, Debug)]
pub struct GenesisSpec {
    pub channel_id: [u8; 32],
    /// Sets this genesis apart from any other on the same channel.
    pub salt: [u8; 32],
    pub channel_params: ChannelParams,
    /// Applied in order, founding stakes included.
    pub actions: Vec<GenesisAction>,
}

/// A founding sequencer's key, plus the ownership account attesting to its stake.
struct FoundingStake {
    /// Index of the `StakeSequencer` action configuring this stake, which names
    /// the genesis deposit funding it.
    genesis_index: u64,
    key: SequencerKey,
    owner: AccountId,
    entry: WitnessEntry,
    possession: Vec<u8>,
}

/// The pre-genesis state on channel `channel_id`; its zone is the channel id until genesis applies.
#[must_use]
pub fn build_initial_state(channel_id: [u8; 32]) -> lee::V03State {
    let base = testnet_initial_state::initial_state().with_zone(channel_id);

    // Stamped on fresh genesis and restore-replay: compare against the
    // sequencer's finalized state on divergence.
    tracing::info!(
        fingerprint = %hex::encode(base.genesis_fingerprint()),
        "Genesis fingerprint"
    );
    base
}

/// The genesis block `spec` describes and the state it leaves, in the zone
/// [`chain_state::apply::genesis_zone`] derives from it.
#[must_use]
pub fn genesis_block_and_state(spec: &GenesisSpec) -> (Block, lee::V03State, Vec<TxEvents>) {
    let (genesis_state, genesis_txs, genesis_events) = apply_genesis_transactions(spec);
    // Every genesis transaction but the trailing fee and clock ones is exempt.
    let receipts = vec![TransactionReceipt::EXEMPT; genesis_txs.len().saturating_sub(2)];
    let genesis_block = HashableBlockData {
        receipts,
        block_id: GENESIS_BLOCK_ID,
        transactions: genesis_txs,
        prev_block_hash: HashType([0; 32]),
        timestamp: 0,
    }
    .into_pending_block();
    let zone = chain_state::apply::genesis_zone(&spec.channel_id, &genesis_block.header.hash);

    (genesis_block, genesis_state.with_zone(zone), genesis_events)
}

#[must_use]
pub fn build_genesis_state(
    spec: &GenesisSpec,
) -> (lee::V03State, Vec<LeeTransaction>, Vec<TxEvents>) {
    let (block, state, events) = genesis_block_and_state(spec);
    (state, block.body.transactions, events)
}

fn apply_genesis_transactions(
    spec: &GenesisSpec,
) -> (lee::V03State, Vec<LeeTransaction>, Vec<TxEvents>) {
    let mut state = build_initial_state(spec.channel_id);
    let genesis_opening = chain_state::apply::opening_fee_state(&state);

    let supply_txs = spec
        .actions
        .iter()
        .enumerate()
        .filter_map(|(index, action)| {
            let index = u64::try_from(index).expect("genesis action count fits in u64");
            match action {
                GenesisAction::SupplyAccount { recipient, balance } => {
                    Some(build_supply_account_genesis_transaction(
                        recipient,
                        *balance,
                        genesis_deposit_op_id(&spec.salt, index),
                    ))
                }
                // Stakes are built below.
                GenesisAction::StakeSequencer { .. } => None,
            }
        });

    let staked = founding_stakes(&spec.actions);
    let bootstrap_stake_txs = build_stake_genesis_transactions(
        &staked,
        &spec.channel_id,
        &spec.salt,
        spec.channel_params.minimum_sequencer_stake,
    );

    // The genesis fee transaction credits the first staked sequencer's ownership account.
    //
    // A stakeless genesis (e.g. a sequencer reconstructing an existing channel
    // it did not bootstrap) has no staked account to reward, so it falls back to
    // the default account: this genesis is a throwaway placeholder (the real
    // one is replayed from the channel), the summary is the default, so the
    // credit is zero and the account is left untouched.
    let producer = staked
        .first()
        .map_or_else(AccountId::default, |stake| stake.owner);
    let genesis_summary = fee_core::BlockFeeSummary::default();
    let genesis_payout = chain_state::apply::block_payout(&genesis_opening, &genesis_summary);

    let genesis_txs: Vec<_> = std::iter::once(build_init_channel_params_transaction(
        spec.channel_params,
        spec.channel_id,
        spec.salt,
    ))
    .chain(supply_txs)
    .chain(bootstrap_stake_txs)
    .chain([
        fee_invocation(genesis_summary, genesis_payout, FeePayee::Present(producer)),
        clock_invocation(GENESIS_BLOCK_ID, 0),
    ])
    .collect();

    let events = genesis_txs
        .iter()
        .enumerate()
        .map(|(index, tx)| TxEvents {
            tx_index: index.try_into().expect("genesis tx count fits"),
            tx_hash: tx.hash().into(),
            events: state
                .transition_from_public_transaction(tx, GENESIS_BLOCK_ID, 0)
                .expect("Failed to execute genesis transaction"),
        })
        .collect();
    let genesis_txs = genesis_txs
        .into_iter()
        .map(LeeTransaction::Public)
        .collect();

    (state, genesis_txs, events)
}

/// Whether `actions` stake any founding sequencer.
#[must_use]
pub fn stakes_any_sequencer(actions: &[GenesisAction]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, GenesisAction::StakeSequencer { .. }))
}

/// The founding stake at genesis position `index` of `sequencer_secret`'s key, owned by
/// `ownership_secret`; a solo creator's is position 0.
#[must_use]
pub fn founding_stake(
    index: usize,
    sequencer_secret: &[u8; 32],
    channel_id: &[u8; 32],
    ownership_secret: &PublicAccountSecret,
    minimum_stake: u128,
) -> GenesisAction {
    let sequencer_key = SequencerKey::new(
        SigningKey::from_bytes(sequencer_secret)
            .verifying_key()
            .to_bytes(),
    )
    .expect("an Ed25519 secret derives a valid public key");
    let ownership_id = public_account_id(ownership_secret);
    let possession = sign_possession(sequencer_secret, channel_id, ownership_id);
    GenesisAction::StakeSequencer {
        sequencer_key,
        ownership_id,
        stake_entry: sign_genesis_stake(
            index,
            sequencer_key,
            channel_id,
            ownership_secret,
            minimum_stake,
            possession.clone(),
        ),
        possession,
    }
}

/// Whether `possession` is `sequencer_key`'s proof that it backs the stake of `ownership_id`.
#[must_use]
pub fn possession_matches(
    sequencer_key: SequencerKey,
    channel_id: &[u8; 32],
    ownership_id: AccountId,
    possession: &[u8],
) -> bool {
    VerifyingKey::from_bytes(&sequencer_key.to_bytes())
        .ok()
        .zip(Signature::from_slice(possession).ok())
        .is_some_and(|(key, signature)| {
            key.verify_strict(&possession_message(*channel_id, ownership_id), &signature)
                .is_ok()
        })
}

/// The sequencer key's proof that it backs the stake of `ownership_id`.
#[must_use]
pub fn sign_possession(
    sequencer_secret: &[u8; 32],
    channel_id: &[u8; 32],
    ownership_id: AccountId,
) -> Vec<u8> {
    SigningKey::from_bytes(sequencer_secret)
        .sign(&possession_message(*channel_id, ownership_id))
        .to_bytes()
        .to_vec()
}

/// The keys of the sequencers `actions` stake, `own_key` first because channel
/// creation gives the turn to index 0.
///
/// [`None`] when `actions` stake no sequencer.
#[must_use]
pub fn founding_committee(
    actions: &[GenesisAction],
    own_key: SequencerKey,
) -> Option<Vec<SequencerKey>> {
    let mut keys: Vec<_> = founding_stakes(actions)
        .into_iter()
        .map(|stake| stake.key)
        .collect();
    if keys.is_empty() {
        return None;
    }
    keys.sort_unstable();
    keys.retain(|key| *key != own_key);

    Some(std::iter::once(own_key).chain(keys).collect())
}

#[must_use]
pub fn genesis_stake_funding_account() -> AccountId {
    public_account_id(&GENESIS_STAKE_FUNDING_KEY)
}

/// The genesis funding account as a signer at its nonce in `message`.
fn genesis_stake_funding_signer(message: &Message) -> Signer {
    let nonce = message.nonces[&genesis_stake_funding_account()];
    Signer::new(
        &GENESIS_STAKE_FUNDING_KEY,
        nonce,
        INITIAL_KEY_TYPE,
        INITIAL_KEY_TYPE,
    )
}

/// What both signers of a genesis `Stake` sign: `message` with the funding account's next key
/// and the owner's `owner_next`, in `nonces` order.
#[must_use]
pub fn genesis_stake_message_with_keys(
    message: &Message,
    zone: &[u8; 32],
    ownership_id: AccountId,
    owner_next: SigningKeyState,
) -> [u8; 32] {
    let next_keys: Vec<_> = BTreeMap::from([
        (
            genesis_stake_funding_account(),
            genesis_stake_funding_signer(message).next(),
        ),
        (ownership_id, owner_next),
    ])
    .into_values()
    .collect();
    message.message_with_keys(zone, &next_keys)
}

/// The exact `Stake` message the founding sequencer at `index` must sign. Shared
/// offchain by the genesis sequencer.
#[must_use]
pub fn genesis_stake_message(
    index: usize,
    sequencer_key: SequencerKey,
    ownership_id: AccountId,
    minimum_stake: u128,
    possession: Vec<u8>,
) -> Message {
    let amount = minimum_stake;
    // A nonce counts how many times an account has signed. The deposit that
    // funds this account needs no signature from it, so its count starts at 0.
    let funding_nonce = u128::try_from(index).expect("founding sequencer count fits in u128");

    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    Message {
        admission_evidence: vec![PublicAccountEvidence::Pda {
            program: sequencer_stake_program_id,
            seed: sequencer_stake_core::stake_funds_seed(&ownership_id),
        }],
        ..Message::try_new(
            ownership,
            vec![
                (ownership, Authority::Signer),
                (
                    Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                    Authority::None,
                ),
                (
                    Actor::native_balance(genesis_stake_funding_account()),
                    Authority::Signer,
                ),
                (
                    Actor::new(
                        system_accounts::sequencer_stake_config_account_id(),
                        sequencer_stake_program_id,
                    ),
                    Authority::None,
                ),
            ],
            BTreeMap::from([
                (genesis_stake_funding_account(), Nonce(funding_nonce)),
                (ownership_id, Nonce(0)),
            ]),
            sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                has_record: false,
                funding: genesis_stake_funding_account(),
                admission: Some(Admission {
                    possession,
                    approvals: Vec::new(),
                }),
            },
        )
        .expect("Failed to build genesis Stake message")
    }
}

/// Signs the founding sequencer at `index`'s genesis `Stake`, for an operator
/// producing their [`GenesisAction::StakeSequencer`] entry.
///
/// Signs with the ownership account's nonce-0 key, rotating to its nonce-1 key.
#[must_use]
pub fn sign_genesis_stake(
    index: usize,
    sequencer_key: SequencerKey,
    zone: &[u8; 32],
    ownership_secret: &PublicAccountSecret,
    minimum_stake: u128,
    possession: Vec<u8>,
) -> WitnessEntry {
    let owner = Signer::new(
        ownership_secret,
        Nonce(0),
        INITIAL_KEY_TYPE,
        INITIAL_KEY_TYPE,
    );
    let ownership_id = owner.account_id();
    let message = genesis_stake_message(
        index,
        sequencer_key,
        ownership_id,
        minimum_stake,
        possession,
    );
    let message_with_keys =
        genesis_stake_message_with_keys(&message, zone, ownership_id, owner.next());
    WitnessEntry {
        auth_data: owner.auth_data(&message_with_keys),
        next: owner.next(),
    }
}

/// The founding sequencers' `Stake`s, funded by a genesis deposit. Real
/// transactions, not raw state, so followers replay them instead of missing them.
fn build_stake_genesis_transactions(
    staked: &[FoundingStake],
    zone: &[u8; 32],
    salt: &[u8; 32],
    minimum_stake: u128,
) -> Vec<PublicTransaction> {
    if staked.is_empty() {
        return Vec::new();
    }
    assert!(
        staked.len() <= MAX_ENTRIES,
        "genesis stakes {} founders, above the config's limit of {MAX_ENTRIES}",
        staked.len()
    );

    let funding = DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key(
        &GENESIS_STAKE_FUNDING_KEY,
    )));
    let amount =
        BridgeAmount::try_from(minimum_stake).expect("minimum sequencer stake exceeds u64");

    // One deposit per stake, so no total has to fit a `BridgeAmount`. They precede the
    // stakes because each one funds the account the stakes draw on.
    let mut txs: Vec<_> = staked
        .iter()
        .map(|stake| {
            build_supply_account_genesis_transaction(
                &funding,
                amount,
                genesis_deposit_op_id(salt, stake.genesis_index),
            )
        })
        .collect();

    for (index, stake) in staked.iter().enumerate() {
        let ownership_id = stake.owner;
        let stake_message = genesis_stake_message(
            index,
            stake.key,
            ownership_id,
            minimum_stake,
            stake.possession.clone(),
        );
        let message_with_keys =
            genesis_stake_message_with_keys(&stake_message, zone, ownership_id, stake.entry.next);

        // Redundant with the authentication every tx gets, but names the entry.
        assert!(
            current_key(None, ownership_id, &stake.entry.auth_data)
                .and_then(|(current, signature)| authenticate(
                    &current,
                    &message_with_keys,
                    signature,
                    &stake.entry.next
                ))
                .is_ok(),
            "genesis stake signature does not match founding sequencer {index} ({})",
            hex::encode(stake.key)
        );
        assert!(
            possession_matches(stake.key, zone, ownership_id, &stake.possession),
            "genesis stake possession does not match founding sequencer {index} ({})",
            hex::encode(stake.key)
        );

        let funding_signer = genesis_stake_funding_signer(&stake_message);
        let funding_entry = WitnessEntry {
            auth_data: funding_signer.auth_data(&message_with_keys),
            next: funding_signer.next(),
        };
        // Witness entries follow `nonces` order.
        let stake_witness_set = lee::public_transaction::WitnessSet::from_raw_parts(
            BTreeMap::from([
                (genesis_stake_funding_account(), funding_entry),
                (ownership_id, stake.entry.clone()),
            ])
            .into_values()
            .collect(),
        );

        txs.push(PublicTransaction::new(stake_message, stake_witness_set));
    }

    txs
}

/// Op id of the `index`-th genesis allocation; the domain keeps it apart from L1 op ids, and the
/// salt gives each genesis with a deposit its own block hash, hence its own zone.
fn genesis_deposit_op_id(salt: &[u8; 32], index: u64) -> [u8; 32] {
    const DOMAIN: &[u8] = b"/LEZ/v0.4/GenesisDeposit";

    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(salt);
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

fn build_supply_account_genesis_transaction(
    recipient: &DepositRecipient,
    amount: BridgeAmount,
    op_id: [u8; 32],
) -> PublicTransaction {
    sequencer_bridge::deposit_tx(op_id, recipient.evidence(), amount)
        .expect("Failed to serialize genesis deposit instruction")
}

/// Sets the channel posting params in the `sequencer_stake` config account.
/// Unsigned and replayable.
fn build_init_channel_params_transaction(
    channel_params: ChannelParams,
    channel_id: [u8; 32],
    salt: [u8; 32],
) -> PublicTransaction {
    let config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    let message = Message::try_new(
        config,
        vec![(config, Authority::None)],
        BTreeMap::new(),
        sequencer_stake_core::Message::InitChannelParams {
            params: channel_params,
            channel_id,
            salt,
        },
    )
    .expect("Failed to build the InitChannelParams genesis message");
    PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    )
}

fn founding_stakes(genesis: &[GenesisAction]) -> Vec<FoundingStake> {
    genesis
        .iter()
        .enumerate()
        .filter_map(|(index, action)| match action {
            GenesisAction::StakeSequencer {
                sequencer_key,
                ownership_id,
                stake_entry,
                possession,
            } => {
                let index = u64::try_from(index).expect("genesis action count fits in u64");
                Some(FoundingStake {
                    genesis_index: index,
                    key: *sequencer_key,
                    owner: *ownership_id,
                    entry: stake_entry.clone(),
                    possession: possession.clone(),
                })
            }
            GenesisAction::SupplyAccount { .. } => None,
        })
        .collect()
}

/// `SupplyAccount` actions funding `testnet_initial_state`'s test accounts.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn test_account_supplies() -> Vec<GenesisAction> {
    testnet_initial_state::initial_pub_accounts_private_keys()
        .iter()
        .zip(testnet_initial_state::initial_public_user_accounts())
        .map(|(keys, funded)| GenesisAction::SupplyAccount {
            recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key(
                &keys.secret,
            ))),
            balance: BridgeAmount::try_from(funded.balance)
                .expect("a test balance is in the bridge's range"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use lee::{signature::initial_key, test_utils::TestSigner};
    use testnet_initial_state::{initial_pub_accounts_private_keys, initial_public_user_accounts};

    use super::*;

    const CHANNEL_ID: [u8; 32] = [1; 32];

    fn spec(salt: [u8; 32]) -> GenesisSpec {
        GenesisSpec {
            channel_id: CHANNEL_ID,
            salt,
            channel_params: ChannelParams {
                minimum_sequencer_stake: system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
                posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
                posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
                max_block_size: system_accounts::DEFAULT_MAX_BLOCK_SIZE,
                finality_depth: system_accounts::DEFAULT_FINALITY_DEPTH,
            },
            actions: std::iter::once(GenesisAction::SupplyAccount {
                recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key(
                    &PublicAccountSecret::new([3; 32]),
                ))),
                balance: BridgeAmount::try_from(10_u128).unwrap(),
            })
            .chain(test_account_supplies())
            .collect(),
        }
    }

    fn transfer_in(zone: &[u8; 32]) -> PublicTransaction {
        let accounts = initial_public_user_accounts();
        let LeeTransaction::Public(tx) =
            common::test_utils::create_transaction_native_token_transfer_in(
                zone,
                accounts[0].account_id,
                0,
                accounts[1].account_id,
                1,
                &TestSigner::from(&initial_pub_accounts_private_keys()[0].secret),
            )
        else {
            unreachable!("a native transfer is public")
        };
        tx
    }

    #[test]
    fn a_new_salt_on_the_same_channel_is_a_new_zone_refusing_the_old_signatures() {
        let (_, mut first, _) = genesis_block_and_state(&spec([1; 32]));
        let (_, mut second, _) = genesis_block_and_state(&spec([2; 32]));
        assert_ne!(first.zone(), second.zone());

        let signed_for_first = transfer_in(&first.zone());
        assert!(
            second
                .transition_from_public_transaction(&signed_for_first, 1, 0)
                .is_err()
        );
        first
            .transition_from_public_transaction(&signed_for_first, 1, 0)
            .expect("the transfer is valid in the zone it is signed for");
    }

    #[test]
    fn genesis_writes_its_salt_into_the_stake_config() {
        let (_, state, _) = genesis_block_and_state(&spec([7; 32]));
        let config = sequencer_stake_core::SequencerStakeConfig::from_bytes(
            state
                .get_account_by_id(system_accounts::sequencer_stake_config_account_id())
                .data
                .actor_state(programs::sequencer_stake_account_id()),
        )
        .expect("genesis writes the stake config");

        assert_eq!(
            (config.channel_id, config.salt),
            (Some(CHANNEL_ID), [7; 32])
        );
    }

    #[test]
    #[should_panic(expected = "genesis stakes 11 founders, above the config's limit of 10")]
    fn genesis_refuses_more_founders_than_the_config_holds() {
        let mut spec = spec([1; 32]);
        let minimum_stake = spec.channel_params.minimum_sequencer_stake;
        spec.actions.extend((0..=MAX_ENTRIES).map(|index| {
            let seed = u8::try_from(index).unwrap().wrapping_add(0x20);
            founding_stake(
                index,
                &[seed; 32],
                &CHANNEL_ID,
                &PublicAccountSecret::new([seed; 32]),
                minimum_stake,
            )
        }));
        let _genesis = genesis_block_and_state(&spec);
    }

    #[test]
    fn a_follower_replaying_genesis_enters_the_founders_zone() {
        let (block, founder, _) = genesis_block_and_state(&spec([1; 32]));
        let mut follower = build_initial_state(CHANNEL_ID);
        chain_state::apply_block(None, &block, &mut follower).expect("genesis applies");

        assert_ne!(follower.zone(), CHANNEL_ID);
        assert_eq!(follower.zone(), founder.zone());
        assert!(follower == founder);
    }
}
