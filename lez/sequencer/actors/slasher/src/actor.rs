use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use anyhow::Context as _;
use common::transaction::LeeTransaction;
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use lee::{
    AccountId, Actor, PublicAccountEvidence, PublicTransaction,
    public_transaction::Message as LeeMessage,
};
use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;
use sequencer_stake_core::{
    SequencerKey, SequencerStakeConfig, SlashApproval, slash_approval_threshold,
};
use sequencer_storage_actor::protocol::{Get, Store};
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

use crate::{
    Result, SlasherActorTrait,
    error::Error,
    protocol::{
        Approval, Offence, Propose, Report, ReportedOffence, SetApprovalPublisher, SetCommittee,
    },
    storage::{Approvals, SlashRecord, SlasherStorage, StakeSignature},
};

/// Cap on signatures kept per offence.
const MAX_APPROVERS_PER_OFFENCE: usize = 64;
/// Cap on distinct offences not in `found` held in `early`, which are still only a peer's word.
const MAX_EARLY_OFFENCES: usize = 64;
/// Least time between re-sends of own approval of a pending offence.
const REPUBLISH_AFTER: Duration = Duration::from_secs(120);

pub struct SlasherActor<S: SlasherStorage> {
    storage_ref: ActorRef<S>,
    /// Signs this node's approval of a slash.
    approver: Ed25519Key,
    own_key: SequencerKey,
    /// The channel every approval is signed over.
    channel_id: [u8; 32],
    /// Never pruned: an offending key stays liable for good.
    found: BTreeSet<Offence>,
    /// Peer approvals, for offences in `found` only.
    approvals: Approvals,
    /// Approvals that arrived before this node followed the offence itself, or
    /// before it had a committee to screen them against, or while the offender
    /// holds no stake to check them against. In memory only: the
    /// offences are unverified and must not reach disk. Those that arrived before
    /// the first committee are unverified too, as only it names the salt they sign.
    early: Approvals,
    /// The committee approvals are screened against, refreshed every `Propose`.
    /// `None` until [`SetCommittee`] or [`Propose`] brings the first one.
    config: Option<SequencerStakeConfig>,
    /// Where own approvals go. `None` until gossip is up, or when it is off.
    publisher: Option<mpsc::Sender<Approval>>,
    /// When own approval of each offence was last published.
    published: BTreeMap<Offence, Instant>,
    republish_after: Duration,
}

impl<S: SlasherStorage> SlasherActor<S> {
    /// Restores the persisted record, empty if none was written. Approvals are
    /// held until [`SetCommittee`] or [`Propose`] brings a committee to screen
    /// them against.
    pub async fn load(
        storage_ref: ActorRef<S>,
        approver: Ed25519Key,
        channel_id: [u8; 32],
    ) -> Self {
        let (found, approvals) = storage_ref
            .ask(Get::<SlashRecord>::default())
            .await
            .expect("Failed to read the slash record from store")
            .map_or_else(Default::default, |SlashRecord { found, approvals }| {
                (found, approvals)
            });
        let own_key = SequencerKey::new(approver.public_key().to_bytes())
            .expect("a channel signing public key is a valid Ed25519 public key");

        Self {
            storage_ref,
            approver,
            own_key,
            channel_id,
            found,
            approvals,
            early: Approvals::new(),
            config: None,
            publisher: None,
            published: BTreeMap::new(),
            republish_after: REPUBLISH_AFTER,
        }
    }

    /// Fatal on failure: the checkpoint is about to move past the offence.
    async fn persist(&self) -> Result<()> {
        let record = SlashRecord {
            found: self.found.clone(),
            approvals: self.approvals.clone(),
        };
        self.storage_ref.ask(Store::from_value(record)).await?;

        Ok(())
    }

    /// `None` while the offender has no stake to slash.
    fn own_approval(&self, offence: Offence, config: &SequencerStakeConfig) -> Option<Approval> {
        let serial = config.entries.get(&offence.offender)?.serial;
        let message = sequencer_stake_core::slash_approval_message(
            self.channel_id,
            config.salt,
            offence.offender,
            serial,
            offence.inscription,
        );

        Some(Approval {
            offence,
            signer: self.own_key,
            serial,
            signature: self.approver.sign_payload(&message).to_bytes(),
        })
    }

    /// Accredited signers in `signers` whose held serial is the offender's stake in `config`.
    fn current_stake_signers<'config>(
        config: &'config SequencerStakeConfig,
        offence: &Offence,
        signers: &'config BTreeMap<SequencerKey, StakeSignature>,
    ) -> impl Iterator<Item = (&'config SequencerKey, &'config StakeSignature)> {
        let serial = config
            .entries
            .get(&offence.offender)
            .map(|entry| entry.serial);
        signers.iter().filter(move |(signer, held)| {
            Some(held.serial) == serial && config.is_accredited_committee_member(signer)
        })
    }

    /// This node's approval plus the accredited peer ones. Signers are
    /// distinct: own key never enters `approvals`.
    fn approvals_for(
        &self,
        offence: &Offence,
        config: &SequencerStakeConfig,
    ) -> Vec<SlashApproval> {
        let approval = |signer, signature: &[u8; 64]| SlashApproval {
            signer,
            signature: signature.to_vec(),
        };
        let own = self.own_approval(*offence, config);
        let collected = self
            .approvals
            .get(offence)
            .into_iter()
            .flat_map(|signers| Self::current_stake_signers(config, offence, signers))
            .map(|(signer, held)| approval(*signer, &held.signature));

        own.iter()
            .map(|own| approval(own.signer, &own.signature))
            .chain(collected)
            .collect()
    }

    /// Buffers an approval that cannot be screened yet: see `early`.
    /// A full buffer drops the newcomer rather than evicting a signature held.
    fn hold_early(&mut self, offence: Offence, signer: SequencerKey, approval: StakeSignature) {
        let unfound = |held: &Offence| !self.found.contains(held);
        // Junk for offences never found cannot crowd out a followed one.
        if unfound(&offence)
            && !self.early.contains_key(&offence)
            && self.early.keys().filter(|held| unfound(held)).count() >= MAX_EARLY_OFFENCES
        {
            return;
        }
        let signers = self.early.entry(offence).or_default();
        if signers.len() >= MAX_APPROVERS_PER_OFFENCE && !signers.contains_key(&signer) {
            return;
        }
        signers.insert(signer, approval);
    }

    /// Moves buffered approvals that now count into `approvals`. Returns whether it changed.
    fn drain_early(&mut self, config: &SequencerStakeConfig) -> bool {
        // Approvals from before the first committee are verified once, against its salt.
        let unverified = self.config.is_none();
        let channel_id = self.channel_id;
        let signs = |offence: &Offence, signer: &SequencerKey, held: &StakeSignature| {
            Approval {
                offence: *offence,
                signer: *signer,
                serial: held.serial,
                signature: held.signature,
            }
            .verify(channel_id, config.salt)
        };
        for (offence, signers) in &mut self.early {
            signers.retain(|signer, held| {
                config.is_accredited_committee_member(signer)
                    && (!unverified || signs(offence, signer, held))
            });
        }
        self.early.retain(|_, signers| !signers.is_empty());
        let mut moved = false;
        if unverified {
            for (offence, signers) in &mut self.approvals {
                let before = signers.len();
                signers.retain(|signer, held| signs(offence, signer, held));
                moved |= signers.len() != before;
            }
        }
        // An offender with no entry yet keeps its buffer for the config that holds its next stake.
        let ready: Vec<Offence> = self
            .early
            .keys()
            .filter(|offence| {
                self.found.contains(offence) && config.entries.contains_key(&offence.offender)
            })
            .copied()
            .collect();

        for offence in ready {
            let (Some(signers), Some(entry)) = (
                self.early.remove(&offence),
                config.entries.get(&offence.offender),
            ) else {
                continue;
            };
            let stored = self.approvals.entry(offence).or_default();
            for (signer, held) in signers {
                if held.serial != entry.serial
                    || stored
                        .get(&signer)
                        .is_some_and(|stored| stored.serial == entry.serial)
                    || (stored.len() >= MAX_APPROVERS_PER_OFFENCE && !stored.contains_key(&signer))
                {
                    continue;
                }
                stored.insert(signer, held);
                moved = true;
            }
        }

        moved
    }

    /// Screens against `config` from here on, and promotes whatever early
    /// approvals it accredits.
    async fn adopt_config(&mut self, config: SequencerStakeConfig) {
        // Ahead of the accreditation gate, so a key not accredited yet still
        // collects what its peers sent.
        let moved = self.drain_early(&config);
        let serial = |held: &SequencerStakeConfig, offence: &Offence| {
            held.entries
                .get(&offence.offender)
                .map(|entry| entry.serial)
        };
        // Offences this node could not sign for under the previous config are announced now.
        let unannounced: Vec<Offence> = self
            .found
            .iter()
            .filter(|offence| {
                self.config
                    .as_ref()
                    .is_none_or(|previous| serial(previous, offence) != serial(&config, offence))
            })
            .copied()
            .collect();
        // Kept so the next inbound approval can be screened on arrival.
        self.config = Some(config);
        for offence in unannounced {
            self.publish_own(offence);
        }

        if moved && let Err(err) = self.persist().await {
            warn!(error = %err, "Failed to persist drained slash approvals");
        }
    }

    /// Publishes this node's approval of `offence`, once a committee names the salt to sign.
    fn publish_own(&mut self, offence: Offence) {
        if let Some(approval) = self
            .config
            .as_ref()
            .and_then(|config| self.own_approval(offence, config))
            && self.publish(approval)
        {
            self.published.insert(offence, Instant::now());
        }
    }

    /// Publishes own approval again, for each staked offender, of the offence with the most
    /// accredited approvals held when it was not sent lately, so a peer that missed it heals.
    fn republish_stale(&mut self) {
        if self
            .publisher
            .as_ref()
            .is_none_or(|publisher| publisher.is_closed() || publisher.capacity() == 0)
        {
            return;
        }
        let Some(config) = self
            .config
            .as_ref()
            .filter(|config| config.is_accredited_committee_member(&self.own_key))
        else {
            return;
        };
        self.published
            .retain(|offence, _| config.entries.contains_key(&offence.offender));
        let held = |offence: &Offence| {
            self.approvals.get(offence).map_or(0, |signers| {
                Self::current_stake_signers(config, offence, signers).count()
            })
        };
        let mut best: BTreeMap<SequencerKey, Offence> = BTreeMap::new();
        for offence in self
            .found
            .iter()
            .filter(|offence| config.entries.contains_key(&offence.offender))
        {
            best.entry(offence.offender)
                .and_modify(|chosen| {
                    if held(offence) > held(chosen) {
                        *chosen = *offence;
                    }
                })
                .or_insert(*offence);
        }
        // Offences never sent go out too, whichever one is chosen.
        let unsent = self.found.iter().filter(|offence| {
            config.entries.contains_key(&offence.offender) && !self.published.contains_key(offence)
        });
        let stale: BTreeSet<Offence> = best
            .into_values()
            .filter(|offence| {
                self.published
                    .get(offence)
                    .is_some_and(|at| at.elapsed() >= self.republish_after)
            })
            .chain(unsent.copied())
            .collect();
        for offence in stale {
            self.publish_own(offence);
        }
    }

    /// Best effort: without gossip this node only ever has its own approval.
    fn publish(&self, approval: Approval) -> bool {
        let Some(publisher) = &self.publisher else {
            return false;
        };
        let sent = publisher.try_send(approval).is_ok();
        if !sent {
            debug!("Dropped an outbound slash approval");
        }
        sent
    }
}

impl<S: SlasherStorage> SlasherActorTrait for SlasherActor<S> {}

impl<S: SlasherStorage> kameo::Actor for SlasherActor<S> {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self> {
        Ok(args)
    }
}

impl<S: SlasherStorage> Message<Report> for SlasherActor<S> {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        Report { offences }: Report,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let mut added = Vec::new();
        for ReportedOffence {
            signer,
            inscription,
            fault,
        } in offences
        {
            let Some(offender) = SequencerKey::new(signer) else {
                warn!(
                    inscription = %hex::encode(inscription),
                    ?fault,
                    "Offending inscription signed by an invalid key"
                );
                continue;
            };
            error!(
                inscription = %hex::encode(inscription),
                ?fault,
                offender = %hex::encode(offender),
                "Offending inscription"
            );
            let offence = Offence {
                offender,
                inscription,
            };
            if self.found.insert(offence) {
                added.push(offence);
            }
        }

        if added.is_empty() {
            return Ok(());
        }
        self.persist().await?;
        for offence in added {
            self.publish_own(offence);
        }

        Ok(())
    }
}

impl<S: SlasherStorage> Message<Propose> for SlasherActor<S> {
    type Reply = Vec<LeeTransaction>;

    async fn handle(
        &mut self,
        Propose { config }: Propose,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.adopt_config(config).await;
        self.republish_stale();
        let Some(committee) = &self.config else {
            return Vec::new();
        };

        // Only an accredited key's approval counts.
        if !committee.is_accredited_committee_member(&self.own_key) {
            return Vec::new();
        }

        let threshold = slash_approval_threshold(committee.accredited_committee_members_count());
        let mut proposed = Vec::new();
        // One burn takes the whole stake, so keep one offence per offender.
        let mut proposed_for = BTreeSet::new();
        for offence in &self.found {
            if proposed_for.contains(&offence.offender) {
                continue;
            }
            let Some(entry) = committee.entries.get(&offence.offender) else {
                continue;
            };
            let mut approvals = self.approvals_for(offence, committee);
            if approvals.len() < threshold {
                continue;
            }
            // A threshold's worth is all `Slash` needs; each extra costs a signature check in the
            // guest without adding authority. This node's own approval comes first and stays.
            approvals.truncate(threshold);
            match build_slash_tx(entry.account_id, offence, approvals) {
                Ok(tx) => {
                    proposed.push(tx);
                    proposed_for.insert(offence.offender);
                }
                Err(err) => warn!(
                    error = format_args!("{err:#}"),
                    "Failed to build a Slash tx"
                ),
            }
        }

        proposed
    }
}

impl<S: SlasherStorage> Message<SetCommittee> for SlasherActor<S> {
    type Reply = ();

    async fn handle(
        &mut self,
        SetCommittee(config): SetCommittee,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.adopt_config(config).await;
        self.republish_stale();
    }
}

impl<S: SlasherStorage> Message<Approval> for SlasherActor<S> {
    type Reply = ();

    async fn handle(&mut self, msg: Approval, _ctx: &mut Context<Self, Self::Reply>) {
        if msg.signer == self.own_key {
            return;
        }
        // Ahead of the signature check, so a junk key buys no verification.
        if self
            .config
            .as_ref()
            .is_some_and(|config| !config.is_accredited_committee_member(&msg.signer))
        {
            return;
        }
        // A peer is trusted for its signature, never for the offence itself.
        // An unheld stake is compared with the held serial when the approval is used.
        if let Some(config) = &self.config
            && (config
                .entries
                .get(&msg.offence.offender)
                .is_some_and(|entry| entry.serial != msg.serial)
                || !msg.verify(self.channel_id, config.salt))
        {
            return;
        }
        let Approval {
            offence,
            signer,
            serial,
            signature,
        } = msg;
        let held = StakeSignature { serial, signature };

        // Not followed here yet, or no committee to screen it against, so hold
        // it: nothing would re-send it.
        let Some(config) = &self.config else {
            self.hold_early(offence, signer, held);
            return;
        };
        if !self.found.contains(&offence) {
            self.hold_early(offence, signer, held);
            return;
        }

        // Replaced only by a signature over another stake, so fresh signatures cost no writes.
        if let Some(stored) = self
            .approvals
            .get(&offence)
            .and_then(|signers| signers.get(&signer))
        {
            if stored.serial == serial {
                return;
            }
            if !config.entries.contains_key(&offence.offender) {
                // May sign the stake to come; held in memory so a replacement cannot force writes.
                self.hold_early(offence, signer, held);
                return;
            }
        }
        let signers = self.approvals.entry(offence).or_default();
        if signers.len() >= MAX_APPROVERS_PER_OFFENCE && !signers.contains_key(&signer) {
            return;
        }
        signers.insert(signer, held);

        if let Err(err) = self.persist().await {
            warn!(error = %err, "Failed to persist a peer's slash approval");
        }
        // The peer may have dropped our earlier approval, so send a fresh one.
        self.publish_own(offence);
    }
}

impl<S: SlasherStorage> Message<SetApprovalPublisher> for SlasherActor<S> {
    type Reply = ();

    async fn handle(
        &mut self,
        SetApprovalPublisher(publisher): SetApprovalPublisher,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.publisher = Some(publisher);
        // Gossip comes up late, so restored offences were never announced.
        let found: Vec<Offence> = self.found.iter().copied().collect();
        for offence in found {
            self.publish_own(offence);
        }
    }
}

// No witness set: the approvals are the authorization.
pub fn build_slash_tx(
    ownership_id: AccountId,
    offence: &Offence,
    approvals: Vec<SlashApproval>,
) -> anyhow::Result<LeeTransaction> {
    let program_id = programs::sequencer_stake_account_id();
    let config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        program_id,
    );
    let message = LeeMessage {
        admission_evidence: vec![PublicAccountEvidence::Pda {
            program: program_id,
            seed: sequencer_stake_core::slash_sink_seed(),
        }],
        ..LeeMessage::try_new(
            config,
            vec![
                (config, lee::Authority::None),
                (
                    Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                    lee::Authority::None,
                ),
                (
                    Actor::native_balance(sequencer_stake_core::slash_sink_account_id(program_id)),
                    lee::Authority::None,
                ),
            ],
            std::collections::BTreeMap::new(),
            sequencer_stake_core::Message::Slash {
                sequencer_key: offence.offender,
                inscription: offence.inscription,
                approvals,
            },
        )
        .context("Failed to build a Slash message")?
    };

    Ok(LeeTransaction::Public(PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kameo::actor::Spawn as _;
    use sequencer_stake_core::{PendingUnstake, SequencerEntry, SequencerStakeConfig};
    use sequencer_storage_actor::{
        encoding::SingletonKey,
        mock::{MockStorageActor, StoredValues},
    };

    use super::*;

    const CHANNEL: [u8; 32] = [1; 32];
    const SALT: [u8; 32] = [9; 32];
    const INSCRIPTION: [u8; 32] = [7; 32];
    const PEER_SECRET: [u8; 32] = [6; 32];
    const SECOND_PEER_SECRET: [u8; 32] = [2; 32];
    const FULL_UNSTAKE: PendingUnstake = PendingUnstake {
        amount: 1,
        destination: AccountId::new([8; 32]),
    };

    type Slasher = ActorRef<SlasherActor<MockStorageActor>>;

    fn storage() -> ActorRef<MockStorageActor> {
        MockStorageActor::spawn(MockStorageActor::new())
    }

    fn offender_signing_key() -> Ed25519Key {
        Ed25519Key::from_bytes(&[3; 32])
    }

    fn offender() -> SequencerKey {
        SequencerKey::new(offender_signing_key().public_key().to_bytes()).expect("valid key")
    }

    fn second_offender_signing_key() -> Ed25519Key {
        Ed25519Key::from_bytes(&[4; 32])
    }

    fn second_offender() -> SequencerKey {
        SequencerKey::new(second_offender_signing_key().public_key().to_bytes()).expect("valid key")
    }

    fn approver_signing_key() -> Ed25519Key {
        Ed25519Key::from_bytes(&[5; 32])
    }

    fn peer() -> SequencerKey {
        SequencerKey::new(Ed25519Key::from_bytes(&PEER_SECRET).public_key().to_bytes())
            .expect("valid key")
    }

    fn second_peer() -> SequencerKey {
        SequencerKey::new(
            Ed25519Key::from_bytes(&SECOND_PEER_SECRET)
                .public_key()
                .to_bytes(),
        )
        .expect("valid key")
    }

    /// Three keys: `slash_approval_threshold` asks two of them.
    fn committee() -> SequencerStakeConfig {
        config_staking(&[approver(), offender(), peer()])
    }

    /// Four keys with the peer released, so the three left still clear the bar.
    fn committee_with_the_peer_leaving() -> SequencerStakeConfig {
        let mut config = config_staking(&[approver(), offender(), peer(), second_peer()]);
        config
            .entries
            .get_mut(&peer())
            .expect("the peer is staked")
            .pending_unstake = Some(FULL_UNSTAKE);

        config
    }

    fn approver() -> SequencerKey {
        SequencerKey::new(approver_signing_key().public_key().to_bytes()).expect("valid key")
    }

    /// Handed the whole committee accredited; a narrower `Propose` replaces it.
    async fn slasher(approver: Ed25519Key) -> Slasher {
        let own = SequencerKey::new(approver.public_key().to_bytes()).expect("valid key");
        let slasher = slasher_without_committee(approver).await;
        refresh(
            &slasher,
            config_staking(&[own, offender(), peer(), second_peer()]),
        )
        .await;

        slasher
    }

    /// Not handed a committee yet, as while the executor bootstraps.
    async fn slasher_without_committee(approver: Ed25519Key) -> Slasher {
        SlasherActor::spawn(SlasherActor::load(storage(), approver, CHANNEL).await)
    }

    fn signed_by(key: &Ed25519Key, inscription: [u8; 32]) -> ReportedOffence {
        ReportedOffence {
            signer: key.public_key().to_bytes(),
            inscription,
            fault: crate::protocol::Fault::NotABlock,
        }
    }

    fn signed_by_offender(inscription: [u8; 32]) -> ReportedOffence {
        signed_by(&offender_signing_key(), inscription)
    }

    async fn report(slasher: &Slasher, offences: Vec<ReportedOffence>) {
        slasher
            .ask(Report { offences })
            .await
            .expect("the report should persist");
    }

    /// A config accrediting every key with a stake to burn.
    fn config_staking(keys: &[SequencerKey]) -> SequencerStakeConfig {
        SequencerStakeConfig {
            next_serial: 0,
            channel_params: Some(sequencer_stake_core::ChannelParams {
                minimum_sequencer_stake: 1,
                posting_timeframe: 300,
                posting_timeout: 25,
                max_block_size: 1 << 20,
                finality_depth: 5,
            }),
            channel_id: Some(CHANNEL),
            salt: SALT,
            entries: keys
                .iter()
                .map(|key| {
                    (
                        *key,
                        SequencerEntry {
                            serial: 0,
                            account_id: AccountId::new([8; 32]),
                            total_staked: 1,
                            pending_unstake: None,
                        },
                    )
                })
                .collect(),
            params_votes: BTreeMap::new(),
            slashed: std::collections::BTreeSet::new(),
        }
    }

    async fn refresh(slasher: &Slasher, config: SequencerStakeConfig) {
        slasher
            .tell(SetCommittee(config))
            .await
            .expect("the slasher should accept a committee");
    }

    async fn propose(slasher: &Slasher, config: SequencerStakeConfig) -> Vec<LeeTransaction> {
        slasher
            .ask(Propose { config })
            .await
            .expect("the proposal should reply")
    }

    /// A peer's approval of `offender`'s `inscription`, signed by `secret`.
    fn peer_approval(secret: [u8; 32], inscription: [u8; 32]) -> Approval {
        approval_of(secret, offender(), inscription)
    }

    /// A peer's approval of `offender`'s `inscription`, signed by `secret`.
    fn approval_of(secret: [u8; 32], offender: SequencerKey, inscription: [u8; 32]) -> Approval {
        approval_under(SALT, secret, offender, inscription)
    }

    /// [`approval_of`], signed for the genesis with `salt`.
    fn approval_under(
        salt: [u8; 32],
        secret: [u8; 32],
        offender: SequencerKey,
        inscription: [u8; 32],
    ) -> Approval {
        approval_of_serial(salt, secret, offender, inscription, 0)
    }

    fn approval_of_serial(
        salt: [u8; 32],
        secret: [u8; 32],
        offender: SequencerKey,
        inscription: [u8; 32],
        serial: u64,
    ) -> Approval {
        let key = Ed25519Key::from_bytes(&secret);
        let offence = Offence {
            offender,
            inscription,
        };
        let message = sequencer_stake_core::slash_approval_message(
            CHANNEL,
            salt,
            offence.offender,
            serial,
            offence.inscription,
        );

        Approval {
            offence,
            signer: SequencerKey::new(key.public_key().to_bytes()).expect("valid key"),
            serial,
            signature: key.sign_payload(&message).to_bytes(),
        }
    }

    async fn publisher(slasher: &Slasher) -> mpsc::Receiver<Approval> {
        let (tx, rx) = mpsc::channel(8);
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");
        rx
    }

    fn drain(published: &mut mpsc::Receiver<Approval>) -> Vec<Approval> {
        std::iter::from_fn(|| published.try_recv().ok()).collect()
    }

    async fn send(slasher: &Slasher, approval: Approval) {
        slasher
            .tell(approval)
            .await
            .expect("the slasher should accept an approval");
    }

    /// The approvals the one proposed tx carries.
    fn approvals_in(txs: &[LeeTransaction]) -> Vec<SequencerKey> {
        signed_approvals_in(txs)
            .into_iter()
            .map(|approval| approval.signer)
            .collect()
    }

    fn signed_approvals_in(txs: &[LeeTransaction]) -> Vec<SlashApproval> {
        let [LeeTransaction::Public(tx)] = txs else {
            panic!("expected exactly one public slash transaction");
        };
        let sequencer_stake_core::Message::Slash { approvals, .. } =
            borsh::from_slice(&tx.message().execution.root.message)
                .expect("the message should decode")
        else {
            panic!("expected a Slash message");
        };

        approvals
    }

    #[tokio::test]
    async fn a_reported_offence_becomes_a_slash_candidate() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        assert_eq!(propose(&slasher, committee()).await.len(), 1);
    }

    #[tokio::test]
    async fn nothing_is_proposed_for_an_empty_report() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, Vec::new()).await;

        assert!(
            propose(&slasher, config_staking(&[approver(), offender()]))
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn one_offender_yields_one_slash_however_many_offences() {
        let slasher = slasher(approver_signing_key()).await;
        report(
            &slasher,
            vec![signed_by_offender(INSCRIPTION), signed_by_offender([9; 32])],
        )
        .await;
        // Both offences clear the bar, so only the dedup can hold one back.
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        send(&slasher, peer_approval(PEER_SECRET, [9; 32])).await;

        // The first burn takes everything, so the second would only abort.
        assert_eq!(propose(&slasher, committee()).await.len(), 1);
    }

    #[tokio::test]
    async fn each_offender_yields_one_slash_whatever_the_offence_order() {
        let slasher = slasher(approver_signing_key()).await;
        // Interleaved by inscription, so ordering `found` on anything but the
        // offender splits the first offender's two offences around the second's.
        report(
            &slasher,
            vec![
                signed_by(&offender_signing_key(), [1; 32]),
                signed_by(&second_offender_signing_key(), [5; 32]),
                signed_by(&offender_signing_key(), [9; 32]),
            ],
        )
        .await;

        send(&slasher, peer_approval(PEER_SECRET, [1; 32])).await;
        send(&slasher, peer_approval(PEER_SECRET, [9; 32])).await;
        send(
            &slasher,
            approval_of(PEER_SECRET, second_offender(), [5; 32]),
        )
        .await;

        // Both offenders keep an entry to burn, but neither is accredited, so
        // the approver and the peer are the whole committee that counts.
        let mut config = config_staking(&[approver(), peer(), offender(), second_offender()]);
        for offender in [offender(), second_offender()] {
            config
                .entries
                .get_mut(&offender)
                .expect("the offender is staked")
                .pending_unstake = Some(FULL_UNSTAKE);
        }

        assert_eq!(
            propose(&slasher, config).await.len(),
            2,
            "one slash per offender, not one per offence"
        );
    }

    #[tokio::test]
    async fn an_unaccredited_approver_proposes_nothing() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        assert!(
            propose(&slasher, config_staking(&[offender()]))
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_offender_with_nothing_left_to_burn_is_no_candidate() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        assert!(
            propose(&slasher, config_staking(&[approver()]))
                .await
                .is_empty()
        );
    }
    #[tokio::test]
    async fn a_peer_approval_carries_a_three_key_committee_over_the_threshold() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        assert!(
            propose(&slasher, committee()).await.is_empty(),
            "one approval is under a three-key committee's threshold"
        );

        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        let proposed = propose(&slasher, committee()).await;

        assert_eq!(approvals_in(&proposed), vec![approver(), peer()]);
    }

    #[tokio::test]
    async fn a_slash_carries_only_a_threshold_of_approvals() {
        const MORE_PEER_SECRETS: [[u8; 32]; 2] = [[8; 32], [9; 32]];
        let more_peers = MORE_PEER_SECRETS.map(|secret| {
            SequencerKey::new(Ed25519Key::from_bytes(&secret).public_key().to_bytes())
                .expect("valid key")
        });
        // Six keys: the threshold is four, and five of them (all but the offender) approve.
        let committee = config_staking(&[
            approver(),
            offender(),
            peer(),
            second_peer(),
            more_peers[0],
            more_peers[1],
        ]);
        let slasher = slasher(approver_signing_key()).await;
        refresh(&slasher, committee.clone()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        for secret in [PEER_SECRET, SECOND_PEER_SECRET]
            .into_iter()
            .chain(MORE_PEER_SECRETS)
        {
            send(&slasher, peer_approval(secret, INSCRIPTION)).await;
        }

        let approvals = approvals_in(&propose(&slasher, committee).await);

        assert_eq!(approvals.len(), 4, "exactly a threshold of approvals");
        assert_eq!(approvals[0], approver(), "this node's own approval stays");
    }

    #[tokio::test]
    async fn an_approval_that_arrives_before_this_node_follows_the_offence_still_counts() {
        let slasher = slasher(approver_signing_key()).await;

        // Peers routinely announce before this node reports the same offence.
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        assert_eq!(
            propose(&slasher, committee()).await.len(),
            1,
            "an approval held from before the report must count once it lands"
        );
    }

    #[tokio::test]
    async fn a_held_approval_alone_is_not_an_offence() {
        let slasher = slasher(approver_signing_key()).await;

        // Never reported here, so the offence is only a peer's word.
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        assert!(
            propose(&slasher, committee()).await.is_empty(),
            "a peer is not trusted for the offence, only for its signature"
        );
    }

    #[tokio::test]
    async fn an_approval_whose_signature_does_not_verify_is_dropped() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        // Signed over one inscription, then claimed over the reported one.
        let mut forged = peer_approval(PEER_SECRET, [9; 32]);
        forged.offence.inscription = INSCRIPTION;
        send(&slasher, forged).await;

        assert!(propose(&slasher, committee()).await.is_empty());
    }

    #[tokio::test]
    async fn an_approval_for_another_stake_of_the_offender_is_dropped() {
        let slasher = slasher(approver_signing_key()).await;
        let mut published = publisher(&slasher).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        drain(&mut published);

        send(
            &slasher,
            approval_of_serial(SALT, PEER_SECRET, offender(), INSCRIPTION, 1),
        )
        .await;
        report(&slasher, Vec::new()).await;

        assert!(drain(&mut published).is_empty(), "nothing was answered");
        assert!(propose(&slasher, committee()).await.is_empty());
    }

    #[tokio::test]
    async fn own_approval_of_a_waiting_offence_is_not_published_again_while_fresh() {
        let slasher = slasher(approver_signing_key()).await;
        let mut published = publisher(&slasher).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        drain(&mut published);

        assert!(propose(&slasher, committee()).await.is_empty());

        assert!(drain(&mut published).is_empty());
    }

    /// Republishes on every round.
    async fn eager_slasher(config: SequencerStakeConfig) -> (Slasher, mpsc::Receiver<Approval>) {
        let mut actor = SlasherActor::load(storage(), approver_signing_key(), CHANNEL).await;
        actor.republish_after = Duration::ZERO;
        let slasher = SlasherActor::spawn(actor);
        refresh(&slasher, config).await;
        let published = publisher(&slasher).await;

        (slasher, published)
    }

    #[tokio::test]
    async fn own_approval_of_a_waiting_offence_is_published_again_once_stale() {
        let (slasher, mut published) = eager_slasher(committee()).await;
        report(
            &slasher,
            vec![signed_by_offender(INSCRIPTION), signed_by_offender([8; 32])],
        )
        .await;
        drain(&mut published);

        assert!(propose(&slasher, committee()).await.is_empty());

        let again = drain(&mut published);
        assert_eq!(again.len(), 1, "one offence per offender");
        assert_eq!(again[0].offence.inscription, INSCRIPTION);
        assert!(again[0].verify(CHANNEL, SALT));
    }

    #[tokio::test]
    async fn the_offence_peers_approved_is_the_one_published_again() {
        let four = config_staking(&[approver(), offender(), peer(), second_peer()]);
        let (slasher, mut published) = eager_slasher(four.clone()).await;
        let later = [8; 32];
        report(
            &slasher,
            vec![signed_by_offender(INSCRIPTION), signed_by_offender(later)],
        )
        .await;
        send(&slasher, peer_approval(PEER_SECRET, later)).await;
        report(&slasher, Vec::new()).await;
        drain(&mut published);

        assert!(propose(&slasher, four).await.is_empty());

        let again = drain(&mut published);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].offence.inscription, later);
    }

    #[tokio::test]
    async fn approvals_of_an_earlier_stake_do_not_choose_the_offence_published_again() {
        let four = config_staking(&[approver(), offender(), peer(), second_peer()]);
        let (slasher, mut published) = eager_slasher(four.clone()).await;
        let later = [8; 32];
        report(
            &slasher,
            vec![signed_by_offender(INSCRIPTION), signed_by_offender(later)],
        )
        .await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        send(&slasher, peer_approval(SECOND_PEER_SECRET, INSCRIPTION)).await;
        let mut restaked = four;
        restaked
            .entries
            .get_mut(&offender())
            .expect("the offender is staked")
            .serial = 1;
        refresh(&slasher, restaked.clone()).await;
        send(
            &slasher,
            approval_of_serial(SALT, PEER_SECRET, offender(), later, 1),
        )
        .await;
        report(&slasher, Vec::new()).await;
        drain(&mut published);

        assert!(propose(&slasher, restaked).await.is_empty());

        let again = drain(&mut published);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].offence.inscription, later);
    }

    #[tokio::test]
    async fn an_approval_dropped_on_a_full_channel_is_sent_on_the_next_head() {
        let slasher = slasher(approver_signing_key()).await;
        let (tx, mut published) = mpsc::channel(1);
        tx.try_send(peer_approval(PEER_SECRET, INSCRIPTION))
            .expect("the channel has room");
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        drain(&mut published);

        refresh(&slasher, committee()).await;
        report(&slasher, Vec::new()).await;

        let sent = drain(&mut published);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].signer, approver());
    }

    #[tokio::test]
    async fn an_offence_never_sent_is_sent_though_another_is_chosen() {
        let four = config_staking(&[approver(), offender(), peer(), second_peer()]);
        let mut actor = SlasherActor::load(storage(), approver_signing_key(), CHANNEL).await;
        actor.republish_after = Duration::from_secs(3600);
        let slasher = SlasherActor::spawn(actor);
        refresh(&slasher, four.clone()).await;
        let later = [8; 32];
        let (tx, mut published) = mpsc::channel(1);
        tx.try_send(peer_approval(PEER_SECRET, INSCRIPTION))
            .expect("the channel has room");
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");
        report(&slasher, vec![signed_by_offender(later)]).await;
        drain(&mut published);
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        drain(&mut published);

        assert!(propose(&slasher, four).await.is_empty());

        let sent = drain(&mut published);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].offence.inscription, later);
    }

    #[tokio::test]
    async fn an_unaccredited_node_does_not_publish_again() {
        let (slasher, mut published) = eager_slasher(committee()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        drain(&mut published);

        refresh(&slasher, config_staking(&[offender(), peer()])).await;
        report(&slasher, Vec::new()).await;

        assert!(drain(&mut published).is_empty());
    }

    #[tokio::test]
    async fn an_offence_follows_the_key_to_its_next_stake() {
        let slasher = slasher(approver_signing_key()).await;
        let (tx, mut rx) = mpsc::channel(8);
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        refresh(
            &slasher,
            config_staking(&[approver(), peer(), second_peer()]),
        )
        .await;

        let mut restaked = committee();
        restaked
            .entries
            .get_mut(&offender())
            .expect("the offender is staked")
            .serial = 1;
        refresh(&slasher, restaked.clone()).await;
        assert!(
            propose(&slasher, restaked.clone()).await.is_empty(),
            "the peer's approval of the old stake no longer counts"
        );

        let mut serials = Vec::new();
        while let Ok(approval) = rx.try_recv() {
            serials.push(approval.serial);
        }
        assert_eq!(serials.last(), Some(&1), "the new stake is announced");

        send(
            &slasher,
            approval_of_serial(SALT, PEER_SECRET, offender(), INSCRIPTION, 1),
        )
        .await;
        let proposed = propose(&slasher, restaked).await;

        assert_eq!(approvals_in(&proposed), vec![approver(), peer()]);
        for approval in signed_approvals_in(&proposed) {
            let signed = Approval {
                offence: Offence {
                    offender: offender(),
                    inscription: INSCRIPTION,
                },
                signer: approval.signer,
                serial: 1,
                signature: approval.signature.try_into().expect("a 64-byte signature"),
            };
            assert!(
                signed.verify(CHANNEL, SALT),
                "each approval signs the new stake"
            );
        }
    }

    #[tokio::test]
    async fn an_approval_for_another_genesis_on_the_channel_is_dropped() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(
            &slasher,
            approval_under([8; 32], PEER_SECRET, offender(), INSCRIPTION),
        )
        .await;

        assert!(propose(&slasher, committee()).await.is_empty());
    }

    #[tokio::test]
    async fn an_approval_for_another_genesis_held_for_the_first_committee_is_dropped() {
        let slasher = slasher_without_committee(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(
            &slasher,
            approval_under([8; 32], PEER_SECRET, offender(), INSCRIPTION),
        )
        .await;

        assert!(propose(&slasher, committee()).await.is_empty());
    }

    async fn loaded_with_peer_approval(salt: [u8; 32]) -> (Slasher, StoredValues) {
        let values = StoredValues::default();
        let loaded = approval_under(salt, PEER_SECRET, offender(), INSCRIPTION);
        values
            .store(
                &SingletonKey,
                &SlashRecord {
                    found: BTreeSet::from([loaded.offence]),
                    approvals: BTreeMap::from([(
                        loaded.offence,
                        BTreeMap::from([(
                            loaded.signer,
                            StakeSignature {
                                serial: loaded.serial,
                                signature: loaded.signature,
                            },
                        )]),
                    )]),
                },
            )
            .expect("the record should store");
        let storage = MockStorageActor::spawn(MockStorageActor::with_values(values.clone()));
        let slasher =
            SlasherActor::spawn(SlasherActor::load(storage, approver_signing_key(), CHANNEL).await);
        (slasher, values)
    }

    #[tokio::test]
    async fn a_loaded_approval_for_another_genesis_is_dropped() {
        let (slasher, values) = loaded_with_peer_approval([8; 32]).await;

        assert!(propose(&slasher, committee()).await.is_empty());
        let record = values
            .get::<SlashRecord>(&SingletonKey)
            .expect("the record should decode")
            .expect("the record is kept");
        assert!(record.approvals.values().all(BTreeMap::is_empty));
    }

    #[tokio::test]
    async fn a_loaded_approval_of_this_genesis_counts() {
        let (slasher, _) = loaded_with_peer_approval(SALT).await;

        assert_eq!(propose(&slasher, committee()).await.len(), 1);
    }

    #[tokio::test]
    async fn own_approval_waits_for_the_first_committee_to_name_the_salt() {
        let slasher = slasher_without_committee(approver_signing_key()).await;
        let (tx, mut rx) = mpsc::channel(8);
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        assert!(rx.try_recv().is_err(), "nothing to sign over yet");

        refresh(&slasher, committee()).await;
        let own = rx
            .recv()
            .await
            .expect("the first committee announces the offence");
        assert!(own.verify(CHANNEL, SALT));
    }

    #[tokio::test]
    async fn an_approval_from_a_key_the_config_does_not_accredit_does_not_count() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        // Same threshold, but the peer that signed is not in this config.
        let outsiders = config_staking(&[
            approver(),
            offender(),
            SequencerKey::new(Ed25519Key::from_bytes(&[7; 32]).public_key().to_bytes())
                .expect("valid key"),
        ]);

        assert!(propose(&slasher, outsiders).await.is_empty());
    }

    #[tokio::test]
    async fn an_approval_screened_out_on_arrival_is_never_stored() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        // A config without the peer, so its approval is turned away on arrival.
        propose(&slasher, config_staking(&[approver(), offender()])).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        assert!(
            propose(&slasher, committee()).await.is_empty(),
            "an approval turned away on arrival must not be kept"
        );
    }

    /// A node that never takes a turn never proposes, so the follow path is the
    /// only thing that moves its committee.
    #[tokio::test]
    async fn a_committee_refresh_admits_a_peer_the_loaded_config_turned_away() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;

        // A committee without the peer, so its approval is turned away.
        refresh(&slasher, config_staking(&[approver(), offender()])).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        assert!(propose(&slasher, committee()).await.is_empty());

        // The peer staked in a block this node followed, so its next approval counts.
        refresh(&slasher, committee()).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        assert_eq!(propose(&slasher, committee()).await.len(), 1);
    }

    #[tokio::test]
    async fn an_approval_that_arrives_before_the_first_committee_still_counts() {
        let slasher = slasher_without_committee(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        assert_eq!(
            approvals_in(&propose(&slasher, committee()).await),
            vec![approver(), peer()]
        );
    }

    #[tokio::test]
    async fn an_approval_held_for_the_first_committee_is_screened_by_it() {
        let slasher = slasher_without_committee(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        // The first committee does not accredit the peer, so its approval goes.
        refresh(&slasher, config_staking(&[approver(), offender()])).await;

        assert!(propose(&slasher, committee()).await.is_empty());
    }

    #[tokio::test]
    async fn a_repeated_approval_counts_once() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;

        // `Slash` aborts on a repeated signer, so a duplicate must not be added.
        assert_eq!(
            approvals_in(&propose(&slasher, committee()).await),
            vec![approver(), peer()]
        );
    }

    #[tokio::test]
    async fn a_repeated_approval_is_not_answered() {
        let slasher = slasher(approver_signing_key()).await;
        let mut published = publisher(&slasher).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        report(&slasher, Vec::new()).await;
        drain(&mut published);

        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        report(&slasher, Vec::new()).await;

        assert!(drain(&mut published).is_empty());
    }

    #[tokio::test]
    async fn an_approval_of_the_next_stake_replaces_the_stored_one_before_the_stake_is_held() {
        let values = StoredValues::default();
        let storage = MockStorageActor::spawn(MockStorageActor::with_values(values.clone()));
        let slasher =
            SlasherActor::spawn(SlasherActor::load(storage, approver_signing_key(), CHANNEL).await);
        let stored = || {
            values
                .get::<SlashRecord>(&SingletonKey)
                .expect("the record should decode")
                .and_then(|record| record.approvals.into_values().next())
                .map(|signers| signers[&peer()])
        };
        refresh(&slasher, committee()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        let old = peer_approval(PEER_SECRET, INSCRIPTION);
        send(&slasher, old.clone()).await;
        refresh(&slasher, config_staking(&[approver(), peer()])).await;

        let new = approval_of_serial(SALT, PEER_SECRET, offender(), INSCRIPTION, 1);
        send(&slasher, new.clone()).await;
        // A head that still lacks the new stake.
        assert!(
            propose(&slasher, config_staking(&[approver(), peer()]))
                .await
                .is_empty()
        );
        assert_eq!(
            stored(),
            Some(StakeSignature {
                serial: 0,
                signature: old.signature
            }),
            "no write while no stake is held"
        );

        let mut restaked = committee();
        restaked
            .entries
            .get_mut(&offender())
            .expect("the offender is staked")
            .serial = 1;
        let proposed = propose(&slasher, restaked).await;

        assert_eq!(approvals_in(&proposed), vec![approver(), peer()]);
        assert_eq!(
            stored(),
            Some(StakeSignature {
                serial: 1,
                signature: new.signature
            })
        );
    }

    #[tokio::test]
    async fn approvals_of_offences_never_found_do_not_crowd_out_a_followed_one() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        refresh(&slasher, config_staking(&[approver(), peer()])).await;
        for inscription in 0..=u8::try_from(MAX_EARLY_OFFENCES).expect("a small cap") {
            send(
                &slasher,
                approval_of(PEER_SECRET, second_offender(), [inscription; 32]),
            )
            .await;
        }

        send(
            &slasher,
            approval_of_serial(SALT, PEER_SECRET, offender(), INSCRIPTION, 1),
        )
        .await;
        let mut restaked = committee();
        restaked
            .entries
            .get_mut(&offender())
            .expect("the offender is staked")
            .serial = 1;

        assert_eq!(
            approvals_in(&propose(&slasher, restaked).await),
            vec![approver(), peer()]
        );
    }

    #[tokio::test]
    async fn approvals_held_for_the_first_committee_from_keys_it_does_not_accredit_free_room() {
        let slasher = slasher_without_committee(approver_signing_key()).await;
        for inscription in 0..u8::try_from(MAX_EARLY_OFFENCES).expect("a small cap") {
            send(
                &slasher,
                approval_of([11; 32], offender(), [inscription; 32]),
            )
            .await;
        }
        refresh(&slasher, committee()).await;

        send(&slasher, approval_of(PEER_SECRET, offender(), [200; 32])).await;
        report(&slasher, vec![signed_by_offender([200; 32])]).await;

        assert_eq!(
            approvals_in(&propose(&slasher, committee()).await),
            vec![approver(), peer()]
        );
    }

    #[tokio::test]
    async fn a_buffered_approval_already_stored_is_not_written_again() {
        let values = StoredValues::default();
        let storage = MockStorageActor::spawn(MockStorageActor::with_values(values.clone()));
        let slasher =
            SlasherActor::spawn(SlasherActor::load(storage, approver_signing_key(), CHANNEL).await);
        refresh(&slasher, committee()).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        report(&slasher, Vec::new()).await;
        // Any later write brings the record back.
        values.delete::<SlashRecord>(&SingletonKey);

        assert_eq!(propose(&slasher, committee()).await.len(), 1);
        assert!(
            values
                .get::<SlashRecord>(&SingletonKey)
                .expect("the record should decode")
                .is_none()
        );
    }

    #[tokio::test]
    async fn own_approval_is_published_on_report_and_answered_to_a_peer() {
        let slasher = slasher(approver_signing_key()).await;
        let (tx, mut rx) = mpsc::channel(8);
        slasher
            .tell(SetApprovalPublisher(tx))
            .await
            .expect("the slasher should accept a publisher");

        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        assert_eq!(
            rx.recv().await.map(|a| a.signer),
            Some(approver()),
            "a newly found offence should be announced"
        );

        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        assert_eq!(
            rx.recv().await.map(|a| a.signer),
            Some(approver()),
            "a peer that approved first should be answered"
        );
    }

    #[tokio::test]
    async fn an_approval_from_a_peer_on_its_way_out_does_not_count() {
        let slasher = slasher(approver_signing_key()).await;
        report(&slasher, vec![signed_by_offender(INSCRIPTION)]).await;
        send(&slasher, peer_approval(PEER_SECRET, INSCRIPTION)).await;
        send(&slasher, peer_approval(SECOND_PEER_SECRET, INSCRIPTION)).await;

        // The staying peer carries the bar on its own, so the leaver's approval
        // is dropped for being unaccredited, not for being unnecessary.
        let signers = approvals_in(&propose(&slasher, committee_with_the_peer_leaving()).await);

        assert!(signers.contains(&second_peer()), "got {signers:?}");
        assert!(
            !signers.contains(&peer()),
            "a key with nothing left staked must not appear in a Slash, got {signers:?}"
        );
    }
}
