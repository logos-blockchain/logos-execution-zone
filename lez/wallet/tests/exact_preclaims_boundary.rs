//! Offline, synthetic wallet boundary tests. The injected client has no transport.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use common::{
    HashType, PageLimit,
    block::{Block, TransactionReceipt},
    transaction::LeeTransaction,
};
use lee::{
    Account, AccountId, Actor, EncryptedNote, ProgramId, PublicationsPage,
    privacy_preserving_transaction::circuit::ProgramCatalog,
};
use lee_core::{
    BlockId, Commitment, CommitmentPosition, CommitmentSetDigest, MembershipProof, Nullifier,
    account::Nonce, native_token::NATIVE_TOKEN_PROGRAM_ID, program::MessageBody,
};
use wallet::{
    AccountIdentity, AccountMention, ExactPreclaim, ExecutionFailureKind, FeeStateQuote,
    WalletCore, WalletSequencerClient, config::WalletConfig,
};

#[derive(Default)]
struct Reads {
    fee: usize,
    pending: usize,
    proofs: usize,
    views: Vec<Actor>,
    present: BTreeSet<AccountId>,
}

#[derive(Clone, Default)]
struct Offline(Arc<Mutex<Reads>>);

impl WalletSequencerClient for Offline {
    type Error = ExecutionFailureKind;

    async fn send_transaction(&self, _: LeeTransaction) -> Result<HashType, Self::Error> {
        panic!("no submission in boundary test")
    }

    async fn get_zone_id(&self) -> Result<[u8; 32], Self::Error> {
        panic!("fixed synthetic zone")
    }

    async fn get_block(&self, _: BlockId) -> Result<Option<Block>, Self::Error> {
        panic!("no block read")
    }

    async fn get_block_range(&self, _: BlockId, _: BlockId) -> Result<Vec<Block>, Self::Error> {
        panic!("no block range")
    }

    async fn get_last_block_id(&self) -> Result<BlockId, Self::Error> {
        self.0.lock().unwrap().pending += 1;
        Ok(0)
    }

    async fn get_account_balance(&self, _: AccountId) -> Result<u128, Self::Error> {
        panic!("no balance read")
    }

    async fn get_transaction(
        &self,
        _: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>, Self::Error> {
        panic!("no transaction read")
    }

    async fn get_transaction_receipt(
        &self,
        _: HashType,
    ) -> Result<Option<TransactionReceipt>, Self::Error> {
        panic!("no receipt read")
    }

    async fn get_accounts_nonces(&self, _: Vec<AccountId>) -> Result<Vec<Nonce>, Self::Error> {
        panic!("no public signer")
    }

    async fn get_account_view(&self, actor: Actor) -> Result<Option<Account>, Self::Error> {
        let mut reads = self.0.lock().unwrap();
        reads.views.push(actor);
        Ok(reads
            .present
            .contains(&actor.account_id)
            .then(Account::default))
    }

    async fn get_proofs_and_root(
        &self,
        commitments: Vec<Commitment>,
        messages: Vec<CommitmentPosition>,
    ) -> Result<
        (
            Vec<Option<MembershipProof>>,
            Vec<Option<MembershipProof>>,
            CommitmentSetDigest,
        ),
        Self::Error,
    > {
        self.0.lock().unwrap().proofs += 1;
        assert!(messages.is_empty());
        Ok((vec![None; commitments.len()], vec![], [0; 32]))
    }

    async fn get_fee_state(&self) -> Result<FeeStateQuote, Self::Error> {
        self.0.lock().unwrap().fee += 1;
        Ok(FeeStateQuote {
            height: 1,
            base_fee_exec: 1,
            base_fee_stor: 1,
            next_base_fee_exec_floor: 1,
            next_base_fee_exec_ceiling: 1,
            next_base_fee_stor_floor: 1,
            next_base_fee_stor_ceiling: 1,
            max_gas_exec: 1_000_000,
            max_gas_stor: 1_000_000,
        })
    }

    async fn get_account(&self, _: AccountId) -> Result<Option<Account>, Self::Error> {
        panic!("no raw account read")
    }

    async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>, Self::Error> {
        panic!("no program discovery")
    }

    async fn get_publications(
        &self,
        _: CommitmentPosition,
        _: PageLimit,
    ) -> Result<PublicationsPage, Self::Error> {
        self.0.lock().unwrap().pending += 1;
        Ok(PublicationsPage {
            publications: vec![],
            recovery_bindings: BTreeMap::new(),
        })
    }

    async fn get_recovery_binding(
        &self,
        _: AccountId,
    ) -> Result<Option<EncryptedNote>, Self::Error> {
        panic!("no recovery query")
    }
}

fn fixture() -> (WalletCore<Offline>, Offline, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("wallet_config.json");
    let mut cfg = WalletConfig::default();
    cfg.sequencer.sequencer_addr = "http://127.0.0.1:1".parse().unwrap();
    cfg.zone_id = Some(sequencer_service_protocol::ZoneId([0; 32]));
    std::fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let offline = Offline::default();
    let (mut wallet, _) = WalletCore::new_init_storage_with_client(
        config,
        home.path().join("storage.json"),
        None,
        "",
        offline.clone(),
    )
    .unwrap();
    wallet.set_dry_run(true);
    (wallet, offline, home)
}

fn context(identity: AccountIdentity) -> AccountMention {
    AccountMention {
        identity,
        program_account_id: NATIVE_TOKEN_PROGRAM_ID,
        authorizes: false,
        address_openings: BTreeSet::new(),
    }
}

fn refused(error: &ExecutionFailureKind, detail: &str) {
    assert!(error.to_string().contains(detail), "unexpected refusal");
}

#[tokio::test]
async fn exact_private_public_context_guard_runs_before_any_rpc_or_callback() {
    let (mut wallet, client, _home) = fixture();
    let root = wallet.create_new_account_private(None).0;
    let payer = wallet.create_new_account_private(None).0;
    let other = wallet.create_new_account_private(None).0;
    let catalog = ProgramCatalog::default();
    for identity in [
        AccountIdentity::Public(other),
        AccountIdentity::PublicNoSign(other),
        AccountIdentity::Public(payer),
    ] {
        let mut accounts = vec![
            AccountIdentity::PrivateOwned(root).balance(),
            context(identity),
        ];
        for index in [0, 1] {
            if index == 1 {
                accounts.swap(0, 1);
            }
            let err = wallet
                .send_privacy_preserving_tx_with_exact_claims(
                    accounts.clone(),
                    index,
                    vec![],
                    &catalog,
                    payer,
                    &[],
                    None,
                    None,
                    |_| panic!("no precheck"),
                    &|_, _| panic!("no output check"),
                )
                .await
                .err()
                .expect("expected boundary refusal");
            refused(&err, "owned private root/payer");
        }
    }
    let reads = client.0.lock().unwrap();
    assert!(reads.views.is_empty());
    assert_eq!(reads.fee, 0);
    assert_eq!(reads.proofs, 0);
    assert_eq!(reads.pending, 0);
}

#[tokio::test]
async fn exact_private_absent_context_refuses_before_proof_or_caller_checks() {
    let (mut wallet, client, _home) = fixture();
    let root = wallet.create_new_account_private(None).0;
    let payer = wallet.create_new_account_private(None).0;
    let absent = wallet.create_new_account_public(None).0;
    let unknown = AccountId::new([99; 32]);
    let catalog = ProgramCatalog::default();
    for public in [absent, unknown] {
        // Owned but absent would otherwise add initial-key admission metadata.
        // Unknown absent has no evidence but still isn't existing context.
        let accounts = vec![
            AccountIdentity::PrivateOwned(root).balance(),
            context(AccountIdentity::PublicNoSign(public)),
        ];
        let err = wallet
            .send_privacy_preserving_tx_with_exact_claims(
                accounts,
                0,
                vec![],
                &catalog,
                payer,
                &[],
                None,
                None,
                |_| panic!("no precheck for unadmitted actor"),
                &|_, _| panic!("no output check"),
            )
            .await
            .err()
            .expect("expected boundary refusal");
        refused(&err, "already admitted public context");
    }
    assert_eq!(client.0.lock().unwrap().proofs, 0);
    client.0.lock().unwrap().present.insert(absent);
    let accounts = vec![
        AccountIdentity::PrivateOwned(root).balance(),
        context(AccountIdentity::PublicNoSign(absent)),
    ];
    let err = wallet
        .send_privacy_preserving_tx_with_exact_claims(
            accounts,
            0,
            vec![],
            &catalog,
            payer,
            &[],
            None,
            None,
            |_| Err(lee::error::LeeError::InvalidInput("admitted precheck reached".into()).into()),
            &|_, _| panic!("no proof after rejecting precheck"),
        )
        .await
        .err()
        .expect("expected boundary refusal");
    refused(&err, "admitted precheck reached");
    let reads = client.0.lock().unwrap();
    assert_eq!(reads.pending, 0);
    assert_eq!(reads.views.len(), 3);
    assert_eq!(reads.proofs, 1);
}

#[tokio::test]
async fn exact_invalid_selections_refuse_before_pending_discovery_and_keep_old_empty_policy() {
    let (mut wallet, client, _home) = fixture();
    let root = wallet.create_new_account_private(None).0;
    let payer = wallet.create_new_account_private(None).0;
    let catalog = ProgramCatalog::default();
    let accounts = vec![AccountIdentity::PrivateOwned(root).balance()];
    let bad = ExactPreclaim {
        position: 1,
        commitment: Commitment::for_message(&MessageBody {
            from: Actor::native_balance(payer),
            to: Actor::native_balance(root),
            message: vec![],
        }),
        receipt: Nullifier::from_byte_array([1; 32]),
        body: MessageBody {
            from: Actor::native_balance(payer),
            to: Actor::native_balance(root),
            message: vec![],
        },
        owned_recipient: root,
    };
    let oversized = vec![bad.clone(); 8];
    for selection in [oversized, vec![bad.clone(), bad.clone()]] {
        assert!(
            wallet
                .send_privacy_preserving_tx_with_exact_claims(
                    accounts.clone(),
                    0,
                    vec![],
                    &catalog,
                    payer,
                    &selection,
                    None,
                    None,
                    |_| panic!("no precheck"),
                    &|_, _| panic!("no proof")
                )
                .await
                .is_err()
        );
    }
    assert!(
        wallet
            .send_privacy_preserving_tx_with_exact_preclaims(
                accounts,
                0,
                vec![],
                &catalog,
                payer,
                &[],
                None,
                None,
                |_| panic!("no precheck")
            )
            .await
            .is_err()
    );
    let reads = client.0.lock().unwrap();
    assert_eq!(reads.pending, 0);
    assert_eq!(reads.fee, 0);
    assert_eq!(reads.proofs, 0);
    assert!(reads.views.is_empty());
}

#[tokio::test]
async fn ordinary_private_path_keeps_its_existing_discovery_and_public_context_behavior() {
    let (mut wallet, client, _home) = fixture();
    let root = wallet.create_new_account_private(None).0;
    let payer = wallet.create_new_account_private(None).0;
    let absent = wallet.create_new_account_public(None).0;
    let catalog = ProgramCatalog::default();
    let accounts = vec![
        AccountIdentity::PrivateOwned(root).balance(),
        context(AccountIdentity::PublicNoSign(absent)),
    ];
    // The ordinary method has no exact guard; it still discovers pending
    // credits and reaches its traditional precheck with this public context.
    let result = wallet
        .send_privacy_preserving_tx_with_pre_check(
            accounts,
            0,
            vec![],
            &catalog,
            Some(payer),
            |_| Err(lee::error::LeeError::InvalidInput("ordinary precheck reached".into()).into()),
        )
        .await;
    refused(
        &result.err().expect("ordinary precheck refused"),
        "ordinary precheck reached",
    );
    let reads = client.0.lock().unwrap();
    assert!(reads.pending > 0);
    assert_eq!(reads.proofs, 1);
    assert_eq!(reads.views, vec![Actor::native_balance(absent)]);
}
