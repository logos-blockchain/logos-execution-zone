use common::transaction::LeeTransaction;
use lee::{
    BoundaryStep, FeeDeclaration, PdaBinding, PrivacyPreservingTransaction, PublicAccountEvidence,
    PublicExecutionContext, PublicTransaction, RootCall, error::LeeError,
    privacy_preserving_transaction::circuit::Proof, public_transaction::WitnessEntry,
};
use lee_core::{
    Commitment, FeeFallback, Nullifier, PrivateAction, ProgramImageClaim, ProvenExecution,
    ProvenFee, RecoveryBinding,
    account::AccountId,
    encryption::Ciphertext,
    program::{Publication, ValidityWindow, ValidityWindows},
};
use sequencer_executor_actor::protocol::Transaction;

use crate::primitives::{
    errors::PrimitiveOperationStatus,
    types::{
        FfiAccountId, FfiBytes32, FfiFeeDeclaration, FfiHashType, FfiOption, FfiVec,
        actor::{
            FfiNonceEntry, FfiPublicAccountEvidence, FfiPublicExecutionContext, FfiRootCall,
            empty_root_call, nonces_from_ffi,
        },
        vectors::{
            FfiBoundaryStepList, FfiNonceList, FfiPdaBindingList, FfiPrivateActionList, FfiProof,
            FfiPublicAccountEvidenceList, FfiPublicationList, FfiRecoveryBindingList, FfiVecU8,
            FfiWitnessEntryList,
        },
    },
};

#[repr(C)]
pub struct FfiPublicTransactionBody {
    pub hash: FfiHashType,
    pub message: FfiPublicMessage,
    pub witness_set: FfiWitnessEntryList,
}

impl From<PublicTransaction> for FfiPublicTransactionBody {
    fn from(value: PublicTransaction) -> Self {
        let hash = value.hash();

        let PublicTransaction {
            message,
            witness_set,
        } = value;

        Self {
            hash: FfiBytes32::from_bytes(hash),
            message: message.into(),
            witness_set: witness_set
                .into_raw_parts()
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
        }
    }
}

struct OwnedPublicBody {
    public_context: Result<PublicExecutionContext, LeeError>,
    root: RootCall,
    fee: Option<FeeDeclaration>,
    nonces: Vec<FfiNonceEntry>,
    admission_evidence: Vec<FfiPublicAccountEvidence>,
    witness_set: Vec<WitnessEntry>,
}

impl From<Box<FfiPublicTransactionBody>> for OwnedPublicBody {
    fn from(value: Box<FfiPublicTransactionBody>) -> Self {
        let FfiPublicTransactionBody {
            hash: _,
            message,
            witness_set,
        } = *value;
        Self {
            public_context: message.public_context.try_into(),
            root: message.root.into(),
            fee: message.has_fee.then(|| message.fee.into()),
            nonces: message.nonces.into(),
            admission_evidence: message.admission_evidence.into(),
            witness_set: owned(witness_set),
        }
    }
}

impl TryFrom<Box<FfiPublicTransactionBody>> for PublicTransaction {
    type Error = PrimitiveOperationStatus;

    fn try_from(value: Box<FfiPublicTransactionBody>) -> Result<Self, Self::Error> {
        let OwnedPublicBody {
            public_context,
            root,
            fee,
            nonces,
            admission_evidence,
            witness_set,
        } = value.into();
        Ok(Self {
            message: lee::public_transaction::Message {
                public_context: public_context.map_err(cast_error)?,
                execution: lee::public_transaction::PublicExecution { root },
                nonces: nonces_from_ffi(nonces).map_err(cast_error)?,
                fee,
                admission_evidence: public_account_evidence(admission_evidence)?,
            },
            witness_set: lee::public_transaction::WitnessSet::from_raw_parts(witness_set),
        })
    }
}

#[repr(C)]
pub struct FfiPublicMessage {
    pub public_context: FfiPublicExecutionContext,
    pub root: FfiRootCall,
    pub has_fee: bool,
    pub fee: FfiFeeDeclaration,
    pub nonces: FfiNonceList,
    pub admission_evidence: FfiPublicAccountEvidenceList,
}

impl From<lee::public_transaction::Message> for FfiPublicMessage {
    fn from(value: lee::public_transaction::Message) -> Self {
        let lee::TransactionMessage {
            public_context,
            execution: lee::public_transaction::PublicExecution { root },
            nonces,
            fee,
            admission_evidence,
        } = value;

        Self {
            public_context: public_context.into(),
            root: root.into(),
            nonces: nonces
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            has_fee: fee.is_some(),
            fee: fee.map(Into::into).unwrap_or_default(),
            admission_evidence: admission_evidence
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
        }
    }
}

#[repr(C)]
pub enum FfiProgramImageClaimKind {
    Disclosed = 0x0,
    Undisclosed,
}

#[repr(C)]
pub struct FfiProgramImageClaim {
    image_claim_kind: FfiProgramImageClaimKind,
    account_id: *const FfiAccountId,
    image_id: *const [u32; 8],
    root: *const [u8; 32],
}

impl From<ProgramImageClaim> for FfiProgramImageClaim {
    fn from(value: ProgramImageClaim) -> Self {
        match value {
            ProgramImageClaim::Disclosed {
                account_id,
                image_id,
            } => Self {
                image_claim_kind: FfiProgramImageClaimKind::Disclosed,
                account_id: Box::into_raw(Box::new(account_id.into())),
                image_id: Box::into_raw(Box::new(image_id)),
                root: std::ptr::null(),
            },
            ProgramImageClaim::Undisclosed { root } => Self {
                image_claim_kind: FfiProgramImageClaimKind::Undisclosed,
                account_id: std::ptr::null(),
                image_id: std::ptr::null(),
                root: Box::into_raw(Box::new(root)),
            },
        }
    }
}

impl TryFrom<FfiProgramImageClaim> for ProgramImageClaim {
    type Error = PrimitiveOperationStatus;

    /// Frees every non-null pointer (unused ones must be null); a missing required one is an error.
    fn try_from(value: FfiProgramImageClaim) -> Result<Self, Self::Error> {
        let account_id = (!value.account_id.is_null())
            .then(|| unsafe { Box::from_raw(value.account_id.cast_mut()) });
        let image_id = (!value.image_id.is_null())
            .then(|| unsafe { Box::from_raw(value.image_id.cast_mut()) });
        let root = (!value.root.is_null()).then(|| unsafe { Box::from_raw(value.root.cast_mut()) });

        match value.image_claim_kind {
            FfiProgramImageClaimKind::Disclosed => {
                if let (Some(account_id), Some(image_id)) = (account_id, image_id) {
                    Ok(Self::Disclosed {
                        account_id: (*account_id).into(),
                        image_id: *image_id,
                    })
                } else {
                    tracing::error!(
                        "Disclosed `FfiProgramImageClaim` is missing its account or image id"
                    );
                    Err(PrimitiveOperationStatus::NullPointer)
                }
            }
            FfiProgramImageClaimKind::Undisclosed => root
                .map(|root| Self::Undisclosed { root: *root })
                .ok_or_else(|| {
                    tracing::error!("Undisclosed `FfiProgramImageClaim` is missing its root");
                    PrimitiveOperationStatus::NullPointer
                }),
        }
    }
}

type FfiProgramImageClaims = FfiVec<FfiProgramImageClaim>;

#[repr(C)]
pub struct FfiPrivateTransactionBody {
    pub hash: FfiHashType,
    pub message: FfiPrivacyPreservingMessage,
    pub witness_set: FfiWitnessEntryList,
    pub proof: FfiProof,
}

impl From<PrivacyPreservingTransaction> for FfiPrivateTransactionBody {
    fn from(value: PrivacyPreservingTransaction) -> Self {
        let hash = value.hash();

        let PrivacyPreservingTransaction {
            message,
            witness_set,
        } = value;

        let (entries, proof) = witness_set.into_raw_parts();

        Self {
            hash: FfiBytes32::from_bytes(hash),
            message: message.into(),
            witness_set: entries
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            proof: proof.into_inner().into(),
        }
    }
}

struct OwnedPrivateBody {
    public_context: Result<PublicExecutionContext, LeeError>,
    boundary: Vec<BoundaryStep>,
    async_messages: Vec<Publication>,
    recovery_bindings: Vec<RecoveryBinding>,
    public_root: Option<RootCall>,
    private_actions: Vec<PrivateAction>,
    block_validity_window: [u64; 2],
    timestamp_validity_window: [u64; 2],
    program_image_claims: Vec<Result<ProgramImageClaim, PrimitiveOperationStatus>>,
    proven_fee: Option<ProvenFee>,
    pda_bindings: Vec<PdaBinding>,
    fee: Option<FeeDeclaration>,
    nonces: Vec<FfiNonceEntry>,
    admission_evidence: Vec<FfiPublicAccountEvidence>,
    witness_set: Vec<WitnessEntry>,
    proof: Vec<u8>,
}

impl From<Box<FfiPrivateTransactionBody>> for OwnedPrivateBody {
    fn from(value: Box<FfiPrivateTransactionBody>) -> Self {
        let FfiPrivateTransactionBody {
            hash: _,
            message,
            witness_set,
            proof,
        } = *value;
        let public_root = RootCall::from(message.public_root);
        Self {
            public_context: message.public_context.try_into(),
            boundary: owned(message.boundary),
            async_messages: owned(message.async_messages),
            recovery_bindings: owned(message.recovery_bindings),
            public_root: message.has_public_root.then_some(public_root),
            private_actions: owned(message.private_actions),
            block_validity_window: message.block_validity_window,
            timestamp_validity_window: message.timestamp_validity_window,
            program_image_claims: Vec::from(message.program_image_claims)
                .into_iter()
                .map(ProgramImageClaim::try_from)
                .collect(),
            proven_fee: proven_fee_from_ffi(message.has_proven_fee, message.proven_fee),
            pda_bindings: owned(message.pda_bindings),
            fee: message.has_fee.then(|| message.fee.into()),
            nonces: message.nonces.into(),
            admission_evidence: message.admission_evidence.into(),
            witness_set: owned(witness_set),
            proof: proof.into(),
        }
    }
}

impl TryFrom<Box<FfiPrivateTransactionBody>> for PrivacyPreservingTransaction {
    type Error = PrimitiveOperationStatus;

    /// Reclaims every allocation before validating, so a failed conversion leaks nothing.
    fn try_from(value: Box<FfiPrivateTransactionBody>) -> Result<Self, Self::Error> {
        let OwnedPrivateBody {
            public_context,
            boundary,
            async_messages,
            recovery_bindings,
            public_root,
            private_actions,
            block_validity_window,
            timestamp_validity_window,
            program_image_claims,
            proven_fee,
            pda_bindings,
            fee,
            nonces,
            admission_evidence,
            witness_set,
            proof,
        } = value.into();
        Ok(Self {
            message: lee::privacy_preserving_transaction::Message {
                public_context: public_context.map_err(cast_error)?,
                execution: ProvenExecution {
                    boundary,
                    async_messages,
                    recovery_bindings,
                    public_root,
                    private_actions,
                    validity: ValidityWindows {
                        blocks: cast_ffi_validity_window(block_validity_window)?,
                        timestamps: cast_ffi_validity_window(timestamp_validity_window)?,
                    },
                    program_image_claims: program_image_claims
                        .into_iter()
                        .collect::<Result<_, _>>()?,
                    proven_fee,
                    pda_bindings: pda_bindings.into_iter().collect(),
                },
                nonces: nonces_from_ffi(nonces).map_err(cast_error)?,
                fee,
                admission_evidence: public_account_evidence(admission_evidence)?,
            },
            witness_set: lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
                witness_set,
                Proof::from_inner(proof),
            ),
        })
    }
}

#[repr(C)]
pub struct FfiPrivacyPreservingMessage {
    pub public_context: FfiPublicExecutionContext,
    pub boundary: FfiBoundaryStepList,
    pub async_messages: FfiPublicationList,
    pub recovery_bindings: FfiRecoveryBindingList,
    pub has_public_root: bool,
    pub public_root: FfiRootCall,
    pub nonces: FfiNonceList,
    pub private_actions: FfiPrivateActionList,
    pub block_validity_window: [u64; 2],
    pub timestamp_validity_window: [u64; 2],
    pub program_image_claims: FfiProgramImageClaims,
    pub admission_evidence: FfiPublicAccountEvidenceList,
    pub has_proven_fee: bool,
    pub proven_fee: FfiProvenFee,
    /// The fee declaration, paid by a public signer instead of inside the proof.
    pub has_fee: bool,
    pub fee: FfiFeeDeclaration,
    /// Last, so every field before it keeps its v0.4.0 offset.
    pub pda_bindings: FfiPdaBindingList,
}

/// What a proof commits about its in-proof fee. The `has_*` flags mark which parts are present;
/// an absent part holds an empty value.
#[repr(C)]
pub struct FfiProvenFee {
    pub has_refund_to: bool,
    pub refund_to: FfiAccountId,
    pub tip: u64,
    pub has_fallback: bool,
    pub fallback_nullifier: FfiBytes32,
    pub fallback_root: FfiBytes32,
    pub fallback_commitment: FfiBytes32,
    /// Under the ephemeral key of the private action spending `fallback_nullifier`.
    pub fallback_ciphertext: FfiVecU8,
    pub fallback_boundary: FfiBoundaryStepList,
}

impl From<Option<ProvenFee>> for FfiProvenFee {
    fn from(value: Option<ProvenFee>) -> Self {
        let (refund_to, tip, fallback) = value.map_or((None, 0, None), |fee| {
            (fee.refund_to, fee.tip, fee.fallback)
        });
        let has_fallback = fallback.is_some();
        let FeeFallback {
            nullifier,
            root,
            commitment,
            ciphertext,
            boundary,
        } = fallback.unwrap_or_default();
        Self {
            has_refund_to: refund_to.is_some(),
            refund_to: refund_to.unwrap_or_default().into(),
            tip,
            has_fallback,
            fallback_nullifier: FfiBytes32 {
                data: nullifier.to_byte_array(),
            },
            fallback_root: FfiBytes32 { data: root },
            fallback_commitment: FfiBytes32 {
                data: commitment.to_byte_array(),
            },
            fallback_ciphertext: ciphertext.into_inner().into(),
            fallback_boundary: boundary
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
        }
    }
}

impl From<lee::privacy_preserving_transaction::Message> for FfiPrivacyPreservingMessage {
    fn from(value: lee::privacy_preserving_transaction::Message) -> Self {
        let lee::TransactionMessage {
            public_context,
            execution:
                ProvenExecution {
                    boundary,
                    async_messages,
                    recovery_bindings,
                    public_root,
                    private_actions,
                    validity,
                    program_image_claims,
                    proven_fee,
                    pda_bindings,
                },
            nonces,
            fee,
            admission_evidence,
        } = value;

        Self {
            has_proven_fee: proven_fee.is_some(),
            proven_fee: proven_fee.into(),
            pda_bindings: pda_bindings
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            has_fee: fee.is_some(),
            fee: fee.map(Into::into).unwrap_or_default(),
            public_context: public_context.into(),
            boundary: boundary
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            async_messages: async_messages
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            recovery_bindings: recovery_bindings
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            has_public_root: public_root.is_some(),
            public_root: public_root.map_or_else(empty_root_call, Into::into),
            nonces: nonces
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            private_actions: private_actions
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            block_validity_window: cast_validity_window(validity.blocks),
            timestamp_validity_window: cast_validity_window(validity.timestamps),
            program_image_claims: program_image_claims
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
            admission_evidence: admission_evidence
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .into(),
        }
    }
}

#[repr(C)]
pub struct FfiTransactionBody {
    pub public_body: *mut FfiPublicTransactionBody,
    pub private_body: *mut FfiPrivateTransactionBody,
}

#[repr(C)]
pub struct FfiTransaction {
    pub body: FfiTransactionBody,
    pub kind: FfiTransactionKind,
}

impl From<LeeTransaction> for FfiTransaction {
    fn from(value: LeeTransaction) -> Self {
        match value {
            LeeTransaction::Public(pub_tx) => Self {
                body: FfiTransactionBody {
                    public_body: Box::into_raw(Box::new(pub_tx.into())),
                    private_body: std::ptr::null_mut(),
                },
                kind: FfiTransactionKind::Public,
            },
            LeeTransaction::PrivacyPreserving(priv_tx) => Self {
                body: FfiTransactionBody {
                    public_body: std::ptr::null_mut(),
                    private_body: Box::into_raw(Box::new(priv_tx.into())),
                },
                kind: FfiTransactionKind::Private,
            },
        }
    }
}

impl From<Transaction> for FfiTransaction {
    fn from(value: Transaction) -> Self {
        value.transaction.into()
    }
}

impl TryFrom<FfiTransaction> for LeeTransaction {
    type Error = PrimitiveOperationStatus;

    fn try_from(value: FfiTransaction) -> Result<Self, Self::Error> {
        match value.kind {
            FfiTransactionKind::Public => {
                let body = unsafe { Box::from_raw(value.body.public_body) };
                let std_body: PublicTransaction = body.try_into()?;
                Ok(Self::Public(std_body))
            }
            FfiTransactionKind::Private => {
                let body = unsafe { Box::from_raw(value.body.private_body) };
                let std_body: PrivacyPreservingTransaction = body.try_into()?;
                Ok(Self::PrivacyPreserving(std_body))
            }
        }
    }
}

#[repr(C)]
pub enum FfiTransactionKind {
    Public = 0x0,
    Private,
}

/// Frees the resources associated with the given ffi transaction.
///
/// # Arguments
///
/// - `val`: An instance of `FfiTransaction`.
///
/// # Returns
///
/// void.
///
/// # Safety
///
/// The caller must ensure that:
/// - `val` is a valid instance of `FfiTransaction`, its inactive payloads initialized as
///   `sequencer_ffi_send_transaction` requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn primitives_ffi_free_ffi_transaction(val: FfiTransaction) {
    match val.kind {
        FfiTransactionKind::Public => {
            drop(OwnedPublicBody::from(unsafe {
                Box::from_raw(val.body.public_body)
            }));
        }
        FfiTransactionKind::Private => {
            drop(OwnedPrivateBody::from(unsafe {
                Box::from_raw(val.body.private_body)
            }));
        }
    }
}

/// Frees the resources associated with the given ffi transaction option.
///
/// Takes ownership of the whole allocation: the
/// outer `Box<FfiOption<FfiTransaction>>` (the `PointerResult.value` pointer),
/// the inner `Box<FfiTransaction>` (when present), and its body.
///
/// # Arguments
///
/// - `val`: The `*mut FfiOption<FfiTransaction>` returned in `PointerResult.value`.
///
/// # Returns
///
/// void.
///
/// # Safety
///
/// The caller must ensure that:
/// - `val` is a pointer to an `FfiOption<FfiTransaction>` produced by this library and not yet
///   freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn primitives_ffi_free_ffi_transaction_opt(
    val: *mut FfiOption<FfiTransaction>,
) {
    if val.is_null() {
        tracing::error!("Trying to free a null pointer. Exiting");
        return;
    }
    // Reclaim the outer box, then the inner transaction box (if any).
    let opt = unsafe { Box::from_raw(val) };
    if opt.is_some {
        let tx = unsafe { Box::from_raw(opt.value) };
        unsafe {
            primitives_ffi_free_ffi_transaction(*tx);
        }
    }
}

/// Frees the resources owned by an `FfiVec<FfiTransaction>` value (the backing
/// buffer and each transaction), without owning an outer box.
///
/// This is the element-level helper shared by the block free path
/// ([`crate::types::block::free_ffi_block`], whose body is a transaction
/// vector held by value) and the public [`free_ffi_transaction_vec`] entry
/// point (which first reclaims the outer box).
pub(crate) fn primitives_ffi_free_transaction_vec_value(val: FfiVec<FfiTransaction>) {
    let ffi_tx_std_vec: Vec<_> = val.into();
    for tx in ffi_tx_std_vec {
        unsafe {
            primitives_ffi_free_ffi_transaction(tx);
        }
    }
}

/// Frees the resources associated with the given vector of ffi transactions.
///
/// Takes ownership of the whole allocation: the
/// outer `Box<FfiVec<FfiTransaction>>` (the `PointerResult.value` pointer), the
/// vector's backing buffer, and every transaction within it.
///
/// # Arguments
///
/// - `val`: The `*mut FfiVec<FfiTransaction>` returned in `PointerResult.value`.
///
/// # Returns
///
/// void.
///
/// # Safety
///
/// The caller must ensure that:
/// - `val` is a pointer to an `FfiVec<FfiTransaction>` produced by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn primitives_ffi_free_ffi_transaction_vec(val: *mut FfiVec<FfiTransaction>) {
    if val.is_null() {
        tracing::error!("Trying to free a null pointer. Exiting");
        return;
    }
    // Reclaim the outer box, then the backing buffer and each transaction.
    let boxed = unsafe { Box::from_raw(val) };
    primitives_ffi_free_transaction_vec_value(*boxed);
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "`map_err` passes the error by value"
)]
fn cast_error(error: LeeError) -> PrimitiveOperationStatus {
    tracing::error!(%error, "Failed to cast `[u8; 32]` into PublicKey");
    PrimitiveOperationStatus::CastError
}

fn cast_validity_window(window: ValidityWindow<u64>) -> [u64; 2] {
    [
        window.start().unwrap_or_default(),
        window.end().unwrap_or(u64::MAX),
    ]
}

fn cast_ffi_validity_window(
    ffi_window: [u64; 2],
) -> Result<ValidityWindow<u64>, PrimitiveOperationStatus> {
    let left = if ffi_window[0] == 0 {
        None
    } else {
        Some(ffi_window[0])
    };

    let right = if ffi_window[1] == u64::MAX {
        None
    } else {
        Some(ffi_window[1])
    };

    ValidityWindow::try_from((left, right)).map_err(|e| {
        tracing::error!(error = %e, "Failed to cast ffi validity window");
        PrimitiveOperationStatus::CastError
    })
}

// Every part is taken back, present or not, so that dropping the result frees it.
fn proven_fee_from_ffi(has_fee: bool, fee: FfiProvenFee) -> Option<ProvenFee> {
    let FfiProvenFee {
        has_refund_to,
        refund_to,
        tip,
        has_fallback,
        fallback_nullifier,
        fallback_root,
        fallback_commitment,
        fallback_ciphertext,
        fallback_boundary,
    } = fee;
    let fallback = FeeFallback {
        nullifier: Nullifier::from_byte_array(fallback_nullifier.data),
        root: fallback_root.data,
        commitment: Commitment::from_byte_array(fallback_commitment.data),
        ciphertext: Ciphertext::from_inner(fallback_ciphertext.into()),
        boundary: owned(fallback_boundary),
    };
    has_fee.then(|| ProvenFee {
        refund_to: has_refund_to.then(|| AccountId::from(refund_to)),
        tip,
        fallback: has_fallback.then_some(fallback),
    })
}

fn owned<T, U: From<T>>(list: FfiVec<T>) -> Vec<U> {
    Vec::from(list).into_iter().map(U::from).collect()
}

fn public_account_evidence(
    entries: Vec<FfiPublicAccountEvidence>,
) -> Result<Vec<PublicAccountEvidence>, PrimitiveOperationStatus> {
    entries
        .into_iter()
        .map(|evidence| PublicAccountEvidence::try_from(evidence).map_err(cast_error))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
        collections::{BTreeMap, BTreeSet},
    };

    use lee::{
        AccountId, Actor, BoundaryStep, Delivery, EphemeralPublicKey, FeeDeclaration,
        MessageEnvelope, PublicExecutionContext, RootCall,
    };
    use lee_core::{
        Commitment, EncryptedNote, SealedMessage,
        account::Nonce,
        encryption::Ciphertext,
        program::PdaSeed,
        signing_key::{KeyType, SigningKeyState},
    };

    use super::*;
    use crate::primitives::types::actor::{
        FfiActor, FfiBoundaryStep, FfiBoundaryStepKind, FfiDelivery,
    };

    thread_local! {
        static LIVE_ALLOCATIONS: Cell<isize> = const { Cell::new(0) };
    }

    #[global_allocator]
    static ALLOCATOR: CountingAllocator = CountingAllocator;

    struct CountingAllocator;

    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                count_allocations(1);
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe {
                System.dealloc(ptr, layout);
            }
            count_allocations(-1);
        }
    }

    fn count_allocations(delta: isize) {
        LIVE_ALLOCATIONS.with(|live| live.set(live.get().saturating_add(delta)));
    }

    fn net_allocations(scenario: impl Fn()) -> isize {
        scenario();
        let before = LIVE_ALLOCATIONS.with(Cell::get);
        scenario();
        LIVE_ALLOCATIONS.with(Cell::get).saturating_sub(before)
    }

    fn account_id(tag: u8) -> AccountId {
        AccountId::new([tag; 32])
    }

    fn actor(account_tag: u8, program_tag: u8) -> Actor {
        Actor {
            account_id: account_id(account_tag),
            program_account_id: account_id(program_tag),
        }
    }

    fn signer() -> lee_core::signing_key::SigningKeyState {
        lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([1; 32]))
    }

    fn witness_entry() -> WitnessEntry {
        WitnessEntry {
            auth_data: vec![5; 96],
            next: SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment: [6; 32],
            },
        }
    }

    fn admission_evidence() -> Vec<PublicAccountEvidence> {
        vec![
            PublicAccountEvidence::Key(signer()),
            PublicAccountEvidence::Pda {
                program: account_id(2),
                seed: PdaSeed::new([3; 32]),
            },
        ]
    }

    fn delivery(from: Actor, to: Actor, message: u8) -> Delivery<Actor> {
        Delivery {
            envelope: MessageEnvelope {
                from,
                to,
                message: vec![message],
            },
            grants: BTreeSet::new(),
            pda_seeds: BTreeSet::new(),
        }
    }

    fn public_transaction(fee: Option<FeeDeclaration>) -> PublicTransaction {
        PublicTransaction {
            message: lee::public_transaction::Message {
                admission_evidence: admission_evidence(),
                ..lee::public_transaction::Message::new_preserialized(
                    actor(4, 7),
                    vec![8],
                    lee::test_utils::signed_by([actor(5, 6)], [account_id(9)]),
                    BTreeMap::from([(account_id(9), Nonce(10))]),
                    fee,
                )
            },
            witness_set: lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        }
    }

    fn private_transaction() -> PrivacyPreservingTransaction {
        // A repeated send to one actor, and not a palindrome: a set would collapse the
        // sequence and a reversal would show, and execution replays them in emission order.
        let repeated = delivery(actor(3, 53), actor(4, 5), 6);
        let clear = Publication::Clear(MessageEnvelope {
            from: actor(44, 94),
            to: actor(45, 46),
            message: vec![47],
        });
        PrivacyPreservingTransaction {
            message: lee::privacy_preserving_transaction::Message {
                public_context: PublicExecutionContext {
                    promotions: BTreeSet::from([21, 27]),
                    ..PublicExecutionContext::default()
                },
                execution: ProvenExecution {
                    boundary: vec![
                        BoundaryStep::PrivateToPublic(repeated.clone()),
                        BoundaryStep::PrivateToPublic(Delivery {
                            grants: BTreeSet::from([actor(14, 61)]),
                            pda_seeds: BTreeSet::from([PdaSeed::new([15; 32])]),
                            ..delivery(actor(11, 61), actor(8, 9), 10)
                        }),
                        BoundaryStep::PrivateToPublic(delivery(actor(40, 90), actor(41, 42), 43)),
                        BoundaryStep::PrivateToPublic(repeated),
                        BoundaryStep::PublicToPrivate(Delivery {
                            grants: BTreeSet::from([actor(1, 71)]),
                            ..delivery(actor(16, 17), actor(18, 19), 20)
                        }),
                        BoundaryStep::EndPrivateSubtree,
                        BoundaryStep::EndPublicSubtree,
                    ],
                    async_messages: vec![
                        Publication::Sealed(SealedMessage {
                            commitment: Commitment::from_byte_array([22; 32]),
                            note: EncryptedNote {
                                epk: EphemeralPublicKey(vec![23; 2]),
                                ciphertext: Ciphertext::from_inner(vec![24; 3]),
                            },
                        }),
                        clear.clone(),
                        clear,
                    ],
                    recovery_bindings: Vec::new(),
                    public_root: Some(RootCall {
                        to: actor(25, 26),
                        message: vec![27; 2],
                    }),
                    private_actions: vec![],
                    validity: ValidityWindows::new_unbounded(),
                    program_image_claims: vec![
                        ProgramImageClaim::Disclosed {
                            account_id: account_id(30),
                            image_id: [31; 8],
                        },
                        ProgramImageClaim::Undisclosed { root: [32; 32] },
                    ],
                    proven_fee: None,
                    pda_bindings: BTreeSet::from([PdaBinding {
                        program_account_id: account_id(33),
                        seed: PdaSeed::new([34; 32]),
                        account_id: account_id(35),
                    }]),
                },
                nonces: BTreeMap::from([(account_id(28), Nonce(29))]),
                fee: Some(FeeDeclaration::new(account_id(30), 500_000, 3, 9_000_000)),
                admission_evidence: admission_evidence(),
            },
            witness_set: lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
                vec![],
                Proof::from_inner(vec![]),
            ),
        }
    }

    fn signed_public_body(corrupt: fn(&mut FfiPublicTransactionBody)) -> FfiPublicTransactionBody {
        let mut body = FfiPublicTransactionBody::from(PublicTransaction {
            witness_set: lee::public_transaction::WitnessSet::from_raw_parts(vec![witness_entry()]),
            ..public_transaction(None)
        });
        corrupt(&mut body);
        body
    }

    fn signed_private_body(
        corrupt: fn(&mut FfiPrivateTransactionBody),
    ) -> FfiPrivateTransactionBody {
        let mut body = FfiPrivateTransactionBody::from(PrivacyPreservingTransaction {
            witness_set: lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
                vec![witness_entry()],
                Proof::from_inner(vec![6; 8]),
            ),
            ..private_transaction()
        });
        corrupt(&mut body);
        body
    }

    fn edit<T>(list: &mut FfiVec<T>, edit: impl FnOnce(&mut Vec<T>)) {
        let mut entries = Vec::from(std::mem::replace(list, Vec::new().into()));
        edit(&mut entries);
        *list = entries.into();
    }

    /// The first claim is the disclosed one.
    fn drop_a_disclosed_image_id(claims: &mut [FfiProgramImageClaim]) {
        let claim = &mut claims[0];
        drop(unsafe { Box::from_raw(claim.image_id.cast_mut()) });
        claim.image_id = std::ptr::null();
    }

    fn duplicate_first_nonce(nonces: &mut Vec<FfiNonceEntry>) {
        let duplicate = FfiNonceEntry {
            account_id: nonces[0].account_id,
            nonce: nonces[0].nonce,
        };
        nonces.push(duplicate);
    }

    fn end_of_subtree_deliveries(
        steps: &mut [FfiBoundaryStep],
    ) -> impl Iterator<Item = &mut FfiDelivery> {
        steps
            .iter_mut()
            .filter(|step| {
                matches!(
                    step.kind,
                    FfiBoundaryStepKind::EndPrivateSubtree | FfiBoundaryStepKind::EndPublicSubtree
                )
            })
            .map(|step| &mut step.delivery)
    }

    fn zero_root_call() -> FfiRootCall {
        FfiRootCall {
            to: FfiActor {
                account_id: FfiBytes32::default(),
                program_account_id: FfiBytes32::default(),
            },
            message: FfiVec::default(),
        }
    }

    fn zero_delivery() -> FfiDelivery {
        FfiDelivery {
            from: FfiActor {
                account_id: FfiBytes32::default(),
                program_account_id: FfiBytes32::default(),
            },
            to: FfiActor {
                account_id: FfiBytes32::default(),
                program_account_id: FfiBytes32::default(),
            },
            message: FfiVec::default(),
            grants: FfiVec::default(),
            pda_seeds: FfiVec::default(),
        }
    }

    fn zero_inactive_payloads(body: &mut FfiPrivateTransactionBody) {
        body.message.has_public_root = false;
        drop(RootCall::from(std::mem::replace(
            &mut body.message.public_root,
            zero_root_call(),
        )));
        edit(&mut body.message.boundary, |steps| {
            for slot in end_of_subtree_deliveries(steps) {
                drop(Delivery::<Actor>::from(std::mem::replace(
                    slot,
                    zero_delivery(),
                )));
            }
        });
    }

    fn fill_inactive_payloads(body: &mut FfiPrivateTransactionBody) {
        body.message.has_public_root = false;
        edit(&mut body.message.boundary, |steps| {
            for slot in end_of_subtree_deliveries(steps) {
                let filled = Delivery {
                    grants: BTreeSet::from([actor(30, 33), actor(0, 71)]),
                    pda_seeds: BTreeSet::from([PdaSeed::new([31; 32])]),
                    ..delivery(actor(32, 33), actor(34, 35), 36)
                };
                drop(Delivery::<Actor>::from(std::mem::replace(
                    slot,
                    filled.into(),
                )));
            }
        });
    }

    fn free_public(body: FfiPublicTransactionBody) {
        unsafe {
            primitives_ffi_free_ffi_transaction(FfiTransaction {
                body: FfiTransactionBody {
                    public_body: Box::into_raw(Box::new(body)),
                    private_body: std::ptr::null_mut(),
                },
                kind: FfiTransactionKind::Public,
            });
        }
    }

    fn free_private(body: FfiPrivateTransactionBody) {
        unsafe {
            primitives_ffi_free_ffi_transaction(FfiTransaction {
                body: FfiTransactionBody {
                    public_body: std::ptr::null_mut(),
                    private_body: Box::into_raw(Box::new(body)),
                },
                kind: FfiTransactionKind::Private,
            });
        }
    }

    #[test]
    fn both_program_image_claim_kinds_roundtrip_over_the_ffi() {
        for claim in [
            ProgramImageClaim::Disclosed {
                account_id: account_id(1),
                image_id: [2; 8],
            },
            ProgramImageClaim::Undisclosed { root: [3; 32] },
        ] {
            let ffi: FfiProgramImageClaim = claim.into();
            assert_eq!(ProgramImageClaim::try_from(ffi), Ok(claim));
        }
    }

    #[test]
    fn a_claim_missing_a_pointer_its_tag_needs_is_a_null_pointer_error() {
        let disclosed_without_ids = FfiProgramImageClaim {
            image_claim_kind: FfiProgramImageClaimKind::Disclosed,
            account_id: std::ptr::null(),
            image_id: std::ptr::null(),
            root: Box::into_raw(Box::new([9; 32])),
        };
        assert_eq!(
            ProgramImageClaim::try_from(disclosed_without_ids),
            Err(PrimitiveOperationStatus::NullPointer)
        );

        let undisclosed_without_root = FfiProgramImageClaim {
            image_claim_kind: FfiProgramImageClaimKind::Undisclosed,
            account_id: std::ptr::null(),
            image_id: std::ptr::null(),
            root: std::ptr::null(),
        };
        assert_eq!(
            ProgramImageClaim::try_from(undisclosed_without_root),
            Err(PrimitiveOperationStatus::NullPointer)
        );
    }

    #[test]
    fn public_transaction_message_fee_and_admission_evidence_roundtrip_over_the_ffi() {
        for fee in [
            None,
            Some(FeeDeclaration {
                payer: account_id(3),
                gas_limit: 5,
                tip: 1,
                max_fee: 42,
            }),
        ] {
            let original = public_transaction(fee);

            let ffi: FfiPublicTransactionBody = original.clone().into();
            let back: PublicTransaction = Box::new(ffi).try_into().unwrap();

            assert_eq!(back.message, original.message);
        }
    }

    #[test]
    fn private_transaction_boundary_entry_and_admission_evidence_roundtrip_over_the_ffi() {
        let original = private_transaction();

        let ffi: FfiPrivateTransactionBody = original.clone().into();
        let back: PrivacyPreservingTransaction = Box::new(ffi).try_into().unwrap();

        assert_eq!(back.message, original.message);
    }

    #[test]
    fn a_private_transactions_fee_roundtrips_over_the_ffi() {
        // The proof commits to its fee, so a transaction rebuilt without it fails verification.
        // Fields apart from each other, so one landing in another's place is caught.
        let fallback = FeeFallback {
            nullifier: Nullifier::from_byte_array([71; 32]),
            root: [72; 32],
            commitment: Commitment::from_byte_array([73; 32]),
            ciphertext: Ciphertext::from_inner(vec![74; 3]),
            boundary: vec![BoundaryStep::EndPublicSubtree],
        };
        for fee in [
            None,
            Some(ProvenFee {
                refund_to: None,
                tip: 0,
                fallback: None,
            }),
            Some(ProvenFee {
                refund_to: Some(account_id(70)),
                tip: 9,
                fallback: Some(fallback),
            }),
        ] {
            let mut original = private_transaction();
            original.message.execution.proven_fee = fee;

            let ffi: FfiPrivateTransactionBody = original.clone().into();
            let back: PrivacyPreservingTransaction = Box::new(ffi).try_into().unwrap();

            assert_eq!(back.message, original.message);
        }
    }

    #[test]
    fn a_rejected_public_body_releases_every_buffer_whether_converted_or_freed() {
        assert!(PublicTransaction::try_from(Box::new(signed_public_body(|_| {}))).is_ok());
        let corruptions: [fn(&mut FfiPublicTransactionBody); 1] =
            [|body| edit(&mut body.message.nonces, duplicate_first_nonce)];
        for corrupt in corruptions {
            let converted = || {
                assert!(
                    PublicTransaction::try_from(Box::new(signed_public_body(corrupt))).is_err()
                );
            };
            let freed = || free_public(signed_public_body(corrupt));
            assert_eq!(net_allocations(converted), 0);
            assert_eq!(net_allocations(freed), 0);
        }
    }

    #[test]
    fn a_rejected_private_body_releases_every_buffer_whether_converted_or_freed() {
        assert!(
            PrivacyPreservingTransaction::try_from(Box::new(signed_private_body(|_| {}))).is_ok()
        );
        let corruptions: [fn(&mut FfiPrivateTransactionBody); 3] = [
            |body| body.message.block_validity_window = [5, 3],
            |body| {
                edit(&mut body.message.program_image_claims, |claims| {
                    drop_a_disclosed_image_id(claims);
                });
            },
            |body| edit(&mut body.message.nonces, duplicate_first_nonce),
        ];
        for corrupt in corruptions {
            let converted = || {
                assert!(
                    PrivacyPreservingTransaction::try_from(Box::new(signed_private_body(corrupt)))
                        .is_err()
                );
            };
            let freed = || free_private(signed_private_body(corrupt));
            assert_eq!(net_allocations(converted), 0);
            assert_eq!(net_allocations(freed), 0);
        }
    }

    #[test]
    fn inactive_payloads_are_reclaimed_whether_zero_initialized_or_allocated() {
        let shapes: [fn(&mut FfiPrivateTransactionBody); 2] =
            [zero_inactive_payloads, fill_inactive_payloads];
        for shape in shapes {
            let converted = || {
                let transaction =
                    PrivacyPreservingTransaction::try_from(Box::new(signed_private_body(shape)))
                        .unwrap();
                assert_eq!(transaction.message.execution.public_root, None);
            };
            let freed = || free_private(signed_private_body(shape));
            assert_eq!(net_allocations(converted), 0);
            assert_eq!(net_allocations(freed), 0);
        }
    }
}
