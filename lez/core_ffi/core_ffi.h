#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * The deadline a call gets when it passes 0.
 */
#define WALLET_FFI_CHAIN_DEFAULT_DEADLINE_MS 30000

/**
 * The longest deadline a call may ask for.
 */
#define WALLET_FFI_CHAIN_MAX_DEADLINE_MS 120000

typedef enum FfiPublicAccountEvidenceKind {
  FfiPublicAccountEvidenceKind_Key = 0,
  FfiPublicAccountEvidenceKind_Pda,
} FfiPublicAccountEvidenceKind;

/**
 * A signing key's type.
 */
typedef enum FfiKeyType {
  FfiKeyType_Schnorr = 0,
} FfiKeyType;

typedef enum FfiBoundaryStepKind {
  FfiBoundaryStepKind_PrivateToPublic = 0,
  FfiBoundaryStepKind_PublicToPrivate,
  FfiBoundaryStepKind_EndPrivateSubtree,
  FfiBoundaryStepKind_EndPublicSubtree,
} FfiBoundaryStepKind;

typedef enum FfiPublicationKind {
  FfiPublicationKind_Clear = 0,
  FfiPublicationKind_Sealed,
} FfiPublicationKind;

typedef enum FfiProgramImageClaimKind {
  FfiProgramImageClaimKind_Disclosed = 0,
  FfiProgramImageClaimKind_Undisclosed,
} FfiProgramImageClaimKind;

typedef enum FfiTransactionKind {
  FfiTransactionKind_Public = 0,
  FfiTransactionKind_Private,
} FfiTransactionKind;

typedef enum FfiBedrockStatus {
  FfiBedrockStatus_Pending = 0,
  FfiBedrockStatus_Safe,
  FfiBedrockStatus_Finalized,
} FfiBedrockStatus;

/**
 * Error codes returned by FFI functions.
 */
typedef enum FfiOperationError {
  /**
   * Operation completed successfully.
   */
  FfiOperationError_Success = 0,
  /**
   * A null pointer was passed where a valid pointer was expected.
   */
  FfiOperationError_NullPointer = 1,
  /**
   * Invalid UTF-8 string.
   */
  FfiOperationError_InvalidUtf8 = 2,
  /**
   * Invalid or malformed argument.
   */
  FfiOperationError_InvalidArgument = 3,
  /**
   * Error during sequencer initialization.
   */
  FfiOperationError_SequencerInitializationError = 4,
  /**
   * Wallet handle is not initialized.
   */
  FfiOperationError_WalletNotInitialized = 5,
  /**
   * Configuration error.
   */
  FfiOperationError_ConfigError = 6,
  /**
   * Storage/persistence error.
   */
  FfiOperationError_StorageError = 7,
  /**
   * Network/RPC error.
   */
  FfiOperationError_NetworkError = 8,
  /**
   * Query failed.
   */
  FfiOperationError_QueryError = 9,
  /**
   * Account not found.
   */
  FfiOperationError_AccountNotFound = 10,
  /**
   * Key not found for account.
   */
  FfiOperationError_KeyNotFound = 11,
  /**
   * Insufficient funds for operation.
   */
  FfiOperationError_InsufficientFunds = 12,
  /**
   * Invalid account ID format.
   */
  FfiOperationError_InvalidAccountId = 13,
  /**
   * Tokio runtime error.
   */
  FfiOperationError_RuntimeError = 14,
  /**
   * Password required but not provided.
   */
  FfiOperationError_PasswordRequired = 15,
  /**
   * Block synchronization error.
   */
  FfiOperationError_SyncError = 16,
  /**
   * Serialization/deserialization error.
   */
  FfiOperationError_SerializationError = 17,
  /**
   * Invalid conversion from FFI types to LEE types.
   */
  FfiOperationError_InvalidTypeConversion = 18,
  /**
   * Invalid Key value.
   */
  FfiOperationError_InvalidKeyValue = 19,
  /**
   * Invalid program bytecode.
   */
  FfiOperationError_InvalidBytecode = 20,
  /**
   * Fee payer cannot fund the fee reserve.
   */
  FfiOperationError_PayerCannotFund = 21,
  /**
   * Operation not supported yet.
   */
  FfiOperationError_NotSupported = 22,
  /**
   * Maximum response size exceeded.
   */
  FfiOperationError_ResponseTooBig = 23,
  /**
   * Message not found.
   */
  FfiOperationError_MessageNotFound = 24,
  /**
   * The password does not open the wallet storage, or the storage is corrupted.
   */
  FfiOperationError_WrongPassword = 25,
  /**
   * The transaction reverts when simulated and would still pay its fee, so it was not sent.
   */
  FfiOperationError_WouldRevert = 26,
  /**
   * The operation is valid, but can not be done at this wallet state. Example: creation of
   * second unique key.
   */
  FfiOperationError_Unapplicable = 27,
  /**
   * Invalid Hex string.
   */
  FfiOperationError_InvalidHex = 28,
  /**
   * The sequencer is not online yet (still bootstrapping from its channel); retry later.
   */
  FfiOperationError_SequencerNotReady = 29,
  /**
   * The sequencer's reply decoded but contradicts itself or the protocol: a record for
   * another key, a block whose hash does not recompute, or one that breaks the block layout.
   * A security signal, not a transient failure.
   */
  FfiOperationError_InconsistentResponse = 30,
  /**
   * Internal error (catch-all).
   */
  FfiOperationError_InternalError = 99,
} FfiOperationError;

/**
 * The state the executor is in.
 */
typedef enum FfiExecutorState {
  /**
   * Replaying the channel's finalized history up to the last slot the Bedrock node has
   * finalized. State queries fail until it is done.
   */
  FfiExecutorState_Bootstrapping = 0,
  /**
   * Following the channel and producing blocks on its turns.
   */
  FfiExecutorState_Online,
} FfiExecutorState;

/**
 * Which part of an `FfiDeclaredFee` is set.
 */
typedef enum FfiFeeKind {
  FfiFeeKind_None = 0,
  FfiFeeKind_Public = 1,
  FfiFeeKind_Private = 2,
} FfiFeeKind;

/**
 * What the head lookup found.
 */
typedef enum FfiChainHeadStatus {
  /**
   * `head` holds a verified block at the head.
   */
  FfiChainHeadStatus_Present = 0,
  /**
   * The sequencer reports an empty chain.
   */
  FfiChainHeadStatus_Empty = 1,
  /**
   * The head moved on every attempt (it rewound between reading its id and its block). No
   * claim about the chain is made; ask again.
   */
  FfiChainHeadStatus_Unsettled = 2,
} FfiChainHeadStatus;

/**
 * The endpoint the wallet's client talks to.
 */
typedef enum FfiEndpointKind {
  FfiEndpointKind_Http = 0,
  /**
   * A sequencer running in this process.
   */
  FfiEndpointKind_Embedded = 1,
} FfiEndpointKind;

/**
 * How the zone an endpoint reports serving compares with the wallet's. Says nothing about which
 * zone a returned block belongs to: see [`FfiZoneBinding`].
 */
typedef enum FfiZoneVerification {
  /**
   * The endpoint's zone was not compared with anything: the wallet has no configured zone and
   * has not resolved one yet.
   */
  FfiZoneVerification_Unverified = 0,
  /**
   * The endpoint serves the zone the wallet config pins.
   */
  FfiZoneVerification_Configured = 1,
  /**
   * The endpoint serves the zone the wallet resolved earlier (its signing zone).
   */
  FfiZoneVerification_WalletResolved = 2,
} FfiZoneVerification;

/**
 * Whether a returned block is bound to a zone by the protocol.
 */
typedef enum FfiZoneBinding {
  /**
   * Nothing in the block commits to a zone, so the endpoint's zone report does not establish
   * the block's zone. The only value the pinned protocol supports.
   */
  FfiZoneBinding_Unbound = 0,
} FfiZoneBinding;

/**
 * Why a reply was refused as inconsistent.
 */
typedef enum FfiChainViolation {
  FfiChainViolation_None = 0,
  /**
   * The block's id is not the id asked for.
   */
  FfiChainViolation_BlockIdMismatch = 1,
  /**
   * The block's contents do not hash to its header hash.
   */
  FfiChainViolation_HashMismatch = 2,
  /**
   * Fewer than the two trailing fee and clock transactions.
   */
  FfiChainViolation_TooFewTransactions = 3,
  /**
   * Not exactly one receipt per transaction before the trailing two.
   */
  FfiChainViolation_ReceiptCount = 4,
  /**
   * The last transaction is not the clock transaction for this block's id and timestamp.
   */
  FfiChainViolation_ClockTransaction = 5,
  /**
   * The second to last transaction is not a fee transaction.
   */
  FfiChainViolation_FeeTransaction = 6,
  /**
   * A `system_upgrader` transaction anywhere but directly before the fee transaction.
   */
  FfiChainViolation_SystemUpgradePlacement = 7,
  /**
   * A sequencer-injected transaction with a receipt other than the fee-exempt one.
   */
  FfiChainViolation_SystemInjectionReceipt = 8,
  /**
   * Block 1 is not shaped like genesis.
   */
  FfiChainViolation_GenesisShape = 9,
  /**
   * The endpoint serves another zone than the wallet's.
   */
  FfiChainViolation_ZoneMismatch = 10,
  /**
   * The sequencer returned a transaction for another hash.
   */
  FfiChainViolation_TransactionHashMismatch = 11,
} FfiChainViolation;

/**
 * A transaction's place in its block, as the pinned block layout fixes it.
 */
typedef enum FfiTransactionRole {
  /**
   * A user transaction. Its receipt is the block's receipt at the same position.
   */
  FfiTransactionRole_User = 0,
  /**
   * A bridge deposit the sequencer injected. Fee-exempt.
   */
  FfiTransactionRole_BridgeDeposit = 1,
  /**
   * The block's one `system_upgrader` transaction, directly before the fee transaction.
   */
  FfiTransactionRole_SystemUpgrade = 2,
  /**
   * The block's fee transaction, second to last. Has no receipt.
   */
  FfiTransactionRole_Fee = 3,
  /**
   * The block's clock transaction, last. Has no receipt.
   */
  FfiTransactionRole_Clock = 4,
  /**
   * A genesis setup transaction, in block 1. Fee-exempt.
   */
  FfiTransactionRole_Genesis = 5,
} FfiTransactionRole;

/**
 * What the inclusion lookup found.
 */
typedef enum FfiInclusionStatus {
  /**
   * The transaction is in the block described.
   */
  FfiInclusionStatus_Found = 0,
  /**
   * The sequencer has no transaction with this hash.
   */
  FfiInclusionStatus_NotFound = 1,
  /**
   * The transaction moved between blocks on every attempt, or vanished after it was seen
   * moving. No claim is made that it is absent; ask again.
   */
  FfiInclusionStatus_Unsettled = 2,
} FfiInclusionStatus;

/**
 * What the sequencer reported for a transaction hash.
 */
typedef enum FfiReceiptStatus {
  /**
   * No receipt: the sequencer does not know the hash, or it names a block's trailing fee or
   * clock transaction, which carry none. `wallet_ffi_get_transaction` tells the two apart.
   */
  FfiReceiptStatus_Unknown = 0,
  /**
   * Included, and its action applied.
   */
  FfiReceiptStatus_Applied = 1,
  /**
   * Included, but its action reverted. Its fee was still charged.
   */
  FfiReceiptStatus_Reverted = 2,
} FfiReceiptStatus;

/**
 * Enumeration to represent kinds of `FfiAccountIdentity`.
 */
typedef enum FfiAccountIdentityKind {
  FfiAccountIdentityKind_Public = 0,
  FfiAccountIdentityKind_PublicNoSign = 1,
  FfiAccountIdentityKind_PublicKeycard = 2,
  FfiAccountIdentityKind_PrivateOwned = 3,
  FfiAccountIdentityKind_PrivateForeign = 4,
  FfiAccountIdentityKind_PrivatePdaOwned = 5,
  FfiAccountIdentityKind_PrivatePdaForeign = 6,
  FfiAccountIdentityKind_PrivateShared = 7,
  FfiAccountIdentityKind_PrivatePdaShared = 8,
  FfiAccountIdentityKind_PublicPda = 9,
  FfiAccountIdentityKind_PublicForeign = 10,
} FfiAccountIdentityKind;

/**
 * Which of `Disclosed`/`Shadow`/`Undisclosed` a program (or dependency) is resolved as.
 */
typedef enum FfiProgramKind {
  FfiProgramKind_ProgramDisclosed = 0,
  FfiProgramKind_ProgramShadow = 1,
  FfiProgramKind_ProgramUndisclosed = 2,
} FfiProgramKind;

/**
 * 32-byte array type for `AccountId`, keys, hashes, etc.
 */
typedef struct FfiBytes32 {
  uint8_t data[32];
} FfiBytes32;

typedef struct FfiVec_u8 {
  uint8_t *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_u8;

typedef struct FfiVec_u8 FfiVecU8;

/**
 * Public keys for a private account (safe to expose).
 */
typedef struct FfiPrivateAccountKeys {
  /**
   * Nullifier public key (32 bytes).
   */
  struct FfiBytes32 nullifier_public_key;
  /**
   * Viewing public key (ML-KEM-768 encapsulation key, 1184 bytes).
   */
  FfiVecU8 viewing_public_key;
} FfiPrivateAccountKeys;

/**
 * One program's actor state on an account.
 */
typedef struct FfiActorState {
  /**
   * The program account ID.
   */
  struct FfiBytes32 program;
  /**
   * Pointer to actor state data bytes.
   */
  const uint8_t *data;
  /**
   * Length of actor state data.
   */
  uintptr_t data_len;
} FfiActorState;

/**
 * U128 - 16 bytes little endian.
 */
typedef struct FfiU128 {
  uint8_t data[16];
} FfiU128;

/**
 * Account data structure - C-compatible version of lee Account.
 *
 * Note: `nonce` is a u128 value represented as a little-endian
 * byte arrays since C doesn't have native u128 support.
 */
typedef struct FfiAccount {
  /**
   * Pointer to this account's actor states, ordered by program address. The native balance is
   * the actor state of the native token program.
   */
  const struct FfiActorState *actor_states;
  /**
   * Number of actor states.
   */
  uintptr_t actor_states_len;
  /**
   * Nonce as little-endian [u8; 16].
   */
  struct FfiU128 nonce;
} FfiAccount;

typedef struct FfiOption_FfiAccount {
  struct FfiAccount *value;
  bool is_some;
} FfiOption_FfiAccount;

typedef uint64_t FfiBlockId;

typedef struct FfiBytes32 FfiHashType;

typedef uint64_t FfiTimestamp;

typedef struct FfiBlockHeader {
  FfiBlockId block_id;
  FfiHashType prev_block_hash;
  FfiHashType hash;
  FfiTimestamp timestamp;
} FfiBlockHeader;

typedef struct FfiBytes32 FfiAccountId;

/**
 * Identifies one of an account's program actor states.
 */
typedef struct FfiActor {
  FfiAccountId account_id;
  FfiAccountId program_account_id;
} FfiActor;

/**
 * A declared public actor and whether the transaction's signatures authorize it.
 */
typedef struct FfiDeclaredActor {
  struct FfiActor actor;
  bool signer;
} FfiDeclaredActor;

typedef struct FfiVec_FfiDeclaredActor {
  struct FfiDeclaredActor *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiDeclaredActor;

typedef struct FfiVec_FfiDeclaredActor FfiDeclaredActorList;

typedef struct FfiVec_FfiAccountId {
  FfiAccountId *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiAccountId;

typedef struct FfiVec_FfiAccountId FfiAccountIdList;

typedef struct FfiVec_u64 {
  uint64_t *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_u64;

typedef struct FfiVec_u64 FfiPromotionList;

typedef struct FfiVec_FfiActor {
  struct FfiActor *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiActor;

typedef struct FfiVec_FfiActor FfiActorList;

typedef struct FfiPublicExecutionContext {
  FfiDeclaredActorList actors;
  FfiAccountIdList authorized_accounts;
  FfiPromotionList promotions;
  FfiActorList private_signers;
} FfiPublicExecutionContext;

typedef struct FfiVec_u8 FfiMessageDataList;

/**
 * How a proven transaction starts, as far as its proof discloses: a call to a public actor.
 */
typedef struct FfiRootCall {
  struct FfiActor to;
  FfiMessageDataList message;
} FfiRootCall;

/**
 * Fee declaration of a public transaction. Held inline (not behind a
 * pointer): a fee-exempt transaction carries `has_fee == false` and a zeroed
 * declaration.
 */
typedef struct FfiFeeDeclaration {
  FfiAccountId payer;
  uint64_t gas_limit;
  uint64_t tip;
  struct FfiU128 max_fee;
} FfiFeeDeclaration;

typedef struct FfiU128 FfiNonce;

/**
 * One signer's replay nonce.
 */
typedef struct FfiNonceEntry {
  FfiAccountId account_id;
  FfiNonce nonce;
} FfiNonceEntry;

typedef struct FfiVec_FfiNonceEntry {
  struct FfiNonceEntry *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiNonceEntry;

typedef struct FfiVec_FfiNonceEntry FfiNonceList;

/**
 * A signing key's type and 32-byte commitment.
 */
typedef struct FfiSigningKeyState {
  enum FfiKeyType key_type;
  struct FfiBytes32 key_commitment;
} FfiSigningKeyState;

typedef struct FfiPublicAccountEvidence {
  enum FfiPublicAccountEvidenceKind kind;
  /**
   * The account's initial key, for `Key` evidence.
   */
  struct FfiSigningKeyState key;
  FfiAccountId program;
  struct FfiBytes32 seed;
} FfiPublicAccountEvidence;

typedef struct FfiVec_FfiPublicAccountEvidence {
  struct FfiPublicAccountEvidence *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiPublicAccountEvidence;

typedef struct FfiVec_FfiPublicAccountEvidence FfiPublicAccountEvidenceList;

typedef struct FfiPublicMessage {
  struct FfiPublicExecutionContext public_context;
  struct FfiRootCall root;
  bool has_fee;
  struct FfiFeeDeclaration fee;
  FfiNonceList nonces;
  FfiPublicAccountEvidenceList admission_evidence;
} FfiPublicMessage;

/**
 * One signer's authentication data, and the key it rotates to.
 */
typedef struct FfiWitnessEntry {
  FfiVecU8 auth_data;
  struct FfiSigningKeyState next;
} FfiWitnessEntry;

typedef struct FfiVec_FfiWitnessEntry {
  struct FfiWitnessEntry *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiWitnessEntry;

typedef struct FfiVec_FfiWitnessEntry FfiWitnessEntryList;

typedef struct FfiPublicTransactionBody {
  FfiHashType hash;
  struct FfiPublicMessage message;
  FfiWitnessEntryList witness_set;
} FfiPublicTransactionBody;

typedef struct FfiVec_FfiBytes32 {
  struct FfiBytes32 *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiBytes32;

typedef struct FfiVec_FfiBytes32 FfiPdaSeedList;

typedef struct FfiDelivery {
  struct FfiActor from;
  struct FfiActor to;
  FfiMessageDataList message;
  FfiActorList grants;
  FfiPdaSeedList pda_seeds;
} FfiDelivery;

/**
 * One step of a proof's boundary trace. `delivery` is read and freed for every kind, so an
 * `EndPrivateSubtree` or `EndPublicSubtree` step must carry an initialized, empty one.
 */
typedef struct FfiBoundaryStep {
  enum FfiBoundaryStepKind kind;
  struct FfiDelivery delivery;
} FfiBoundaryStep;

typedef struct FfiVec_FfiBoundaryStep {
  struct FfiBoundaryStep *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiBoundaryStep;

typedef struct FfiVec_FfiBoundaryStep FfiBoundaryStepList;

typedef struct FfiMessageBody {
  struct FfiActor from;
  struct FfiActor to;
  FfiMessageDataList message;
} FfiMessageBody;

typedef struct FfiSealedMessage {
  struct FfiBytes32 commitment;
  FfiVecU8 epk;
  FfiVecU8 ciphertext;
} FfiSealedMessage;

/**
 * One async message a proof publishes. Both `body` and `sealed` are read and freed for every
 * kind, so the part `kind` does not select must be empty, not uninitialized.
 */
typedef struct FfiPublication {
  enum FfiPublicationKind kind;
  struct FfiMessageBody body;
  struct FfiSealedMessage sealed;
} FfiPublication;

typedef struct FfiVec_FfiPublication {
  struct FfiPublication *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiPublication;

typedef struct FfiVec_FfiPublication FfiPublicationList;

typedef struct FfiRecoveryBinding {
  FfiAccountId address;
  FfiVecU8 epk;
  FfiVecU8 ciphertext;
} FfiRecoveryBinding;

typedef struct FfiVec_FfiRecoveryBinding {
  struct FfiRecoveryBinding *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiRecoveryBinding;

typedef struct FfiVec_FfiRecoveryBinding FfiRecoveryBindingList;

typedef struct FfiEncryptedAccountData {
  FfiVecU8 ciphertext;
  FfiVecU8 epk;
} FfiEncryptedAccountData;

typedef struct FfiPrivateAction {
  struct FfiBytes32 nullifier;
  struct FfiBytes32 root;
  struct FfiBytes32 commitment;
  struct FfiEncryptedAccountData encrypted_post_state;
} FfiPrivateAction;

typedef struct FfiVec_FfiPrivateAction {
  struct FfiPrivateAction *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiPrivateAction;

typedef struct FfiVec_FfiPrivateAction FfiPrivateActionList;

typedef struct FfiProgramImageClaim {
  enum FfiProgramImageClaimKind image_claim_kind;
  const FfiAccountId *account_id;
  const uint32_t (*image_id)[8];
  const uint8_t (*root)[32];
} FfiProgramImageClaim;

typedef struct FfiVec_FfiProgramImageClaim {
  struct FfiProgramImageClaim *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiProgramImageClaim;

typedef struct FfiVec_FfiProgramImageClaim FfiProgramImageClaims;

/**
 * What a proof commits about its in-proof fee. The `has_*` flags mark which parts are present;
 * an absent part holds an empty value.
 */
typedef struct FfiProvenFee {
  bool has_refund_to;
  FfiAccountId refund_to;
  uint64_t tip;
  bool has_fallback;
  struct FfiBytes32 fallback_nullifier;
  struct FfiBytes32 fallback_root;
  struct FfiBytes32 fallback_commitment;
  /**
   * Under the ephemeral key of the private action spending `fallback_nullifier`.
   */
  FfiVecU8 fallback_ciphertext;
  FfiBoundaryStepList fallback_boundary;
} FfiProvenFee;

typedef struct FfiPrivacyPreservingMessage {
  struct FfiPublicExecutionContext public_context;
  FfiBoundaryStepList boundary;
  FfiPublicationList async_messages;
  FfiRecoveryBindingList recovery_bindings;
  bool has_public_root;
  struct FfiRootCall public_root;
  FfiNonceList nonces;
  FfiPrivateActionList private_actions;
  uint64_t block_validity_window[2];
  uint64_t timestamp_validity_window[2];
  FfiProgramImageClaims program_image_claims;
  FfiPublicAccountEvidenceList admission_evidence;
  bool has_proven_fee;
  struct FfiProvenFee proven_fee;
  /**
   * The fee declaration, paid by a public signer instead of inside the proof.
   */
  bool has_fee;
  struct FfiFeeDeclaration fee;
} FfiPrivacyPreservingMessage;

typedef FfiVecU8 FfiProof;

typedef struct FfiPrivateTransactionBody {
  FfiHashType hash;
  struct FfiPrivacyPreservingMessage message;
  FfiWitnessEntryList witness_set;
  FfiProof proof;
} FfiPrivateTransactionBody;

typedef struct FfiTransactionBody {
  struct FfiPublicTransactionBody *public_body;
  struct FfiPrivateTransactionBody *private_body;
} FfiTransactionBody;

typedef struct FfiTransaction {
  struct FfiTransactionBody body;
  enum FfiTransactionKind kind;
} FfiTransaction;

typedef struct FfiVec_FfiTransaction {
  struct FfiTransaction *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiTransaction;

typedef struct FfiVec_FfiTransaction FfiBlockBody;

/**
 * The fee one transaction paid; all zeros for a fee-exempt one.
 */
typedef struct FfiFeeReceipt {
  uint64_t gas_exec;
  uint64_t gas_stor;
  struct FfiU128 fee_base;
  struct FfiU128 tip;
  struct FfiU128 refund;
} FfiFeeReceipt;

typedef struct FfiTransactionReceipt {
  /**
   * `true`: applied; `false`: the action reverted, and its fee was still charged.
   */
  bool success;
  struct FfiFeeReceipt fee;
} FfiTransactionReceipt;

typedef struct FfiVec_FfiTransactionReceipt {
  struct FfiTransactionReceipt *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiTransactionReceipt;

typedef struct FfiBlock {
  struct FfiBlockHeader header;
  FfiBlockBody body;
  /**
   * One per user transaction, parallel to `body`; the trailing fee and clock transactions
   * have none.
   */
  struct FfiVec_FfiTransactionReceipt receipts;
  enum FfiBedrockStatus bedrock_status;
} FfiBlock;

typedef struct FfiOption_FfiBlock {
  struct FfiBlock *value;
  bool is_some;
} FfiOption_FfiBlock;

typedef struct FfiOption_FfiBlock FfiBlockOpt;

typedef struct FfiVec_FfiBlock {
  struct FfiBlock *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiBlock;

/**
 * 8-byte array type for event selectors.
 */
typedef struct FfiBytes8 {
  uint8_t data[8];
} FfiBytes8;

typedef struct FfiBytes8 FfiSelector;

typedef struct FfiEventRecord {
  FfiBlockId block_id;
  uint32_t tx_index;
  FfiHashType tx_hash;
  FfiAccountId program_account_id;
  FfiSelector selector;
  FfiVecU8 data;
} FfiEventRecord;

typedef struct FfiVec_FfiEventRecord {
  struct FfiEventRecord *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiEventRecord;

typedef struct FfiOption_FfiTransaction {
  struct FfiTransaction *value;
  bool is_some;
} FfiOption_FfiTransaction;

typedef enum PointerKind_Tag {
  PointerKind_Owned,
  PointerKind_Borrowed,
  PointerKind_Null,
} PointerKind_Tag;

typedef struct PointerKind {
  PointerKind_Tag tag;
  union {
    struct {
      void *owned;
    };
    struct {
      const void *borrowed;
    };
  };
} PointerKind;

typedef struct Pointer_Runtime {
  struct PointerKind kind;
} Pointer_Runtime;

/**
 * Wrapper around [`tokio::runtime::Runtime`] that can be safely passed across the FFI boundary.
 */
typedef struct Runtime {
  struct Pointer_Runtime inner;
} Runtime;

/**
 * FFI-owned sequencer.
 *
 * - `handle`: the [`SequencerHandle`] owning every actor the sequencer runs, with the ops server
 *   serving its health and metrics, if any.
 * - `runtime`: the [`Runtime`] used to run async queries against the node (either owned or
 *   borrowed), already FFI-safe.
 */
typedef struct SequencerServiceFFI {
  void *handle;
  struct Runtime runtime;
} SequencerServiceFFI;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_SequencerServiceFFI__FfiOperationError {
  struct SequencerServiceFFI *value;
  enum FfiOperationError error;
} PointerResult_SequencerServiceFFI__FfiOperationError;

typedef struct PointerResult_SequencerServiceFFI__FfiOperationError InitializedSequencerServiceFFIResult;

/**
 * Result of [`query_last_block`], returned **inline** (no heap allocation, so
 * there is no corresponding `free_*` to call).
 *
 * `block_id` is only meaningful when `error` is `Ok` *and* `is_some` is
 * `true`. An `Ok` result with `is_some == false` means the sequencer has no
 * finalized block yet (an empty chain) — which is distinct from an error.
 */
typedef struct LastBlockIdResult {
  uint64_t block_id;
  bool is_some;
  enum FfiOperationError error;
} LastBlockIdResult;

/**
 * Result of [`sequencer_ffi_query_executor_status`], returned **inline** (no
 * heap allocation, so there is no corresponding `free_*` to call).
 *
 * The other fields are only meaningful when `error` is `Ok`.
 */
typedef struct ExecutorStatusResult {
  enum FfiExecutorState state;
  /**
   * Height of the chain so far. Only meaningful when `has_height` is `true`,
   * which it always is when `Online`.
   */
  FfiBlockId height;
  bool has_height;
  /**
   * `Bootstrapping` only: the Bedrock slot bootstrapping completes at, the last one the
   * node had finalized when following the channel started. Only meaningful when
   * `has_target_slot` is `true`.
   */
  uint64_t target_slot;
  bool has_target_slot;
  /**
   * `Bootstrapping` only: the Bedrock slot the finalized history is replayed
   * up to. Only meaningful when `has_replayed_up_to_slot` is `true`.
   */
  uint64_t replayed_up_to_slot;
  bool has_replayed_up_to_slot;
  /**
   * `Online` only: whether it is this sequencer's turn to produce blocks.
   */
  bool is_our_turn;
  enum FfiOperationError error;
} ExecutorStatusResult;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiBlockOpt__FfiOperationError {
  FfiBlockOpt *value;
  enum FfiOperationError error;
} PointerResult_FfiBlockOpt__FfiOperationError;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiOption_FfiAccount_____FfiOperationError {
  struct FfiOption_FfiAccount *value;
  enum FfiOperationError error;
} PointerResult_FfiOption_FfiAccount_____FfiOperationError;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiHashType__FfiOperationError {
  FfiHashType *value;
  enum FfiOperationError error;
} PointerResult_FfiHashType__FfiOperationError;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiOption_FfiTransaction_____FfiOperationError {
  struct FfiOption_FfiTransaction *value;
  enum FfiOperationError error;
} PointerResult_FfiOption_FfiTransaction_____FfiOperationError;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiVec_FfiBlock_____FfiOperationError {
  struct FfiVec_FfiBlock *value;
  enum FfiOperationError error;
} PointerResult_FfiVec_FfiBlock_____FfiOperationError;

typedef struct FfiOption_u64 {
  uint64_t *value;
  bool is_some;
} FfiOption_u64;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiVec_FfiTransaction_____FfiOperationError {
  struct FfiVec_FfiTransaction *value;
  enum FfiOperationError error;
} PointerResult_FfiVec_FfiTransaction_____FfiOperationError;

/**
 * A place in an account's transactions, passed and returned **inline**.
 *
 * `entry` and `tx` are only meaningful when `is_some` is `true`. Without it the cursor is the
 * start of the transactions when passed, and their end when returned.
 */
typedef struct FfiAccountTransactionsCursor {
  uint64_t entry;
  uint64_t tx;
  bool is_some;
} FfiAccountTransactionsCursor;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_u64__FfiOperationError {
  uint64_t *value;
  enum FfiOperationError error;
} PointerResult_u64__FfiOperationError;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiVec_FfiEventRecord_____FfiOperationError {
  struct FfiVec_FfiEventRecord *value;
  enum FfiOperationError error;
} PointerResult_FfiVec_FfiEventRecord_____FfiOperationError;

/**
 * Opaque pointer to the Wallet instance.
 *
 * This type is never instantiated directly - it's used as an opaque handle
 * to hide the internal wallet structure from C code.
 */
typedef struct WalletHandle {
  uint8_t _private[0];
} WalletHandle;

/**
 * Single entry in the account list.
 */
typedef struct FfiAccountListEntry {
  struct FfiBytes32 account_id;
  bool is_public;
} FfiAccountListEntry;

/**
 * List of accounts returned by `wallet_ffi_list_accounts`.
 */
typedef struct FfiAccountList {
  struct FfiAccountListEntry *entries;
  uintptr_t count;
} FfiAccountList;

/**
 * The fee market priced off the head state.
 */
typedef struct FfiFeeState {
  /**
   * The block height the state settled at.
   */
  uint64_t height;
  uint64_t base_fee_exec;
  uint64_t base_fee_stor;
  uint64_t next_base_fee_exec_floor;
  uint64_t next_base_fee_exec_ceiling;
  uint64_t next_base_fee_stor_floor;
  uint64_t next_base_fee_stor_ceiling;
  uint64_t max_gas_exec;
  uint64_t max_gas_stor;
} FfiFeeState;

/**
 * What a dry run simulated a send to cost at `fee_state`. The fields marked public or private
 * apply to that kind of send only and are zeroed for the other.
 */
typedef struct FfiDryRunReport {
  struct FfiFeeState fee_state;
  /**
   * Cycles the transaction (private: its public part) metered.
   */
  uint64_t cycles;
  /**
   * Public: includes the tip.
   */
  struct FfiU128 fee_at_head;
  /**
   * Public: what admission holds from the payer, priced at the gas limit: the least
   * `max_fee` the sequencer accepts.
   */
  struct FfiU128 reserve_at_head;
  /**
   * The transaction's wire size, priced at the storage base fee.
   */
  uint64_t wire_bytes;
  /**
   * Public: why the action reverts, or null when it applies. A reverted action still pays its
   * fee.
   */
  char *revert_reason;
  /**
   * Private: blocks of steepest base fee climb the reserve covers, and the base fees after
   * them.
   */
  uint64_t headroom_blocks;
  uint64_t exec_ceiling;
  uint64_t stor_ceiling;
  /**
   * Private: the fee at the ceilings; the reserve is this clamped to the payer's balance.
   */
  struct FfiU128 headroom_reserve;
  /**
   * Private: pending credits claimed before the root.
   */
  uint64_t claims;
  /**
   * Private: the part of the claims reaching the payer.
   */
  struct FfiU128 swept;
} FfiDryRunReport;

/**
 * The in-proof fee of a privacy-preserving transaction.
 *
 * Its proof debits `reserve` from `payer` and pays `tip` of it to the producer. The surplus over
 * the fee charged and the tip is refunded to `refund_to` when `has_refund_to`, else to the
 * payer's alias.
 */
typedef struct FfiPrivateFee {
  FfiAccountId payer;
  struct FfiU128 reserve;
  uint64_t tip;
  bool has_refund_to;
  FfiAccountId refund_to;
} FfiPrivateFee;

/**
 * The fee a send declared. Only the part `kind` names is set; the other is zeroed.
 */
typedef struct FfiDeclaredFee {
  enum FfiFeeKind kind;
  struct FfiFeeDeclaration public_fee;
  struct FfiPrivateFee private_fee;
} FfiDeclaredFee;

/**
 * Result of a transfer operation.
 *
 * A call overwrites the strings it holds without freeing them: free a filled result with
 * `wallet_ffi_free_transfer_result` before passing it to another call, or they leak.
 */
typedef struct FfiTransferResult {
  /**
   * Transaction hash (null-terminated string, or null on failure).
   */
  char *tx_hash;
  /**
   * Whether the transfer succeeded.
   */
  bool success;
  /**
   * Whether the transfer was only simulated, leaving `tx_hash` null; `dry_run` holds its
   * report.
   */
  bool is_dry_run;
  struct FfiDryRunReport dry_run;
  /**
   * The fee the transfer declared or, on a dry run, would declare.
   */
  struct FfiDeclaredFee fee;
} FfiTransferResult;

/**
 * A verified block's header, status and counts. Holds no heap memory.
 */
typedef struct FfiBlockHeaderView {
  struct FfiBlockHeader header;
  /**
   * As the sequencer reports it. Not covered by the block hash and not proven.
   */
  enum FfiBedrockStatus bedrock_status;
  /**
   * Transactions in the block, the trailing fee and clock transactions included.
   */
  uint64_t transaction_count;
  /**
   * Receipts in the block: `transaction_count - 2`.
   */
  uint64_t receipt_count;
} FfiBlockHeaderView;

/**
 * Where an answer came from.
 */
typedef struct FfiChainProvenance {
  enum FfiEndpointKind endpoint_kind;
  /**
   * SHA-256 of a domain tag and the endpoint URL without credentials or fragment; a fixed
   * value for an embedded sequencer. Identifies the endpoint without exposing its URL.
   */
  struct FfiBytes32 endpoint_id;
  /**
   * The zone the endpoint reports serving, read in a separate request from the block.
   */
  struct FfiBytes32 endpoint_zone_id;
  /**
   * How that report compares with the wallet's zone. Not the block's provenance.
   */
  enum FfiZoneVerification endpoint_zone_verification;
  /**
   * Whether the block itself is bound to a zone: always `Unbound` at the pinned protocol.
   */
  enum FfiZoneBinding block_zone_binding;
} FfiChainProvenance;

/**
 * The chain head. Holds no heap memory.
 */
typedef struct FfiChainHead {
  enum FfiChainHeadStatus status;
  /**
   * Meaningful only when `status` is `Present`; zeroed otherwise.
   */
  struct FfiBlockHeaderView head;
  struct FfiChainProvenance provenance;
  /**
   * Set only when the call returns `InconsistentResponse`.
   */
  enum FfiChainViolation violation;
} FfiChainHead;

/**
 * A block's header. Holds no heap memory.
 */
typedef struct FfiBlockHeaderLookup {
  bool found;
  /**
   * Meaningful only when `found`; zeroed otherwise.
   */
  struct FfiBlockHeaderView view;
  struct FfiChainProvenance provenance;
  /**
   * Set only when the call returns `InconsistentResponse`.
   */
  enum FfiChainViolation violation;
} FfiBlockHeaderLookup;

typedef struct FfiVec_FfiTransactionRole {
  enum FfiTransactionRole *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiTransactionRole;

/**
 * A whole block. Owns `block` and `roles`; release with `wallet_ffi_free_block_lookup`.
 */
typedef struct FfiBlockLookup {
  bool found;
  /**
   * The verified block, or null when not found.
   */
  struct FfiBlock *block;
  /**
   * One role per transaction in `block`, in order; empty when not found.
   */
  struct FfiVec_FfiTransactionRole roles;
  struct FfiChainProvenance provenance;
  /**
   * Set only when the call returns `InconsistentResponse`.
   */
  enum FfiChainViolation violation;
} FfiBlockLookup;

/**
 * The receipt the sequencer reported for one transaction hash. Holds no heap memory.
 */
typedef struct FfiTransactionReceiptLookup {
  enum FfiReceiptStatus status;
  /**
   * Set when every fee field is zero: a fee-exempt transaction (genesis or system-injected),
   * which paid nothing. Always `false` when `status` is `Unknown`.
   */
  bool fee_exempt;
  /**
   * The receipt as reported, fees as exact little-endian `u128`s. All zeros when `status` is
   * `Unknown`. Charged amount: `fee_base + tip`; `refund` went back to the payer.
   */
  struct FfiTransactionReceipt receipt;
} FfiTransactionReceiptLookup;

/**
 * Where a transaction sits. Holds no heap memory.
 */
typedef struct FfiTransactionInclusion {
  enum FfiInclusionStatus status;
  /**
   * The rest is meaningful only when `status` is `Found`; zeroed otherwise.
   */
  FfiBlockId block_id;
  struct FfiBytes32 block_hash;
  /**
   * As the sequencer reports it. Not proven.
   */
  enum FfiBedrockStatus bedrock_status;
  /**
   * Index in the block's transactions.
   */
  uint64_t position;
  enum FfiTransactionRole role;
  /**
   * The block's own receipt at `position`, classified as T32.2 does; `Unknown` for the fee
   * and clock transactions, which have none.
   */
  struct FfiTransactionReceiptLookup receipt;
  struct FfiChainProvenance provenance;
  /**
   * Set only when the call returns `InconsistentResponse`.
   */
  enum FfiChainViolation violation;
} FfiTransactionInclusion;

/**
 * What every send declares in place of the wallet's defaults. A field whose `has_*` flag is
 * false keeps the default.
 */
typedef struct FfiFeeParams {
  /**
   * Public: the execution gas limit, else the cycles a simulation measures plus the configured
   * margin.
   */
  bool has_gas_limit;
  uint64_t gas_limit;
  /**
   * Public: the fee cap, else the reserve at the headroom's base fees. A cap below the dry
   * run's `reserve_at_head` is rejected by the sequencer.
   */
  bool has_max_fee;
  struct FfiU128 max_fee;
  /**
   * The tip, charged on top of the base fees: declared, or paid inside the proof.
   */
  uint64_t tip;
  /**
   * Blocks of steepest base fee climb a fee is priced to cover (a public cap, a private
   * reserve), else the configured ones.
   */
  bool has_headroom_blocks;
  uint64_t headroom_blocks;
  /**
   * Privacy-preserving: the account paying every fee, else each send picks its payer. An owned
   * private account pays inside the proof; with `payer_is_public`, a public account the
   * transaction already signs with declares the fee.
   */
  bool has_payer;
  bool payer_is_public;
  FfiAccountId payer;
  /**
   * Private: the public account the surplus is refunded to, else the payer's alias. Any
   * account the transaction does not credit publicly is linked to it.
   */
  bool has_refund_to;
  FfiAccountId refund_to;
} FfiFeeParams;

typedef struct FfiBytes32 FfiPdaSeed;

/**
 * An account identity used by `AccountManager`.
 *
 * Public PDAs and foreign and shared private PDAs require `authority` and `seed`, and
 * `PublicForeign` requires `initial_key`; other kinds ignore them. Their account IDs are checked
 * on import and derived on export.
 *
 * `PrivateOwned` and `PrivatePdaOwned` use the wallet's stored account data.
 * Both are imported and exported as `PrivateOwned`.
 */
typedef struct FfiAccountIdentity {
  enum FfiAccountIdentityKind kind;
  struct FfiBytes32 account_id;
  /**
   * NUL-terminated UTF-8, borrowed on input. When returned by `wallet_ffi_resolve_*` it is the
   * wallet's, freed by `wallet_ffi_free_account_identity`.
   */
  char *key_path;
  struct FfiSigningKeyState initial_key;
  struct FfiBytes32 authority;
  FfiPdaSeed seed;
  struct FfiBytes32 authorization_secret_key;
  struct FfiBytes32 nullifier_secret_key;
  struct FfiBytes32 nullifier_public_key;
  const uint8_t *viewing_public_key;
  uintptr_t viewing_public_key_len;
} FfiAccountIdentity;

/**
 * An account identity with the program actor state it selects, whether it authorizes, and the
 * openings of the blinded addresses it is reached at.
 *
 * `authorizes` covers that actor alone, for a public account and a private one alike.
 *
 * `address_openings` must point to `address_openings_size` openings, or be null if that is 0.
 */
typedef struct FfiAccountMention {
  struct FfiAccountIdentity identity;
  struct FfiBytes32 program_account_id;
  bool authorizes;
  const struct FfiBytes32 *address_openings;
  uintptr_t address_openings_size;
} FfiAccountMention;

/**
 * Result of a generic transaction operation.
 *
 * A call overwrites the strings and secrets it holds without freeing them: free a filled result
 * with `wallet_ffi_free_transaction_result` before passing it to another call, or they leak.
 */
typedef struct FfiTransactionResult {
  /**
   * Transaction hash (null-terminated string, or null on failure).
   */
  char *tx_hash;
  /**
   * Whether the transaction succeeded.
   */
  bool success;
  const struct FfiBytes32 *secrets_data;
  /**
   * Public transactions have 0 secrets.
   */
  uintptr_t secrets_size;
  /**
   * Whether the transaction was only simulated, leaving `tx_hash` null; `dry_run` holds its
   * report.
   */
  bool is_dry_run;
  struct FfiDryRunReport dry_run;
  /**
   * The fee the transaction declared or, on a dry run, would declare.
   */
  struct FfiDeclaredFee fee;
} FfiTransactionResult;

/**
 * Intended to be created manually.
 */
typedef struct FfiProgram {
  const uint8_t *elf_data;
  uintptr_t elf_size;
} FfiProgram;

typedef struct FfiProgramHeader {
  struct FfiBytes32 image_id;
  struct FfiBytes32 program_first_segment;
  bool immutable;
} FfiProgramHeader;

/**
 * Intended to be created manually.
 */
typedef struct FfiMembershipProof {
  uintptr_t index;
  const struct FfiBytes32 *path;
  uintptr_t path_len;
} FfiMembershipProof;

/**
 * Intended to be created manually.
 */
typedef struct FfiDependency {
  struct FfiProgram program;
  /**
   * Where `program` is actually deployed. Ignored for `ProgramShadow`, whose account id is
   * always derived from `program` instead — never a real header's address.
   */
  struct FfiBytes32 account_id;
  enum FfiProgramKind kind;
  struct FfiProgramHeader program_header;
  struct FfiMembershipProof membership_proof;
} FfiDependency;

/**
 * Every program an execution may dispatch, each paired with the account it is deployed at.
 * `programs` is empty for native execution, which has no bytecode to supply.
 *
 * Intended to be created manually.
 */
typedef struct FfiProgramCatalog {
  const struct FfiDependency *programs;
  uintptr_t programs_size;
} FfiProgramCatalog;

typedef struct LabelAvailability {
  bool is_available;
  enum FfiOperationError error;
} LabelAvailability;

typedef struct FfiAccountIdWithPrivacy {
  struct FfiBytes32 account_id;
  bool is_private;
} FfiAccountIdWithPrivacy;

typedef struct AccountIdResolvedFromLabel {
  struct FfiAccountIdWithPrivacy account_id;
  enum FfiOperationError error;
} AccountIdResolvedFromLabel;

typedef struct LabelList {
  const char **labels_data;
  uintptr_t labels_size;
  enum FfiOperationError error;
} LabelList;

typedef struct FfiCreateWalletOutput {
  struct WalletHandle *wallet;
  /**
   * C compatible(null terminated) string.
   */
  char *mnemonic;
} FfiCreateWalletOutput;

/**
 * One transaction as the sequencer reported it.
 *
 * Owns `transaction` when it is non-null; release with `wallet_ffi_free_transaction_lookup`.
 */
typedef struct FfiTransactionLookup {
  /**
   * `false`: the sequencer has no transaction with this hash.
   */
  bool found;
  /**
   * The block the sequencer reports the transaction in; 0 when not found.
   */
  FfiBlockId block_id;
  /**
   * The transaction, or null when not found.
   */
  struct FfiTransaction *transaction;
} FfiTransactionLookup;

typedef struct FfiBytes32 FfiNullifierPublicKey;

/**
 * A message sent to one of this wallet's accounts and not received yet.
 */
typedef struct FfiPendingMessage {
  /**
   * The message's position in the commitment tree, which
   * `wallet_ffi_receive_pending_message` takes.
   */
  uint64_t position;
  /**
   * The wallet's account the message is sent to.
   */
  struct FfiBytes32 receiving_account;
  /**
   * The sending actor's account.
   */
  struct FfiBytes32 from_account;
  /**
   * The sending actor's program.
   */
  struct FfiBytes32 from_program;
  /**
   * The program that receives the message on `receiving_account`.
   */
  struct FfiBytes32 to_program;
  /**
   * Pointer to the message bytes.
   */
  const uint8_t *message;
  /**
   * Length of the message bytes.
   */
  uintptr_t message_len;
} FfiPendingMessage;

/**
 * List of pending messages returned by `wallet_ffi_list_pending_messages`.
 */
typedef struct FfiPendingMessageList {
  struct FfiPendingMessage *entries;
  uintptr_t count;
} FfiPendingMessageList;

/**
 * The async messages a receipt sends: the destinations `async_destination` and
 * `seal_destination` take, and the indices of those it executes at once.
 */
typedef struct FfiAsyncDelivery {
  const struct FfiAccountMention *async_destinations;
  uintptr_t async_destinations_size;
  const struct FfiAccountMention *seal_destinations;
  uintptr_t seal_destinations_size;
  const uint64_t *public_promotions;
  uintptr_t public_promotions_size;
  const uint64_t *private_promotions;
  uintptr_t private_promotions_size;
  bool listed_only;
} FfiAsyncDelivery;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * # Safety
 * It's up to the caller to pass a proper pointer, if somehow from c/c++ side
 * this is called with a type which doesn't come from a returned `CString` it
 * will cause a segfault.
 */
void primitives_ffi_free_cstring(char *block);

/**
 * Free private account keys struct.
 *
 * # Safety
 * The keys must be valid.
 */
void primitives_ffi_free_private_account_keys_owned(struct FfiPrivateAccountKeys keys);

/**
 * Free private boxed account keys pointer.
 *
 * # Safety
 * The keys must be valid. Pointer must not be used again.
 */
void primitives_ffi_free_private_account_keys_boxed(struct FfiPrivateAccountKeys *keys);

/**
 * Free private boxed account keys pointer.
 *
 * # Safety
 * The keys must be valid. Pointer must not be used again.
 */
void primitives_ffi_free_private_account_keys(struct FfiPrivateAccountKeys *keys);

/**
 * Frees the resources associated with the given ffi account option.
 *
 * Takes ownership of the whole allocation produced by a `query_*` call: the
 * outer `Box<FfiOption<FfiAccount>>` (the `PointerResult.value` pointer), the
 * inner `Box<FfiAccount>` (when present) and its data buffer.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiOption<FfiAccount>` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiOption<FfiAccount>` produced by this library and not yet freed.
 */
void primitves_ffi_free_ffi_account_opt(struct FfiOption_FfiAccount *val);

/**
 * Frees the resources owned by an `FfiBlock` value.
 *
 * This frees the block's transaction bodies and receipts (the only heap-owning
 * fields); the header/status fields are `Copy`. It operates on the struct by value because
 * it is an element-level helper, used both for the vector path
 * ([`free_ffi_block_vec`]) and the optional path ([`free_ffi_block_opt`]) — in
 * neither case is an `FfiBlock` itself wrapped in its own outer box.
 *
 * # Arguments
 *
 * - `val`: An instance of `FfiBlock`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a valid instance of `FfiBlock` produced by this library and not yet freed.
 */
void primitives_ffi_free_ffi_block(struct FfiBlock val);

/**
 * Frees the resources associated with the given ffi block option.
 *
 * Takes ownership of the whole allocation: the
 * outer `Box<FfiBlockOpt>` (the `PointerResult.value` pointer), the inner
 * `Box<FfiBlock>` (when present), and that block's transaction bodies.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiBlockOpt` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiBlockOpt` produced by this library and not yet freed.
 */
void primitives_ffi_free_ffi_block_opt(FfiBlockOpt *val);

/**
 * Frees the resources associated with the given ffi block vector.
 *
 * Takes ownership of the whole allocation: the
 * outer `Box<FfiVec<FfiBlock>>` (the `PointerResult.value` pointer), the
 * vector's backing buffer, and every block within it.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiVec<FfiBlock>` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiVec<FfiBlock>` produced by this library and not yet freed.
 */
void primitives_ffi_free_ffi_block_vec(struct FfiVec_FfiBlock *val);

/**
 * Frees the resources associated with the given vector of ffi event records.
 *
 * Takes ownership of the whole allocation: the outer
 * `Box<FfiVec<FfiEventRecord>>` (the `PointerResult.value` pointer), the vector's
 * backing buffer, and every record's payload within it.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiVec<FfiEventRecord>` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiVec<FfiEventRecord>` produced by this library and not yet freed.
 */
void primitives_ffi_free_ffi_event_record_vec(struct FfiVec_FfiEventRecord *val);

/**
 * Frees the resources associated with the given ffi transaction.
 *
 * # Arguments
 *
 * - `val`: An instance of `FfiTransaction`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a valid instance of `FfiTransaction`, its inactive payloads initialized as
 *   `sequencer_ffi_send_transaction` requires.
 */
void primitives_ffi_free_ffi_transaction(struct FfiTransaction val);

/**
 * Frees the resources associated with the given ffi transaction option.
 *
 * Takes ownership of the whole allocation: the
 * outer `Box<FfiOption<FfiTransaction>>` (the `PointerResult.value` pointer),
 * the inner `Box<FfiTransaction>` (when present), and its body.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiOption<FfiTransaction>` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiOption<FfiTransaction>` produced by this library and not yet
 *   freed.
 */
void primitives_ffi_free_ffi_transaction_opt(struct FfiOption_FfiTransaction *val);

/**
 * Frees the resources associated with the given vector of ffi transactions.
 *
 * Takes ownership of the whole allocation: the
 * outer `Box<FfiVec<FfiTransaction>>` (the `PointerResult.value` pointer), the
 * vector's backing buffer, and every transaction within it.
 *
 * # Arguments
 *
 * - `val`: The `*mut FfiVec<FfiTransaction>` returned in `PointerResult.value`.
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a pointer to an `FfiVec<FfiTransaction>` produced by this library and not yet freed.
 */
void primitives_ffi_free_ffi_transaction_vec(struct FfiVec_FfiTransaction *val);

/**
 * Prepares `home` for [`sequencer_ffi_start_sequencer`] the way `sequencer_service setup` does:
 * creates it with its config, channel signing key and Bedrock funding public key.
 *
 * The config is the one at `config` with `home` filled in, keeping its genesis only with
 * `create_channel`. An existing channel signing key is kept, as it may already be staked. A home
 * that is already set up is refused.
 *
 * # Arguments
 *
 * - `home`: The home to create.
 * - `args_json`: `setup`'s options as a JSON object:
 *   - `config`: Path of the config to copy into the home.
 *   - `funding_public_key`: In hex, a funded key in the Bedrock node's wallet; it pays the node's
 *     inscriptions.
 *   - `create_channel` (optional, `false`): Keeps the config's genesis, so starting creates the
 *     channel if it does not exist.
 * - `out_channel_public_key`: Receives the channel signing public key, which is the key to stake;
 *   null to skip it.
 *
 * # Returns
 *
 * `Success`; `NullPointer` or `InvalidUtf8` for a bad string; `InvalidArgument` for `args_json`
 * that is not an object of those fields; `ConfigError` when the home cannot be set up: an
 * unreadable or invalid config, an invalid funding key, or a home already set up.
 *
 * # Safety
 * The caller must ensure that:
 * - `home` and `args_json` are valid pointers to null-terminated UTF-8 strings.
 * - `out_channel_public_key` is null or a valid pointer to an `FfiBytes32`.
 */
enum FfiOperationError sequencer_ffi_setup(const char *home,
                                           const char *args_json,
                                           struct FfiBytes32 *out_channel_public_key);

/**
 * Creates and starts a sequencer out of `home` the way `sequencer_service start` does, with
 * `overrides_json` over its defaults.
 *
 * That includes serving the RPC on `rpc_listen_address`, and `/ping`, `/health` and `/metrics` on
 * the metrics address.
 *
 * Blocks until the sequencer has started, which with `wait_for_channel` lasts until the channel
 * exists.
 *
 * # Arguments
 *
 * - `runtime`: A runtime for the sequencer to run on, or null to have the sequencer create and own
 *   one.
 * - `home`: The sequencer's home: it holds the database, and by default the config
 *   (`<home>/sequencer_config.json`) and keys.
 * - `overrides_json`: `start`'s other options as a JSON object of their names, each left out
 *   taking its default: `config` (null for `<home>/sequencer_config.json`, the config `setup`
 *   wrote), `create_channel`, `wait_for_channel`, `channel_signing_key_file`,
 *   `funding_public_key`, `bedrock_node_url`, `channel_id`, `rpc_listen_address` (`127.0.0.1:3040`
 *   unless given), `metrics_listen_address`, `gossip_listen_addr`, `gossip_bootstrap_peers` (an
 *   array) and `gossip_external_addr`. See `sequencer_service start --help`. Unlike `start`, no
 *   option falls back to a `SEQUENCER_*` env var. Null or empty for no overrides; anything else is
 *   refused with `InvalidArgument`.
 *
 * # Returns
 *
 * An `InitializedSequencerServiceFFIResult` containing either a pointer to the
 * initialized `SequencerServiceFFI` or an error code.
 *
 * # Safety
 * The caller must ensure that:
 * - `runtime` is either null or a valid pointer to a [`Runtime`] that outlives the sequencer.
 * - `home` is a valid pointer to a null-terminated UTF-8 string.
 * - `overrides_json` is null or a valid pointer to a null-terminated UTF-8 string.
 */
InitializedSequencerServiceFFIResult sequencer_ffi_start_sequencer(const struct Runtime *runtime,
                                                                   const char *home,
                                                                   const char *overrides_json);

/**
 * Sets the caller name `blockchain_module` sees; call before [`sequencer_ffi_start_sequencer`].
 *
 * # Safety
 * `module_name` must be a valid C string.
 */
enum FfiOperationError sequencer_ffi_set_module_origin(const char *module_name);

/**
 * Whether every task of the sequencer is still running, as its `/health` reports.
 *
 * Gossip is not part of it: without gossip the node keeps running on L1 alone. A sequencer that
 * is no longer healthy stays so; stop it and start a new one.
 *
 * # Safety
 * `sequencer` must be a valid pointer to a `SequencerServiceFFI` created by this library.
 */
bool sequencer_ffi_is_healthy(const struct SequencerServiceFFI *sequencer);

/**
 * Stops and frees the resources associated with the given sequencer service.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the `SequencerServiceFFI` instance to be stopped.
 *
 * # Returns
 *
 * An `OperationStatus` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a `SequencerServiceFFI` instance
 * - The `SequencerServiceFFI` instance was created by this library
 * - The pointer will not be used after this function returns
 */
enum FfiOperationError sequencer_ffi_stop_sequencer(struct SequencerServiceFFI *sequencer);

/**
 * Initializes logging for the sequencer at `level`.
 *
 * - `level` is a null-terminated string (`off`/`error`/`warn`/`info`/`debug`/ `trace`,
 *   case-insensitive); null or unparseable falls back to `info`.
 *
 * `RUST_LOG`, when set, overrides `level` (e.g. `info,sequencer_core=debug`).
 *
 * # Safety
 * - `level` must be a valid null-terminated C string, or null.
 * - First call to this function wins; subsequent calls are no-ops.
 */
void sequencer_ffi_init_logger(const char *level);

/**
 * Query the last block id from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 *
 * # Returns
 *
 * A [`LastBlockIdResult`] indicating success or failure. The block id is
 * returned inline; nothing needs to be freed.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct LastBlockIdResult sequencer_ffi_query_last_block(const struct SequencerServiceFFI *sequencer);

/**
 * Query the state the executor is in: bootstrapping from the channel or online.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 *
 * # Returns
 *
 * An [`ExecutorStatusResult`] indicating success or failure. It is returned
 * inline; nothing needs to be freed.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct ExecutorStatusResult sequencer_ffi_query_executor_status(const struct SequencerServiceFFI *sequencer);

/**
 * Query the block by id from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `block_id`: `u64` number of block id
 *
 * # Returns
 *
 * A `PointerResult<FfiBlockOpt, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_FfiBlockOpt__FfiOperationError sequencer_ffi_query_block(const struct SequencerServiceFFI *sequencer,
                                                                              FfiBlockId block_id);

/**
 * Query the block by hash from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of block
 *
 * # Returns
 *
 * A `PointerResult<FfiBlockOpt, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_FfiBlockOpt__FfiOperationError sequencer_ffi_query_block_by_hash(const struct SequencerServiceFFI *sequencer,
                                                                                      FfiHashType hash);

/**
 * Query the account by id from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `account_id`: `FfiAccountId` - id of queried account
 *
 * # Returns
 *
 * A `PointerResult<FfiOption<FfiAccount>, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_FfiOption_FfiAccount_____FfiOperationError sequencer_ffi_query_account(const struct SequencerServiceFFI *sequencer,
                                                                                            FfiAccountId account_id);

/**
 * Send transaction into sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `tx`: `FfiTransaction` object
 *
 * # Returns
 *
 * A `PointerResult<u8, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 * - `transaction` is initialized throughout, inactive payloads included: a private body's
 *   `public_root` without `has_public_root`, and the `delivery` of an `EndPrivateSubtree` or
 *   `EndPublicSubtree` step, are converted and freed too, so they must be empty, not
 *   uninitialized.
 */
struct PointerResult_FfiHashType__FfiOperationError sequencer_ffi_send_transaction(const struct SequencerServiceFFI *sequencer,
                                                                                   struct FfiTransaction transaction);

/**
 * Query the transaction by hash from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of transaction
 *
 * # Returns
 *
 * A `PointerResult<FfiOption<FfiTransaction>, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_FfiOption_FfiTransaction_____FfiOperationError sequencer_ffi_query_transaction(const struct SequencerServiceFFI *sequencer,
                                                                                                    FfiHashType hash);

/**
 * Query the blocks by block range from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `before`: `FfiOption<u64>` - end block of query
 * - `limit`: `u64` - number of blocks to query before `before`
 *
 * # Returns
 *
 * A `PointerResult<FfiVec<FfiBlock>, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_FfiVec_FfiBlock_____FfiOperationError sequencer_ffi_query_block_vec(const struct SequencerServiceFFI *sequencer,
                                                                                         struct FfiOption_u64 before,
                                                                                         uint64_t limit);

/**
 * Query the transactions range by account id from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `account_id`: `FfiAccountId` - id of queried account
 * - `cursor`: `FfiAccountTransactionsCursor` - where the page starts: the `next_cursor` of the
 *   page before, queried with the same `newest_first`, or one with `is_some == false` for the
 *   first page
 * - `limit`: `u64` - number of transactions to query, at most 100; more returns `InvalidArgument`
 * - `newest_first`: `bool` - whether the pages go from the account's latest transaction back
 *   rather than from its first on
 * - `next_cursor`: where to write the cursor of the next page, with `is_some == false` if there is
 *   none or the query failed; may be null
 *
 * # Returns
 *
 * A `PointerResult<FfiVec<FfiTransaction>, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 * - `next_cursor` is null or valid to write a [`FfiAccountTransactionsCursor`] to.
 */
struct PointerResult_FfiVec_FfiTransaction_____FfiOperationError sequencer_ffi_query_transactions_by_account(const struct SequencerServiceFFI *sequencer,
                                                                                                             FfiAccountId account_id,
                                                                                                             struct FfiAccountTransactionsCursor cursor,
                                                                                                             uint64_t limit,
                                                                                                             bool newest_first,
                                                                                                             struct FfiAccountTransactionsCursor *next_cursor);

/**
 * Query the block id by transaction hash from sequencer.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of a transaction
 *
 * # Returns
 *
 * A `PointerResult<u64, FfiOperationError>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 */
struct PointerResult_u64__FfiOperationError sequencer_ffi_query_block_by_tx_hash(const struct SequencerServiceFFI *sequencer,
                                                                                 FfiHashType tx_hash);

/**
 * Frees the resources associated with the query for block id by transaction hash.
 *
 * # Arguments
 *
 * - `val`: Valid pointer into `u64`, received from `sequencer_ffi_query_block_by_tx_hash` as a
 *   `PointerResult.value`
 *
 * # Returns
 *
 * void.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `val` is a valid pointer into `u64`.
 */
void sequencer_ffi_free_query_block_id_by_transaction(uint64_t *val);

/**
 * Query events emitted by programs, optionally filtered.
 *
 * Resolution mirrors the `getEvents` RPC: a non-null `tx_hash` makes this a point
 * lookup and the block range is ignored; otherwise the range from `from_block` to
 * `to_block` (defaulting to the current tip when none) is read, capped at
 * `MAX_EVENT_QUERY_BLOCK_SPAN` blocks, returning `InvalidArgument` when the span is
 * exceeded or a bound is past the sequencer's tip.
 * `program_account_id` and `selector` are exact-match filters applied to the result.
 *
 * # Arguments
 *
 * - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
 * - `from_block`: Inclusive range start, ignored when `tx_hash` is non-null.
 * - `to_block`: `FfiOption<u64>` - inclusive range end; none means the current tip. Ignored when
 *   `tx_hash` is non-null.
 * - `tx_hash`: Optional transaction hash; null means absent.
 * - `program_account_id`: Optional emitting-program filter; null means absent.
 * - `selector`: Optional event-selector filter; null means absent.
 *
 * # Returns
 *
 * A [`PointerResult`] holding an `FfiVec<FfiEventRecord>` that the caller MUST free
 * with `free_ffi_event_record_vec`, or an error status.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
 * - if `to_block.is_some`, its `value` points to a valid `u64`.
 * - each of `tx_hash`, `program_account_id` and `selector` is either null or a valid pointer to
 *   its respective type.
 */
struct PointerResult_FfiVec_FfiEventRecord_____FfiOperationError sequencer_ffi_query_events(const struct SequencerServiceFFI *sequencer,
                                                                                            uint64_t from_block,
                                                                                            struct FfiOption_u64 to_block,
                                                                                            const FfiHashType *tx_hash,
                                                                                            const FfiAccountId *program_account_id,
                                                                                            const FfiSelector *selector);

/**
 * Create a new public account.
 *
 * Public accounts use standard transaction signing and are suitable for
 * non-private operations.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_account_id`: Output pointer for the new account ID (32 bytes)
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_account_id` must be a valid pointer to a `FfiBytes32` struct
 */
enum FfiOperationError wallet_ffi_create_account_public(struct WalletHandle *handle,
                                                        struct FfiBytes32 *out_account_id);

/**
 * Create a new private account, storing a default account entry in local storage.
 *
 * This is the private-account equivalent of `wallet_ffi_create_account_public`.
 * It generates a key node and inserts a default record for its account, whose ID the node's
 * keys alone determine, so the account can immediately be used.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_account_id`: Output pointer for the new account ID (32 bytes)
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_account_id` must be a valid pointer to a `FfiBytes32` struct
 */
enum FfiOperationError wallet_ffi_create_account_private(struct WalletHandle *handle,
                                                         struct FfiBytes32 *out_account_id);

/**
 * Create a new private key node.
 *
 * Returns the nullifier public key (npk) and viewing public key (vpk) to share with
 * senders, who address the node's account by them.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_keys`: Output pointer for the key data (npk + vpk)
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Memory
 * The keys structure must be freed with `wallet_ffi_free_private_account_keys()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 */
enum FfiOperationError wallet_ffi_create_private_accounts_key(struct WalletHandle *handle,
                                                              struct FfiPrivateAccountKeys *out_keys);

/**
 * List all accounts in the wallet.
 *
 * Returns both public and private accounts managed by this wallet.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_list`: Output pointer for the account list
 *
 * # Returns
 * - `Success` on successful listing
 * - Error code on failure
 *
 * # Memory
 * The returned list must be freed with `wallet_ffi_free_account_list()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_list` must be a valid pointer to a `FfiAccountList` struct
 */
enum FfiOperationError wallet_ffi_list_accounts(struct WalletHandle *handle,
                                                struct FfiAccountList *out_list);

/**
 * Free an account list returned by `wallet_ffi_list_accounts`.
 *
 * # Safety
 * The list must be either null or a valid list returned by `wallet_ffi_list_accounts`.
 */
void wallet_ffi_free_account_list(struct FfiAccountList *list);

/**
 * Get account balance.
 *
 * For public accounts, this fetches the balance from the network.
 * For private accounts, this returns the locally cached balance.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: The account ID (32 bytes)
 * - `is_public`: Whether this is a public account
 * - `out_balance`: Output for balance as little-endian [u8; 16]
 *
 * # Returns
 * - `Success` on successful query
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 * - `out_balance` must be a valid pointer to a `[u8; 16]` array
 */
enum FfiOperationError wallet_ffi_get_balance(struct WalletHandle *handle,
                                              const struct FfiBytes32 *account_id,
                                              bool is_public,
                                              uint8_t (*out_balance)[16]);

/**
 * Get full public account data from the network.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: The account ID (32 bytes)
 * - `out_account`: Output pointer for account data
 *
 * # Returns
 * - `Success` on successful query
 * - Error code on failure
 *
 * # Memory
 * The account data must be freed with `wallet_ffi_free_account_data()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 * - `out_account` must be a valid pointer to a `FfiAccount` struct
 */
enum FfiOperationError wallet_ffi_get_account_public(struct WalletHandle *handle,
                                                     const struct FfiBytes32 *account_id,
                                                     struct FfiAccount *out_account);

/**
 * Get full private account data from the local storage.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: The account ID (32 bytes)
 * - `out_account`: Output pointer for account data
 *
 * # Returns
 * - `Success` on successful query
 * - Error code on failure
 *
 * # Memory
 * The account data must be freed with `wallet_ffi_free_account_data()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 * - `out_account` must be a valid pointer to a `FfiAccount` struct
 */
enum FfiOperationError wallet_ffi_get_account_private(struct WalletHandle *handle,
                                                      const struct FfiBytes32 *account_id,
                                                      struct FfiAccount *out_account);

enum FfiOperationError wallet_ffi_get_account_view(struct WalletHandle *handle,
                                                   const struct FfiBytes32 *account_id,
                                                   const struct FfiBytes32 *program_account_id,
                                                   struct FfiAccount *out_account);

/**
 * Free account data returned by any account query (`wallet_ffi_get_account_public`,
 * `wallet_ffi_get_account_private`, or `wallet_ffi_get_account_view`).
 *
 * # Safety
 * The account must be either null or a valid account returned by one of those
 * functions.
 */
void wallet_ffi_free_account_data(struct FfiAccount *account);

/**
 * Import a public account secret into wallet storage.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `secret_hex`: Hex-encoded public account secret
 *
 * # Returns
 * - `Success` on successful import
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `secret_hex` must be a valid pointer to a null-terminated C string
 */
enum FfiOperationError wallet_ffi_import_public_account(struct WalletHandle *handle,
                                                        const char *secret_hex);

/**
 * Import a private account keychain and account state into wallet storage.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `key_chain_json`: JSON-encoded `key_protocol::key_management::KeyChain`
 * - `chain_index`: Optional chain index string (for example `/0/1`, `NULL` if unknown)
 * - `account_state_json`: JSON-encoded `wallet::account::HumanReadableAccount`
 *
 * # Returns
 * - `Success` on successful import
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `key_chain_json` must be a valid pointer to a null-terminated C string
 * - `account_state_json` must be a valid pointer to a null-terminated C string
 */
enum FfiOperationError wallet_ffi_import_private_account(struct WalletHandle *handle,
                                                         const char *key_chain_json,
                                                         const char *chain_index,
                                                         const char *account_state_json);

/**
 * Withdraw native tokens from a public account to Bedrock (L1) through the bridge.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source public account ID (must be owned by this wallet). Bridge withdrawals only
 *   support public sender accounts.
 * - `amount`: Amount of native tokens to withdraw
 * - `bedrock_account_pk`: Recipient's Bedrock (L1) public key, 32 bytes
 * - `out_result`: Output pointer for the withdraw result
 *
 * # Returns
 * - `Success` if the withdraw transaction was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `bedrock_account_pk` must be a valid pointer to a `FfiBytes32` struct
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_bridge_withdraw(struct WalletHandle *handle,
                                                  const struct FfiBytes32 *from,
                                                  uint64_t amount,
                                                  const struct FfiBytes32 *bedrock_account_pk,
                                                  struct FfiTransferResult *out_result);

/**
 * Look up the chain head at the wallet's sequencer.
 *
 * The head is read as its id and then its block, two requests; the block is verified. If the
 * head rewinds between them the pair is read again, and if it keeps moving the result is
 * `Unsettled`, not an error. The result is a recent head, not an atomic snapshot.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `deadline_ms`: Async lookup timeout, including zone queries and retries; 0 for
 *   [`WALLET_FFI_CHAIN_DEFAULT_DEADLINE_MS`], at most [`WALLET_FFI_CHAIN_MAX_DEADLINE_MS`]. Not a
 *   hard wall-clock bound: session acquisition, synchronous processing and result marshalling may
 *   extend call duration.
 * - `out_head`: Written on every call that returns a code other than `NullPointer` for it. Owns no
 *   memory.
 *
 * # Returns
 * - `Success`: `out_head.status` is `Present`, `Empty` or `Unsettled`.
 * - `NullPointer`: `handle` or `out_head` is null.
 * - `InvalidArgument`: `deadline_ms` is above the maximum.
 * - `NetworkError`: the sequencer could not be reached, or the deadline passed.
 * - `SerializationError`: a reply could not be decoded.
 * - `SequencerNotReady`: the sequencer is still bootstrapping.
 * - `QueryError`: the sequencer answered with an error.
 * - `InconsistentResponse`: a reply broke a rule; `out_head.violation` names it.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_head` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_chain_head(struct WalletHandle *handle,
                                                 uint64_t deadline_ms,
                                                 struct FfiChainHead *out_head);

/**
 * Look up a block's header at the wallet's sequencer.
 *
 * The whole block is downloaded and verified (the pinned sequencer serves no header-only
 * read); only its header, status and counts cross the FFI.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `block_id`: The block id.
 * - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
 * - `out_lookup`: Written on every call that returns a code other than `NullPointer` for it. Owns
 *   no memory.
 *
 * # Returns
 * - `Success`: `out_lookup.found` tells whether the sequencer has the block.
 * - Otherwise as for `wallet_ffi_get_chain_head`.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_lookup` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_block_header(struct WalletHandle *handle,
                                                   FfiBlockId block_id,
                                                   uint64_t deadline_ms,
                                                   struct FfiBlockHeaderLookup *out_lookup);

/**
 * Look up a whole block at the wallet's sequencer, verified, with each transaction's role.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `block_id`: The block id.
 * - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
 * - `out_lookup`: Overwritten without being freed, so it must not hold an unreleased result.
 *   Written on every call that returns a code other than `NullPointer` for it; it holds the
 *   not-found value, owning nothing, unless the call returns `Success`.
 *
 * # Returns
 * As for `wallet_ffi_get_block_header`.
 *
 * # Memory
 * Release a `Success` result with `wallet_ffi_free_block_lookup`, found or not.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_lookup` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_block(struct WalletHandle *handle,
                                            FfiBlockId block_id,
                                            uint64_t deadline_ms,
                                            struct FfiBlockLookup *out_lookup);

/**
 * Release what a `wallet_ffi_get_block` result owns, and reset it to not-found.
 *
 * Null-safe, and safe to call again on a result it has already released.
 *
 * # Safety
 * `lookup` must be null, or point to a result written by `wallet_ffi_get_block` (or one already
 * released by this function) that nothing else frees.
 */
void wallet_ffi_free_block_lookup(struct FfiBlockLookup *lookup);

/**
 * Look up where a transaction sits, at the wallet's sequencer.
 *
 * The transaction's block id is read (as `wallet_ffi_get_transaction` does), then that block,
 * which is verified, then the transaction's position in it. Its receipt comes from the same
 * block, so position, receipt and block hash agree. A transaction that moves between the reads
 * is looked up again; if it keeps moving, or vanishes after moving, the result is `Unsettled`.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `tx_hash`: The 32 hash bytes.
 * - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
 * - `out_inclusion`: Written on every call that returns a code other than `NullPointer` for it.
 *   Owns no memory.
 *
 * # Returns
 * - `Success`: `out_inclusion.status` is `Found`, `NotFound` or `Unsettled`.
 * - Otherwise as for `wallet_ffi_get_chain_head`.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_inclusion` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_transaction_inclusion(struct WalletHandle *handle,
                                                            struct FfiBytes32 tx_hash,
                                                            uint64_t deadline_ms,
                                                            struct FfiTransactionInclusion *out_inclusion);

/**
 * Simulate sends and report their cost instead of sending them. A send then succeeds with a
 * null `tx_hash` and its result's `is_dry_run` set.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
enum FfiOperationError wallet_ffi_set_dry_run(struct WalletHandle *handle, bool dry_run);

/**
 * Declare every later send's fee with `params` in place of the wallet's defaults, replacing any
 * set before; null restores the defaults. A dry run shows what a send would then declare.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `params` must be null or a valid pointer to a `FfiFeeParams` struct
 */
enum FfiOperationError wallet_ffi_set_fee_params(struct WalletHandle *handle,
                                                 const struct FfiFeeParams *params);

/**
 * Send public transactions whose simulation reverts, which pay their fee for nothing, instead of
 * refusing them with `WouldRevert`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
enum FfiOperationError wallet_ffi_set_allow_revert(struct WalletHandle *handle, bool allow_revert);

/**
 * Get the fee market priced off the sequencer's head state.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_fee_state` must be a valid pointer to a `FfiFeeState` struct
 */
enum FfiOperationError wallet_ffi_get_fee_state(struct WalletHandle *handle,
                                                struct FfiFeeState *out_fee_state);

/**
 * Send generic public transaction.
 *
 * # Parameters
 * - `handle`: Valid pointer to wallet handle
 * - `account_mentions`: Valid pointer to list of `FfiAccountMention`
 * - `root_mention`: Index into `account_mentions` of the actor the message is delivered to
 * - `message`: Valid pointer to the message bytes
 * - `payer`: Fee payer, or null to self-pay from the best funded signing account in
 *   `account_mentions` (an error if none is funded). May be one of those signing accounts, or any
 *   other public account whose signing key the wallet holds (it co-signs without joining the
 *   account list).
 * - `out_result`: Valid pointer to `FfiTransactionResult`
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid pointer
 * - `account_mentions` must point to `account_mentions_size` mentions, each with
 *   `address_openings` pointing to `address_openings_size` openings, or null if that is 0
 * - `message` must be a valid pointer
 * - `payer` must be null or a valid pointer to a `FfiBytes32`
 * - `out_result` must be a valid pointer
 */
enum FfiOperationError wallet_ffi_send_generic_public_transaction(struct WalletHandle *handle,
                                                                  const struct FfiAccountMention *account_mentions,
                                                                  uintptr_t account_mentions_size,
                                                                  uintptr_t root_mention,
                                                                  const uint8_t *message,
                                                                  uintptr_t message_size,
                                                                  const struct FfiBytes32 *payer,
                                                                  struct FfiTransactionResult *out_result);

/**
 * Send generic private transaction.
 *
 * # Parameters
 * - `handle`: Valid pointer to wallet handle
 * - `account_mentions`: Valid pointer to list of `FfiAccountMention`
 * - `root_mention`: Index into `account_mentions` of the actor the message is delivered to
 * - `message`: Valid pointer to the message bytes
 * - `programs`: Valid pointer to the catalog of programs the transaction may run
 * - `out_result`: Valid pointer to `FfiTransactionResult`
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid pointer
 * - `account_mentions` must point to `account_mentions_size` mentions, each with
 *   `address_openings` pointing to `address_openings_size` openings, or null if that is 0
 * - `message` must be a valid pointer
 * - `programs` must be a valid pointer
 * - `out_result` must be a valid pointer
 */
enum FfiOperationError wallet_ffi_send_generic_private_transaction(struct WalletHandle *handle,
                                                                   const struct FfiAccountMention *account_mentions,
                                                                   uintptr_t account_mentions_size,
                                                                   uintptr_t root_mention,
                                                                   const uint8_t *message,
                                                                   uintptr_t message_size,
                                                                   const struct FfiProgramCatalog *programs,
                                                                   struct FfiTransactionResult *out_result);

/**
 * Poll transaction for its status.
 *
 * # Parameters
 * - `handle`: Valid pointer to wallet handle.
 * - `tx_hash`: Bytes of a transaction hash,
 * - `transaction_status`: Valid pointer into `bool`.
 *
 * # Returns
 * - `true` if seen included, `false` othervise.
 *
 * # Safety
 * - `handle` must be a valid pointer.
 */
enum FfiOperationError wallet_ffi_poll_transaction_status(struct WalletHandle *handle,
                                                          struct FfiBytes32 tx_hash,
                                                          bool *transaction_status);

/**
 * Free a transaction result returned by `wallet_ffi_send_generic_public_transaction` or
 * `wallet_ffi_send_generic_private_transaction`.
 *
 * # Safety
 * The result must be either null or a valid result from a transaction function.
 */
void wallet_ffi_free_transaction_result(struct FfiTransactionResult *result);

/**
 * Create new group at given label.
 *
 * # Parameters
 * - `handle`: Valid wallet handle,
 * - `label_c`: null terminated C string.
 *
 * # Returns
 * - `Success` on successful creation, error otherwise.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `label` must be a valid C string.
 */
enum FfiOperationError wallet_ffi_create_new_group(struct WalletHandle *handle,
                                                   const char *label_c);

/**
 * Create unique wallet sealing key for shared accounts. Mandatory operation for shared accounts
 * usage.
 *
 * Returns sealing public key, encoded with hex.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `out_sealing_public_key`: valid pointer into C-compatible string.
 *
 * # Returns
 * - `Success` on successful creation, error otherwise.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`.
 * - `out_sealing_public_key` must be a valid pointer into C-compatible string.
 */
enum FfiOperationError wallet_ffi_create_sealing_key(struct WalletHandle *handle,
                                                     char **out_sealing_public_key);

/**
 * Create a new private shared account.
 *
 * Returns the account id address and account keys.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `group_label`: Label of an underlying group
 * - `derivation_id`: derivation id of an account
 * - `out_account_id`: output pointer for account id data
 * - `out_keys`: Output pointer for the key data (npk + vpk)
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on failure
 *
 * # Memory
 * The keys structure must be freed with `wallet_ffi_free_private_account_keys()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_account_id` must be a valid pointer to a `FfiAccountId` struct
 * - `out_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 */
enum FfiOperationError wallet_ffi_create_private_shared_account(struct WalletHandle *handle,
                                                                const char *group_label,
                                                                struct FfiBytes32 derivation_id,
                                                                FfiAccountId *out_account_id,
                                                                struct FfiPrivateAccountKeys *out_keys);

/**
 * Invite user into shared account by its sealing public key.
 *
 * Returns hex-encoded sealed message.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `key`: recipient's sealing public key as C-compatible hex string.
 * - `label_c`: label of a shared account as C-compatible string.
 * - `out_sealed_message`: output pointer into C-compatible hex encoded sealed message.
 *
 * # Returns
 * - `Success` on successful creation of a `sealed_message`, error otherwise.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`.
 * - `out_sealed_message` must be non-null.
 */
enum FfiOperationError wallet_ffi_invite_shared_account(struct WalletHandle *handle,
                                                        const char *key,
                                                        const char *label_c,
                                                        char **out_sealed_message);

/**
 * Join into shared account using sealing message.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `sealed_message`: senders' sealing message as C-compatible hex string.
 * - `label_c`: label of a shared account as C-compatible string.
 *
 * # Returns
 * - `Success` on successful joining, error otherwise.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`.
 */
enum FfiOperationError wallet_ffi_join_shared_account(struct WalletHandle *handle,
                                                      const char *sealed_message,
                                                      const char *label_c);

/**
 * Get the initial key of a public account: what others name it by to pay it.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: The account ID (32 bytes)
 * - `out_initial_key`: Output pointer for the initial key
 *
 * # Returns
 * - `Success` on successful retrieval
 * - `KeyNotFound` if the account's key is not in this wallet
 * - Error code on other failures
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 * - `out_initial_key` must be a valid pointer to a `FfiSigningKeyState` struct
 */
enum FfiOperationError wallet_ffi_get_public_account_initial_key(struct WalletHandle *handle,
                                                                 const struct FfiBytes32 *account_id,
                                                                 struct FfiSigningKeyState *out_initial_key);

/**
 * Get keys for a private account.
 *
 * Returns the nullifier public key (NPK) and viewing public key (VPK)
 * for the specified private account. These keys are safe to share publicly.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: The account ID (32 bytes)
 * - `out_keys`: Output pointer for the key data
 *
 * # Returns
 * - `Success` on successful retrieval
 * - `AccountNotFound` if the private account is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The keys structure must be freed with `wallet_ffi_free_private_account_keys()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 * - `out_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 */
enum FfiOperationError wallet_ffi_get_private_account_keys(struct WalletHandle *handle,
                                                           const struct FfiBytes32 *account_id,
                                                           struct FfiPrivateAccountKeys *out_keys);

/**
 * Create keys for a private account from pointer.
 *
 * Returns the nullifier public key (NPK) and viewing public key (VPK)
 * for the specified private account. These keys are safe to share publicly.
 *
 * # Parameters
 * - `nullifier_public_key`: Nullifier public key, 32 bytes.
 * - `viewing_public_key`: pointer into u8 for viewing public key.
 * - `viewing_public_key_len`: length of `viewing_public_key`.
 * - `out_keys`: Output pointer for the key data
 *
 * # Returns
 * - `Success` on successful creation
 * - Error code on other failures
 *
 * # Memory
 * The keys structure must be freed with `wallet_ffi_free_private_account_keys()`.
 *
 * # Safety
 * - `viewing_public_key` must be a valid pointer to u8,
 * - `out_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 */
enum FfiOperationError wallet_ffi_make_private_account_keys_from_raw(struct FfiBytes32 nullifier_public_key,
                                                                     const uint8_t *viewing_public_key,
                                                                     uintptr_t viewing_public_key_len,
                                                                     struct FfiPrivateAccountKeys *out_keys);

/**
 * Convert an account ID to a Base58 string.
 *
 * # Parameters
 * - `account_id`: The account ID (32 bytes)
 *
 * # Returns
 * - Pointer to null-terminated Base58 string on success
 * - Null pointer on error
 *
 * # Memory
 * The returned string must be freed with `wallet_ffi_free_string()`.
 *
 * # Safety
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 */
char *wallet_ffi_account_id_to_base58(const struct FfiBytes32 *account_id);

/**
 * Parse a Base58 string into an account ID.
 *
 * # Parameters
 * - `base58_str`: Null-terminated Base58 string
 * - `out_account_id`: Output pointer for the account ID (32 bytes)
 *
 * # Returns
 * - `Success` on successful parsing
 * - `InvalidAccountId` if the string is not valid Base58
 * - Error code on other failures
 *
 * # Safety
 * - `base58_str` must be a valid pointer to a null-terminated C string
 * - `out_account_id` must be a valid pointer to a `FfiBytes32` struct
 */
enum FfiOperationError wallet_ffi_account_id_from_base58(const char *base58_str,
                                                         struct FfiBytes32 *out_account_id);

/**
 * Resolve public account.
 *
 * # Parameters
 * - `account_id`: 32 bytes of the public account ID
 * - `needs_sign`: whether the account needs signing
 * - `out_account_identity`: valid pointer, where output will be written
 *
 * # Returns
 * - `Success` on successful retrieval
 *
 * # Safety
 * - `out_account_identity` must be a valid pointer to a `FfiAccountIdentity` struct
 */
enum FfiOperationError wallet_ffi_resolve_public_account(struct FfiBytes32 account_id,
                                                         bool needs_sign,
                                                         struct FfiAccountIdentity *out_account_identity);

/**
 * Resolve private account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id`: 32 bytes of the public account ID
 * - `out_account_identity`: valid pointer, where output will be written
 *
 * # Returns
 * - `Success` on successful retrieval
 * - `InternalError` if failed to lock wallet
 * - `AccountNotFound` if the account is not found
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_account_identity` must be a valid pointer to a `FfiAccountIdentity` struct
 */
enum FfiOperationError wallet_ffi_resolve_private_account(struct WalletHandle *handle,
                                                          struct FfiBytes32 account_id,
                                                          struct FfiAccountIdentity *out_account_identity);

/**
 * Free account identity returned by `wallet_ffi_resolve_private_account` or
 * `wallet_ffi_resolve_public_account`.
 *
 * # Safety
 * The account must be either null or a valid account returned by
 * `wallet_ffi_resolve_private_account` or `wallet_ffi_resolve_public_account`.
 */
void wallet_ffi_free_account_identity(struct FfiAccountIdentity *account_identity);

/**
 * Check if label is available.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `label`: Input null terminated C string for a label
 *
 * # Returns
 * - `LabelAvailability` struct
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `label` must be a valid pointer to a null-terminated C string
 */
struct LabelAvailability wallet_ffi_check_label_available(struct WalletHandle *handle,
                                                          const char *label);

/**
 * Add new label.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `label`: Input null terminated C string for a label
 * - `account_id_with_privacy`: The account ID (32 bytes) and its privacy.
 *
 * # Returns
 * - `Success` on successful query
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `label` must be a valid pointer to a null-terminated C string
 */
enum FfiOperationError wallet_ffi_add_label(struct WalletHandle *handle,
                                            const char *label,
                                            struct FfiAccountIdWithPrivacy account_id_with_privacy);

/**
 * Resolve a label.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `label`: Input null terminated C string for a label
 *
 * # Returns
 * - `AccountIdResolvedFromLabel` struct
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `label` must be a valid pointer to a null-terminated C string
 */
struct AccountIdResolvedFromLabel wallet_ffi_resolve_label(struct WalletHandle *handle,
                                                           const char *label);

/**
 * Get all labels for account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `account_id_with_privacy`: The account ID (32 bytes) and its privacy.
 *
 * # Returns
 * - `LabelList` struct
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
struct LabelList wallet_ffi_get_all_labels_for_account(struct WalletHandle *handle,
                                                       struct FfiAccountIdWithPrivacy account_id_with_privacy);

/**
 * Free label list.
 *
 * # Parameters
 * - `label_list`: Input list of labels
 *
 * # Returns
 * - `Success` on successful query
 * - Error code on failure
 *
 * # Safety
 * - `label_list` must be a valid pointer to `LabelList`, received from
 *   `wallet_ffi_get_all_labels_for_account`
 */
enum FfiOperationError wallet_ffi_free_label_list(struct LabelList *label_list);

/**
 * Create a new wallet with fresh storage.
 *
 * This initializes a new wallet with a fresh mnemonic, its sync cursor at the chain tip.
 * An unreachable node leaves the cursor at genesis.
 * Use this for first-time wallet creation.
 *
 * # Parameters
 * - `config_path`: Path to the wallet configuration file (JSON)
 * - `storage_path`: Path where wallet data will be stored
 * - `password`: Password the wallet storage is encrypted under, or empty to leave it unencrypted
 * - `sequencer`: A `SequencerServiceFFI` in this process, or null to use the address in
 *   `config_path`
 *
 * # Returns
 * - Result, which contains opaque wallet handle and mnemonic words on success
 * - Result with null pointers on error, whose details are printed to stderr
 *
 * # Safety
 * All string parameters must be valid null-terminated UTF-8 strings. A non-null sequencer must
 * outlive the returned handle.
 */
struct FfiCreateWalletOutput wallet_ffi_create_new(const char *config_path,
                                                   const char *storage_path,
                                                   const char *password,
                                                   const struct SequencerServiceFFI *sequencer);

/**
 * Open an existing wallet from storage.
 *
 * This loads a wallet that was previously created with `wallet_ffi_create_new()`.
 *
 * # Parameters
 * - `config_path`: Path to the wallet configuration file (JSON)
 * - `storage_path`: Path to the wallet storage (JSON)
 * - `password`: Password the wallet storage is encrypted under, or empty for an unencrypted
 *   storage (see `wallet_ffi_storage_is_encrypted`)
 * - `out_handle`: Output pointer for the opaque wallet handle
 * - `sequencer`: A `SequencerServiceFFI` in this process, or null to use the address in
 *   `config_path`
 *
 * # Returns
 * - `Success` with the handle written to `out_handle`
 * - `WrongPassword` if the password does not open the storage, including a non-empty one for an
 *   unencrypted storage
 * - Another error code on any other failure, whose details are printed to stderr
 *
 * # Safety
 * - All string parameters must be valid null-terminated UTF-8 strings. A non-null sequencer must
 *   outlive the handle written to `out_handle`.
 * - `out_handle` must be a valid pointer to a `WalletHandle *`.
 */
enum FfiOperationError wallet_ffi_open(const char *config_path,
                                       const char *storage_path,
                                       const struct SequencerServiceFFI *sequencer,
                                       const char *password,
                                       struct WalletHandle **out_handle);

/**
 * Report whether the wallet storage at `storage_path` is encrypted, and so needs a password to
 * open.
 *
 * # Parameters
 * - `storage_path`: Path to the wallet storage (JSON)
 * - `out_encrypted`: Output pointer for whether the storage is encrypted
 *
 * # Returns
 * - `Success` with the answer written to `out_encrypted`
 * - Error code on failure, including a missing storage file, whose details are printed to stderr
 *
 * # Safety
 * - `storage_path` must be a valid null-terminated UTF-8 string.
 * - `out_encrypted` must be a valid pointer to a `bool`.
 */
enum FfiOperationError wallet_ffi_storage_is_encrypted(const char *storage_path,
                                                       bool *out_encrypted);

/**
 * Save the wallet storage encrypted under `password`, or unencrypted for an empty one, and keep
 * saving it so.
 *
 * Ask for the new password twice: nothing recovers the storage from a mistyped one.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `password`: Password to encrypt the storage under, or empty for none
 *
 * # Returns
 * - `Success` once the storage is saved
 * - Error code on failure, whose details are printed to stderr
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `password` must be a valid null-terminated UTF-8 string.
 */
enum FfiOperationError wallet_ffi_set_password(struct WalletHandle *handle, const char *password);

/**
 * Destroy a wallet handle and free its resources.
 *
 * After calling this function, the handle is invalid and must not be used.
 *
 * # Safety
 * - The handle must be either null or a valid handle from `wallet_ffi_create_new()` or
 *   `wallet_ffi_open()`.
 * - The handle must not be used after this call.
 */
void wallet_ffi_destroy(struct WalletHandle *handle);

/**
 * Save wallet state to persistent storage.
 *
 * This should be called periodically or after important operations to ensure
 * wallet data is persisted to disk.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 *
 * # Returns
 * - `Success` on successful save
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
enum FfiOperationError wallet_ffi_save(struct WalletHandle *handle);

/**
 * Restore wallet data from a mnemonic.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `mnemonic`: Valid pointer to instance of `* char`, provided by `wallet_ffi_create_new`
 * - `depth`: Depth of a reconstructed tree
 *
 * # Returns
 * - `Success` on successful restoration
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `mnemonic` must be a valid pointer to instance of `* char`, provided by
 *   `wallet_ffi_create_new`
 * - `depth` parameter induces exponential growth in execution time, be aware of it.
 */
enum FfiOperationError wallet_ffi_restore_data(struct WalletHandle *handle,
                                               const char *mnemonic,
                                               uint32_t depth);

/**
 * Get the sequencer address from the wallet configuration.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 *
 * # Returns
 * - Pointer to null-terminated string on success (caller must free with
 *   `wallet_ffi_free_string()`)
 * - Null pointer on error
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
char *wallet_ffi_get_sequencer_addr(struct WalletHandle *handle);

/**
 * Look up the receipt the wallet's sequencer reports for a transaction hash.
 *
 * A receipt is the sequencer's report of an included transaction's outcome, not a proof of
 * finality. `Unknown` is not a failure: it means the sequencer has no receipt for the hash.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `tx_hash`: The 32 hash bytes.
 * - `out_lookup`: Written on every call that returns a code other than `NullPointer` for it; it
 *   holds the `Unknown` value unless the call returns `Success`. It owns no memory.
 *
 * # Returns
 * - `Success`: `out_lookup` holds the result, `Unknown` included.
 * - `NullPointer`: `handle` or `out_lookup` is null.
 * - `NetworkError`: the sequencer could not be reached or did not answer.
 * - `SerializationError`: its reply could not be decoded.
 * - `SequencerNotReady`: it is still bootstrapping; retry later.
 * - `QueryError`: it answered with an error.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_lookup` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_transaction_receipt(struct WalletHandle *handle,
                                                          struct FfiBytes32 tx_hash,
                                                          struct FfiTransactionReceiptLookup *out_lookup);

/**
 * Look up a transaction by hash at the wallet's sequencer.
 *
 * # Parameters
 * - `handle`: Valid wallet handle.
 * - `tx_hash`: The 32 hash bytes.
 * - `out_lookup`: Overwritten without being freed, so it must not hold an unreleased result.
 *   Written on every call that returns a code other than `NullPointer` for it; it holds the
 *   not-found value unless the call returns `Success`.
 *
 * # Returns
 * - `Success`: `out_lookup` holds the result; `found == false` means the sequencer has no such
 *   transaction.
 * - `NullPointer`, `NetworkError`, `SerializationError`, `SequencerNotReady`: as for
 *   `wallet_ffi_get_transaction_receipt`.
 * - `QueryError`: the sequencer answered with an error.
 * - `InconsistentResponse`: it answered with a transaction whose hash is not `tx_hash`.
 *
 * # Memory
 * Release a `Success` result with `wallet_ffi_free_transaction_lookup`, found or not.
 *
 * # Safety
 * - `handle` must be null or a valid wallet handle.
 * - `out_lookup` must be null or valid for writes.
 */
enum FfiOperationError wallet_ffi_get_transaction(struct WalletHandle *handle,
                                                  struct FfiBytes32 tx_hash,
                                                  struct FfiTransactionLookup *out_lookup);

/**
 * Release what a `wallet_ffi_get_transaction` result owns, and reset it to not-found.
 *
 * Null-safe, and safe to call again on a result it has already released.
 *
 * # Safety
 * `lookup` must be null, or point to a result written by `wallet_ffi_get_transaction` (or one
 * already released by this function) that nothing else frees.
 */
void wallet_ffi_free_transaction_lookup(struct FfiTransactionLookup *lookup);

/**
 * Produce account id for public PDA.
 *
 * # Parameters
 * - `program_account_id`: Account id of the owner program
 * - `pda_seed`: 32 byte seed
 *
 * # Returns
 * - `FfiBytes32` representing account id bytes
 */
struct FfiBytes32 wallet_ffi_account_id_for_public_pda(struct FfiBytes32 program_account_id,
                                                       FfiPdaSeed pda_seed);

/**
 * Produce account id for private PDA.
 *
 * # Parameters
 * - `program_account_id`: Account id of the owner program
 * - `pda_seed`: 32 byte seed
 * - `npk`: 32 byte nullifier public key (can be obtained from
 *   `wallet_ffi_get_private_account_keys`)
 * - `viewing_public_key`: pointer to u8 (can be obtained from
 *   `wallet_ffi_get_private_account_keys`)
 * - `viewing_public_key_len`: length of a `viewing_public_key` (can be obtained from
 *   `wallet_ffi_get_private_account_keys`), must be `1184`
 * - `account_id`: valid pointer to `FfiBytes32`
 *
 * # Returns
 * - `Success` on successful parsing
 * - Error code on failure
 *
 * # Safety
 * - `viewing_public_key` must be a valid pointer to a `u8`
 * - `account_id` must be a valid pointer to a `FfiBytes32` struct
 */
enum FfiOperationError wallet_ffi_account_id_for_private_pda(struct FfiBytes32 program_account_id,
                                                             FfiPdaSeed pda_seed,
                                                             FfiNullifierPublicKey npk,
                                                             const uint8_t *viewing_public_key,
                                                             uintptr_t viewing_public_key_len,
                                                             struct FfiBytes32 *account_id);

/**
 * List the messages sent to this wallet's accounts that it has not received yet.
 *
 * A credit to a private account the sender cannot witness stays pending until its owner receives
 * it with `wallet_ffi_receive_pending_message`.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_list`: Output pointer for the pending message list
 *
 * # Returns
 * - `Success` on successful listing
 * - `NetworkError` if the sequencer could not be queried
 * - Error code on other failures
 *
 * # Memory
 * The returned list must be freed with `wallet_ffi_free_pending_message_list()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_list` must be a valid pointer to a `FfiPendingMessageList` struct
 */
enum FfiOperationError wallet_ffi_list_pending_messages(struct WalletHandle *handle,
                                                        struct FfiPendingMessageList *out_list);

/**
 * Free a pending message list returned by `wallet_ffi_list_pending_messages`.
 *
 * # Safety
 * The list must be either null or a valid list returned by `wallet_ffi_list_pending_messages`.
 */
void wallet_ffi_free_pending_message_list(struct FfiPendingMessageList *list);

/**
 * Receive a pending message sent to one of this wallet's accounts, executing it as published.
 *
 * Proves and submits the receipt. Once it is included, syncing shows the receiving account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `position`: The pending message's position, as `wallet_ffi_list_pending_messages` lists it
 * - `out_result`: Output pointer for the receipt's transaction result
 *
 * # Returns
 * - `Success` if the receipt was submitted successfully
 * - `MessageNotFound` if no pending message of this wallet is published at `position`
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_receive_pending_message(struct WalletHandle *handle,
                                                          uint64_t position,
                                                          struct FfiTransferResult *out_result);

/**
 * Receive a pending message as `wallet_ffi_receive_pending_message` does, beside the accounts,
 * programs, async delivery and predicted cross messages a transaction takes.
 *
 * The recipient takes part as `account_mentions` declares its account. The published message
 * carries no grant, so a mention authorizing the recipient authorizes nothing it asks. Each
 * declared program missing from `programs` runs from its deployment.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `position`: The pending message's position, as `wallet_ffi_list_pending_messages` lists it
 * - `account_mentions`: The accounts the receipt declares
 * - `programs`: The programs to run instead of their deployments, or null
 * - `async_delivery`: The receipt's async messages, or null
 * - `cross_messages_json`: The predicted cross messages as JSON, or null to derive them
 * - `out_result`: Output pointer for the receipt's transaction result
 *
 * # Returns
 * - `Success` if the receipt was submitted successfully
 * - `MessageNotFound` if no pending message of this wallet is published at `position`
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `account_mentions` must point to `account_mentions_size` mentions, or be null if that is 0
 * - `async_delivery` must be null, or point to a delivery whose lists each point to their size in
 *   entries, or are null if that size is 0
 * - each mention, in `account_mentions` and `async_delivery` alike, must have `address_openings`
 *   pointing to `address_openings_size` openings, or null if that is 0
 * - `programs` and `cross_messages_json` must each be null or valid
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_receive_pending_message_with(struct WalletHandle *handle,
                                                               uint64_t position,
                                                               const struct FfiAccountMention *account_mentions,
                                                               uintptr_t account_mentions_size,
                                                               const struct FfiProgramCatalog *programs,
                                                               const struct FfiAsyncDelivery *async_delivery,
                                                               const char *cross_messages_json,
                                                               struct FfiTransferResult *out_result);

/**
 * Writes one `program_loader` bytecode segment.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `target` must be a valid pointer to a `FfiBytes32`; the wallet must hold its signing key
 * - `bytecode_data` must be a valid pointer to `bytecode_size` bytes
 * - `next_segment` may be null (meaning this is the chain's last segment), otherwise a valid
 *   pointer to a `FfiBytes32` for an already-uploaded segment
 * - `payer` may be null (self-pay from the transaction's own accounts), otherwise a valid pointer
 *   to a `FfiBytes32` for a funded account whose signing key the wallet holds
 * - `out_result` must be a valid pointer to a `FfiTransactionResult` struct
 */
enum FfiOperationError wallet_ffi_program_loader_write_segment(struct WalletHandle *handle,
                                                               const struct FfiBytes32 *target,
                                                               const uint8_t *bytecode_data,
                                                               uintptr_t bytecode_size,
                                                               const struct FfiBytes32 *next_segment,
                                                               const struct FfiBytes32 *payer,
                                                               struct FfiTransactionResult *out_result);

/**
 * Creates a new `program_loader` header pointing at an already-uploaded segment chain.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `target` must be a valid pointer to a `FfiBytes32`; the wallet must hold its signing key
 * - `first_segment` must be a valid pointer to a `FfiBytes32` for an already-uploaded segment
 * - `payer` may be null (self-pay from the transaction's own accounts), otherwise a valid pointer
 *   to a `FfiBytes32` for a funded account whose signing key the wallet holds
 * - `out_result` must be a valid pointer to a `FfiTransactionResult` struct
 */
enum FfiOperationError wallet_ffi_program_loader_create_header(struct WalletHandle *handle,
                                                               const struct FfiBytes32 *target,
                                                               const struct FfiBytes32 *first_segment,
                                                               bool immutable,
                                                               const struct FfiBytes32 *payer,
                                                               struct FfiTransactionResult *out_result);

/**
 * Rewrites an existing `program_loader` header to point at a different (already-uploaded)
 * segment chain.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `header` must be a valid pointer to a `FfiBytes32` for an existing header the wallet is still
 *   authorized over
 * - `first_segment` must be a valid pointer to a `FfiBytes32` for an already-uploaded segment
 * - `payer` may be null (self-pay from the transaction's own accounts), otherwise a valid pointer
 *   to a `FfiBytes32` for a funded account whose signing key the wallet holds
 * - `out_result` must be a valid pointer to a `FfiTransactionResult` struct
 */
enum FfiOperationError wallet_ffi_program_loader_update_header(struct WalletHandle *handle,
                                                               const struct FfiBytes32 *header,
                                                               const struct FfiBytes32 *first_segment,
                                                               bool immutable,
                                                               const struct FfiBytes32 *payer,
                                                               struct FfiTransactionResult *out_result);

/**
 * Deploys a new program from `elf_data`.
 *
 * `elf_data` is the full two-part program binary (kernel + user elf); only the user elf is
 * chunked and uploaded as segments (the kernel must match the protocol's default and is never
 * stored). `segments_len` must exactly match the number of chunks the user elf splits into, not
 * `elf_data` as a whole.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `header` must be a valid pointer to a `FfiBytes32`; the wallet must hold its signing key
 * - `segments` must be a valid pointer to `segments_len` contiguous `FfiBytes32`s, in chain order
 *   (first chunk first); the wallet must hold every segment's signing key
 * - `elf_data` must be a valid pointer to `elf_size` bytes
 * - `payer` may be null (self-pay from the transaction's own accounts), otherwise a valid pointer
 *   to a `FfiBytes32` for a funded account whose signing key the wallet holds
 * - `out_result` must be a valid pointer to a `FfiTransactionResult` struct
 */
enum FfiOperationError wallet_ffi_program_loader_deploy(struct WalletHandle *handle,
                                                        const struct FfiBytes32 *header,
                                                        const struct FfiBytes32 *segments,
                                                        uintptr_t segments_len,
                                                        const uint8_t *elf_data,
                                                        uintptr_t elf_size,
                                                        bool immutable,
                                                        const struct FfiBytes32 *payer,
                                                        struct FfiTransactionResult *out_result);

/**
 * Updates an existing program in place with `elf_data`.
 *
 * `elf_data` is the full two-part program binary (kernel + user elf); only the user elf is
 * chunked and uploaded as a fresh set of segments (segments are write-once; the kernel must
 * match the protocol's default and is never stored), then `header` is rewritten to point at
 * them. `segments_len` must exactly match the number of chunks the user elf splits into, not
 * `elf_data` as a whole.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `header` must be a valid pointer to a `FfiBytes32` for an existing header the wallet is still
 *   authorized over
 * - `segments` must be a valid pointer to `segments_len` contiguous `FfiBytes32`s, in chain order;
 *   the wallet must hold every segment's signing key
 * - `elf_data` must be a valid pointer to `elf_size` bytes
 * - `payer` may be null (self-pay from the transaction's own accounts), otherwise a valid pointer
 *   to a `FfiBytes32` for a funded account whose signing key the wallet holds
 * - `out_result` must be a valid pointer to a `FfiTransactionResult` struct
 */
enum FfiOperationError wallet_ffi_program_loader_update(struct WalletHandle *handle,
                                                        const struct FfiBytes32 *header,
                                                        const struct FfiBytes32 *segments,
                                                        uintptr_t segments_len,
                                                        const uint8_t *elf_data,
                                                        uintptr_t elf_size,
                                                        bool immutable,
                                                        const struct FfiBytes32 *payer,
                                                        struct FfiTransactionResult *out_result);

/**
 * Free a ffi program returned by functions `wallet_ffi_*_elf`.
 *
 * # Safety
 * The result must be either null or a valid result from a elf getter function.
 */
void wallet_ffi_free_ffi_program(struct FfiProgram *ffi_program);

/**
 * Synchronize private accounts to a specific block.
 *
 * This scans the blockchain from the last synced block to the specified block,
 * updating private account balances based on any relevant transactions.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `block_id`: Target block number to sync to
 *
 * # Returns
 * - `Success` if synchronization completed
 * - `SyncError` if synchronization failed
 * - Error code on other failures
 *
 * # Note
 * This operation can take a while for large block ranges. The wallet
 * internally uses a progress bar which may output to stdout.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
enum FfiOperationError wallet_ffi_sync_to_block(struct WalletHandle *handle, uint64_t block_id);

/**
 * Rediscover the private accounts this wallet's keys hold, from genesis through the current tip.
 *
 * Keeps every other record, the last synced block and the spent-nullifier cache. A failed
 * rescan leaves the accounts unchanged.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 *
 * # Returns
 * - `Success` if the rescan completed
 * - `SyncError` if the rescan failed
 * - Error code on other failures
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 */
enum FfiOperationError wallet_ffi_rescan_private_accounts(struct WalletHandle *handle);

/**
 * Get the last synced block number.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_block_id`: Output pointer for the block number
 *
 * # Returns
 * - `Success` on success
 * - Error code on failure
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_block_id` must be a valid pointer to a `u64`
 */
enum FfiOperationError wallet_ffi_get_last_synced_block(struct WalletHandle *handle,
                                                        uint64_t *out_block_id);

/**
 * Get the current block height from the sequencer.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `out_block_height`: Output pointer for the current block height
 *
 * # Returns
 * - `Success` on success
 * - `NetworkError` if the sequencer is unreachable
 * - Error code on other failures
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `out_block_height` must be a valid pointer to a `u64`
 */
enum FfiOperationError wallet_ffi_get_current_block_height(struct WalletHandle *handle,
                                                           uint64_t *out_block_height);

/**
 * Send a public token transfer.
 *
 * Transfers tokens from one public account to another on the network.
 *
 * Program actor states are unchanged. If the wallet holds `to`'s key, it also signs for that
 * account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source account ID (must be owned by this wallet)
 * - `to`: Destination account ID
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to` must be a valid pointer to a `FfiBytes32` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_public(struct WalletHandle *handle,
                                                  const struct FfiBytes32 *from,
                                                  const struct FfiBytes32 *to,
                                                  const uint8_t (*amount)[16],
                                                  struct FfiTransferResult *out_result);

/**
 * Send a public token transfer to a recipient identified by its initial key.
 *
 * This supports the first credit of a public account whose signing key is not held
 * by the sending wallet, using the same admission logic as the wallet CLI.
 * Already-admitted recipients are also supported; their admission evidence
 * is not needed and is discarded.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source account ID (must be owned by this wallet)
 * - `to_initial_key`: Recipient's initial signing key state
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - `InvalidKeyValue` if the recipient's initial key is invalid
 * - `NullPointer` if a required pointer argument is null
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to_initial_key` must be a valid pointer to a `FfiSigningKeyState` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_public_with_initial_key(struct WalletHandle *handle,
                                                                   const struct FfiBytes32 *from,
                                                                   const struct FfiSigningKeyState *to_initial_key,
                                                                   const uint8_t (*amount)[16],
                                                                   struct FfiTransferResult *out_result);

/**
 * Send a shielded token transfer.
 *
 * Transfers tokens from a public account to a private account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source account ID (must be owned by this wallet)
 * - `to_keys`: Destination account keys
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_shielded(struct WalletHandle *handle,
                                                    const struct FfiBytes32 *from,
                                                    const struct FfiPrivateAccountKeys *to_keys,
                                                    const uint8_t (*amount)[16],
                                                    const char *key_path,
                                                    struct FfiTransferResult *out_result);

/**
 * Send a deshielded token transfer.
 *
 * Transfers tokens from a private account to a public account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source account ID (must be owned by this wallet)
 * - `to`: Destination account ID
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to` must be a valid pointer to a `FfiBytes32` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_deshielded(struct WalletHandle *handle,
                                                      const struct FfiBytes32 *from,
                                                      const struct FfiBytes32 *to,
                                                      const uint8_t (*amount)[16],
                                                      struct FfiTransferResult *out_result);

/**
 * Send a private token transfer.
 *
 * Transfers tokens from a private account to another private account.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source account ID (must be owned by this wallet)
 * - `to_keys`: Destination account keys
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if the source account's signing key is not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_private(struct WalletHandle *handle,
                                                   const struct FfiBytes32 *from,
                                                   const struct FfiPrivateAccountKeys *to_keys,
                                                   const uint8_t (*amount)[16],
                                                   struct FfiTransferResult *out_result);

/**
 * Send a shielded token transfer to an owned private account.
 *
 * Transfers tokens from a public account to a private account that is owned
 * by this wallet. Unlike `wallet_ffi_transfer_shielded` which sends to a
 * foreign account using NPK/VPK keys, this variant takes a destination
 * account ID that must belong to this wallet.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source public account ID (must be owned by this wallet)
 * - `to`: Destination private account ID (must be owned by this wallet)
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if either account's keys are not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to` must be a valid pointer to a `FfiBytes32` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_shielded_owned(struct WalletHandle *handle,
                                                          const struct FfiBytes32 *from,
                                                          const struct FfiBytes32 *to,
                                                          const uint8_t (*amount)[16],
                                                          const char *key_path,
                                                          struct FfiTransferResult *out_result);

/**
 * Send a private token transfer to an owned private account.
 *
 * Transfers tokens from a private account to another private account that is
 * owned by this wallet. Unlike `wallet_ffi_transfer_private` which sends to a
 * foreign account using NPK/VPK keys, this variant takes a destination
 * account ID that must belong to this wallet.
 *
 * # Parameters
 * - `handle`: Valid wallet handle
 * - `from`: Source private account ID (must be owned by this wallet)
 * - `to`: Destination private account ID (must be owned by this wallet)
 * - `amount`: Amount to transfer as little-endian [u8; 16]
 * - `out_result`: Output pointer for transfer result
 *
 * # Returns
 * - `Success` if the transfer was submitted successfully
 * - `InsufficientFunds` if the source account doesn't have enough balance
 * - `KeyNotFound` if either account's keys are not in this wallet
 * - Error code on other failures
 *
 * # Memory
 * The result must be freed with `wallet_ffi_free_transfer_result()`.
 *
 * # Safety
 * - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
 * - `from` must be a valid pointer to a `FfiBytes32` struct
 * - `to` must be a valid pointer to a `FfiBytes32` struct
 * - `amount` must be a valid pointer to a `[u8; 16]` array
 * - `out_result` must be a valid pointer to a `FfiTransferResult` struct
 */
enum FfiOperationError wallet_ffi_transfer_private_owned(struct WalletHandle *handle,
                                                         const struct FfiBytes32 *from,
                                                         const struct FfiBytes32 *to,
                                                         const uint8_t (*amount)[16],
                                                         struct FfiTransferResult *out_result);

/**
 * Free a transfer result returned by `wallet_ffi_transfer_public`.
 *
 * # Safety
 * The result must be either null or a valid result from a transfer function.
 */
void wallet_ffi_free_transfer_result(struct FfiTransferResult *result);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus
