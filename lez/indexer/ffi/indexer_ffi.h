#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include "ffi_types.h"

/**
 * Largest block span a single `query_events` range request may cover.
 */
#define MAX_EVENT_QUERY_BLOCK_SPAN 1000

typedef enum OperationStatus {
  Ok = 0,
  NullPointer = 1,
  InitializationError = 2,
  ClientError = 3,
  InvalidArgument = 4,
} OperationStatus;

typedef enum FfiTransactionKind {
  Public = 0,
  Private,
} FfiTransactionKind;

typedef enum FfiBedrockStatus {
  Pending = 0,
  Safe,
  Finalized,
} FfiBedrockStatus;

typedef enum PointerKind_Tag {
  Owned,
  Borrowed,
  Null,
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
 * FFI-owned indexer.
 *
 * - An [`IndexerCore`] used to answer queries
 * - The background task [`JoinHandle`] that drives ingestion (consuming the block stream so the
 *   store stays populated)
 * - The [`Runtime`] used to run async queries against the store (either owned or borrowed),
 *   already FFI-safe.
 */
typedef struct IndexerServiceFFI {
  void *core;
  void *ingest_handle;
  struct Runtime runtime;
} IndexerServiceFFI;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_IndexerServiceFFI__OperationStatus {
  struct IndexerServiceFFI *value;
  enum OperationStatus error;
} PointerResult_IndexerServiceFFI__OperationStatus;

typedef struct PointerResult_IndexerServiceFFI__OperationStatus InitializedIndexerServiceFFIResult;

/**
 * Result of [`query_last_block`], returned **inline** (no heap allocation, so
 * there is no corresponding `free_*` to call).
 *
 * `block_id` is only meaningful when `error` is `Ok` *and* `is_some` is
 * `true`. An `Ok` result with `is_some == false` means the indexer has no
 * finalized block yet (an empty chain) — which is distinct from an error.
 */
typedef struct LastBlockIdResult {
  uint64_t block_id;
  bool is_some;
  enum OperationStatus error;
} LastBlockIdResult;

typedef uint64_t FfiBlockId;

typedef FfiBytes32 FfiHashType;

typedef uint64_t FfiTimestamp;

typedef struct FfiBlockHeader {
  FfiBlockId block_id;
  FfiHashType prev_block_hash;
  FfiHashType hash;
  FfiTimestamp timestamp;
} FfiBlockHeader;

typedef struct FfiPublicMessage {
  FfiPublicExecutionContext public_context;
  FfiRootCall root;
  bool has_fee;
  FfiFeeDeclaration fee;
  FfiNonceList nonces;
  FfiPublicAccountEvidenceList admission_evidence;
} FfiPublicMessage;

typedef struct FfiPublicTransactionBody {
  FfiHashType hash;
  struct FfiPublicMessage message;
  FfiWitnessEntryList witness_set;
} FfiPublicTransactionBody;

/**
 * What a proof commits about its in-proof fee. The `has_*` flags mark which parts are present;
 * an absent part holds an empty value.
 */
typedef struct FfiProvenFee {
  bool has_refund_to;
  FfiAccountId refund_to;
  uint64_t tip;
  bool has_fallback;
  FfiBytes32 fallback_nullifier;
  FfiBytes32 fallback_root;
  FfiBytes32 fallback_commitment;
  /**
   * Under the ephemeral key of the private action spending `fallback_nullifier`.
   */
  FfiVecU8 fallback_ciphertext;
  FfiBoundaryStepList fallback_boundary;
} FfiProvenFee;

typedef struct FfiPdaBinding {
  FfiAccountId program_account_id;
  FfiBytes32 seed;
  FfiAccountId account_id;
} FfiPdaBinding;

typedef struct FfiVec_FfiPdaBinding {
  struct FfiPdaBinding *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiPdaBinding;

typedef struct FfiVec_FfiPdaBinding FfiPdaBindingList;

typedef struct FfiPrivacyPreservingMessage {
  FfiPublicExecutionContext public_context;
  FfiBoundaryStepList boundary;
  FfiPublicationList async_messages;
  FfiRecoveryBindingList recovery_bindings;
  bool has_public_root;
  FfiRootCall public_root;
  FfiNonceList nonces;
  FfiPrivateActionList private_actions;
  uint64_t block_validity_window[2];
  uint64_t timestamp_validity_window[2];
  FfiPublicAccountEvidenceList admission_evidence;
  bool has_proven_fee;
  struct FfiProvenFee proven_fee;
  /**
   * The fee declaration, paid by a public signer instead of inside the proof.
   */
  bool has_fee;
  FfiFeeDeclaration fee;
  FfiPdaBindingList pda_bindings;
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
  FfiU128 fee_base;
  FfiU128 tip;
  FfiU128 refund;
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

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiBlockOpt__OperationStatus {
  FfiBlockOpt *value;
  enum OperationStatus error;
} PointerResult_FfiBlockOpt__OperationStatus;

/**
 * One program's actor state on an account.
 */
typedef struct FfiActorState {
  FfiBytes32 program;
  /**
   * Pointer to actor state data bytes.
   */
  uint8_t *data;
  /**
   * Length of actor state data.
   */
  uintptr_t data_len;
  /**
   * Capacity of actor state data.
   */
  uintptr_t data_cap;
} FfiActorState;

/**
 * Account data structure - C-compatible version of lee Account.
 *
 * Note: `nonce` is a u128 value represented as a little-endian byte array since C doesn't have
 * native u128 support. The native balance is the actor state of the native token program.
 */
typedef struct FfiAccount {
  /**
   * Nonce as little-endian [u8; 16].
   */
  FfiU128 nonce;
  /**
   * Pointer to the account's actor states.
   */
  struct FfiActorState *actor_states;
  /**
   * Number of actor states.
   */
  uintptr_t actor_states_len;
} FfiAccount;

typedef struct FfiOption_FfiAccount {
  struct FfiAccount *value;
  bool is_some;
} FfiOption_FfiAccount;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiOption_FfiAccount_____OperationStatus {
  struct FfiOption_FfiAccount *value;
  enum OperationStatus error;
} PointerResult_FfiOption_FfiAccount_____OperationStatus;

typedef struct FfiOption_FfiTransaction {
  struct FfiTransaction *value;
  bool is_some;
} FfiOption_FfiTransaction;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiOption_FfiTransaction_____OperationStatus {
  struct FfiOption_FfiTransaction *value;
  enum OperationStatus error;
} PointerResult_FfiOption_FfiTransaction_____OperationStatus;

typedef struct FfiOption_FfiTransactionReceipt {
  struct FfiTransactionReceipt *value;
  bool is_some;
} FfiOption_FfiTransactionReceipt;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiOption_FfiTransactionReceipt_____OperationStatus {
  struct FfiOption_FfiTransactionReceipt *value;
  enum OperationStatus error;
} PointerResult_FfiOption_FfiTransactionReceipt_____OperationStatus;

typedef struct FfiVec_FfiBlock {
  struct FfiBlock *entries;
  uintptr_t len;
  uintptr_t capacity;
} FfiVec_FfiBlock;

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiVec_FfiBlock_____OperationStatus {
  struct FfiVec_FfiBlock *value;
  enum OperationStatus error;
} PointerResult_FfiVec_FfiBlock_____OperationStatus;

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
typedef struct PointerResult_FfiVec_FfiTransaction_____OperationStatus {
  struct FfiVec_FfiTransaction *value;
  enum OperationStatus error;
} PointerResult_FfiVec_FfiTransaction_____OperationStatus;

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

/**
 * Simple wrapper around a pointer to a value or an error.
 *
 * Pointer is not guaranteed. You should check the error field before
 * dereferencing the pointer.
 */
typedef struct PointerResult_FfiVec_FfiEventRecord_____OperationStatus {
  struct FfiVec_FfiEventRecord *value;
  enum OperationStatus error;
} PointerResult_FfiVec_FfiEventRecord_____OperationStatus;

typedef struct FfiOption_FfiTransactionReceipt FfiTransactionReceiptOpt;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Creates and starts an indexer based on the provided
 * configuration file path.
 *
 * # Arguments
 *
 * - `runtime`: A runtime for the indexer to run on, or null to have the indexer create and own
 *   one.
 * - `config_path`: A pointer to a string representing the path to the configuration file.
 * - `storage_dir`: A pointer to a string naming the directory under which the indexer stores its
 *   state (`RocksDB`), or null/empty to use the current directory. The host (e.g. a Logos module's
 *   instance persistence path) owns this location.
 *
 * # Returns
 *
 * An `InitializedIndexerServiceFFIResult` containing either a pointer to the
 * initialized `IndexerServiceFFI` or an error code.
 *
 * # Safety
 * The caller must ensure that:
 * - `runtime` is either null or a valid pointer to a [`Runtime`] that outlives the indexer.
 * - `config_path` is a valid pointer to a null-terminated C string.
 * - `storage_dir` is either null or a valid pointer to a null-terminated C string.
 */
InitializedIndexerServiceFFIResult start_indexer(const struct Runtime *runtime,
                                                 const char *config_path,
                                                 const char *storage_dir);

/**
 * Stops and frees the resources associated with the given indexer service.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the `IndexerServiceFFI` instance to be stopped.
 *
 * # Returns
 *
 * An `OperationStatus` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a `IndexerServiceFFI` instance
 * - The `IndexerServiceFFI` instance was created by this library
 * - The pointer will not be used after this function returns
 */
enum OperationStatus stop_indexer(struct IndexerServiceFFI *indexer);

/**
 * Initializes logging for the indexer at `level`.
 *
 * - `level` is a null-terminated string (`off`/`error`/`warn`/`info`/`debug`/ `trace`,
 *   case-insensitive); null or unparseable falls back to `info`.
 *
 * `RUST_LOG`, when set, overrides `level` (e.g. `info,indexer_core=debug`).
 *
 * # Safety
 * - `level` must be a valid null-terminated C string, or null.
 * - First call to this function wins; subsequent calls are no-ops.
 */
void init_logger(const char *level);

/**
 * # Safety
 * It's up to the caller to pass a proper pointer, if somehow from c/c++ side
 * this is called with a type which doesn't come from a returned `CString` it
 * will cause a segfault.
 */
void free_cstring(char *block);

/**
 * Query the last block id from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 *
 * # Returns
 *
 * A [`LastBlockIdResult`] indicating success or failure. The block id is
 * returned inline; nothing needs to be freed.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct LastBlockIdResult query_last_block(const struct IndexerServiceFFI *indexer);

/**
 * Query the indexer's current sync status as a JSON C-string.
 *
 * The JSON schema is owned by `indexer_core` (`IndexerStatus`): an object with
 * `state` (`Starting`/`Syncing`/`CaughtUp`/`Error`/`Stalled`),
 * `indexed_block_id`, `last_error` and `stall_reason`. Lets a client
 * distinguish "still catching up" from "something went wrong".
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 *
 * # Returns
 *
 * A heap-allocated, null-terminated JSON string that the caller MUST free with
 * `free_cstring`. Returns null on error (null `indexer` pointer or a
 * serialization failure).
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
char *query_status(const struct IndexerServiceFFI *indexer);

/**
 * Query the block by id from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `block_id`: `u64` number of block id
 *
 * # Returns
 *
 * A `PointerResult<FfiBlockOpt, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiBlockOpt__OperationStatus query_block(const struct IndexerServiceFFI *indexer,
                                                              FfiBlockId block_id);

/**
 * Query the block by hash from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of block
 *
 * # Returns
 *
 * A `PointerResult<FfiBlockOpt, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiBlockOpt__OperationStatus query_block_by_hash(const struct IndexerServiceFFI *indexer,
                                                                      FfiHashType hash);

/**
 * Query the account by id from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `account_id`: `FfiAccountId` - id of queried account
 *
 * # Returns
 *
 * A `PointerResult<FfiOption<FfiAccount>, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiOption_FfiAccount_____OperationStatus query_account(const struct IndexerServiceFFI *indexer,
                                                                            FfiAccountId account_id);

/**
 * Query the transaction by hash from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of transaction
 *
 * # Returns
 *
 * A `PointerResult<FfiOption<FfiTransaction>, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiOption_FfiTransaction_____OperationStatus query_transaction(const struct IndexerServiceFFI *indexer,
                                                                                    FfiHashType hash);

/**
 * Query a transaction's receipt by its hash from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `hash`: `FfiHashType` - hash of transaction
 *
 * # Returns
 *
 * A `PointerResult<FfiOption<FfiTransactionReceipt>, OperationStatus>` indicating success or
 * failure. The option is empty for an unknown transaction, and for a block's trailing fee and
 * clock transactions. Free it with `free_ffi_transaction_receipt_opt`.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiOption_FfiTransactionReceipt_____OperationStatus query_transaction_receipt(const struct IndexerServiceFFI *indexer,
                                                                                                   FfiHashType hash);

/**
 * Query the blocks by block range from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `before`: `FfiOption<u64>` - end block of query
 * - `limit`: `u64` - number of blocks to query before `before`, at most 100; more returns
 *   `InvalidArgument`
 *
 * # Returns
 *
 * A `PointerResult<FfiVec<FfiBlock>, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiVec_FfiBlock_____OperationStatus query_block_vec(const struct IndexerServiceFFI *indexer,
                                                                         struct FfiOption_u64 before,
                                                                         uint64_t limit);

/**
 * Query the transactions range by account id from indexer.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
 * - `account_id`: `FfiAccountId` - id of queried account
 * - `offset`: `u64` - first tx id of query
 * - `limit`: `u64` - number of tx ids to query after `offset`, at most 100; more returns
 *   `InvalidArgument`
 *
 * # Returns
 *
 * A `PointerResult<FfiVec<FfiTransaction>, OperationStatus>` indicating success or failure.
 *
 * # Safety
 *
 * The caller must ensure that:
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 */
struct PointerResult_FfiVec_FfiTransaction_____OperationStatus query_transactions_by_account(const struct IndexerServiceFFI *indexer,
                                                                                             FfiAccountId account_id,
                                                                                             uint64_t offset,
                                                                                             uint64_t limit);

/**
 * Query events emitted by programs, optionally filtered.
 *
 * Resolution mirrors the `getEvents` RPC: a non-null `tx_hash` makes this a point
 * lookup and the block range is ignored; otherwise the range from `from_block` to
 * `to_block` (defaulting to the current tip when none) is read, capped at
 * `MAX_EVENT_QUERY_BLOCK_SPAN` blocks — `InvalidArgument` when exceeded, as are bounds
 * past the indexed tip and queries outside the indexer's event-filter history.
 * `program_account_id` and `selector` are exact-match filters applied to the result.
 *
 * # Arguments
 *
 * - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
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
 * - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
 * - if `to_block.is_some`, its `value` points to a valid `u64`.
 * - each of `tx_hash`, `program_account_id` and `selector` is either null or a valid pointer to
 *   its respective type.
 */
struct PointerResult_FfiVec_FfiEventRecord_____OperationStatus query_events(const struct IndexerServiceFFI *indexer,
                                                                            uint64_t from_block,
                                                                            struct FfiOption_u64 to_block,
                                                                            const FfiHashType *tx_hash,
                                                                            const FfiAccountId *program_account_id,
                                                                            const FfiSelector *selector);

/**
 * Frees an account option, its account if present, the account's actor state array, and each
 * actor state's data buffer.
 *
 * # Safety
 *
 * `val` must be null or an unfreed `PointerResult.value` from an account query.
 * Its actor state array and data buffers must remain valid and owned by the account.
 */
void free_ffi_account_opt(struct FfiOption_FfiAccount *val);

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
void free_ffi_block(struct FfiBlock val);

/**
 * Frees the resources associated with the given ffi block option.
 *
 * Takes ownership of the whole allocation produced by a `query_*` call: the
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
void free_ffi_block_opt(FfiBlockOpt *val);

/**
 * Frees the resources associated with the given ffi block vector.
 *
 * Takes ownership of the whole allocation produced by a `query_*` call: the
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
void free_ffi_block_vec(struct FfiVec_FfiBlock *val);

/**
 * Frees the option a `query_transaction_receipt` call returned, and its receipt if present.
 *
 * # Safety
 *
 * `val` must be null or an unfreed `PointerResult.value` from `query_transaction_receipt`.
 */
void free_ffi_transaction_receipt_opt(FfiTransactionReceiptOpt *val);

/**
 * Frees the resources associated with the given vector of ffi event records.
 *
 * Takes ownership of the whole allocation produced by `query_events`: the outer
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
void free_ffi_event_record_vec(struct FfiVec_FfiEventRecord *val);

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
 * - `val` is a valid instance of `FfiTransaction`.
 */
void free_ffi_transaction(struct FfiTransaction val);

/**
 * Frees the resources associated with the given ffi transaction option.
 *
 * Takes ownership of the whole allocation produced by a `query_*` call: the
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
void free_ffi_transaction_opt(struct FfiOption_FfiTransaction *val);

/**
 * Frees the resources associated with the given vector of ffi transactions.
 *
 * Takes ownership of the whole allocation produced by a `query_*` call: the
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
void free_ffi_transaction_vec(struct FfiVec_FfiTransaction *val);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus
