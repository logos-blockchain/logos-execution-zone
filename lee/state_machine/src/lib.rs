#![expect(
    clippy::multiple_inherent_impl,
    reason = "We prefer to group methods by functionality rather than by type for encoding"
)]

pub use fees::{FeeDeclaration, is_fee_authorized};
pub use lee_core::{
    DummyOutput, EncryptedNote, GENESIS_BLOCK_ID, MessageWitness, ProvingInput, PublicationMode,
    Recipient, RecipientEncryption, RecoveryBinding, RecoveryInput, RootCall, SealedMessage,
    SenderPresentation, SharedSecretKey,
    account::{Account, AccountData, AccountId, Actor, ActorState, Balance, Cycles, Fee, Gas},
    encryption::EphemeralPublicKey,
    execution_state::{
        Authority, Boundary, BoundaryStep, Delivery, Placement, PredictedCrossMessages,
        PublicExecutionContext, TransactionEntry,
    },
    native_token,
    program::{
        AsyncMessage, MessageBody, MessageData, MessageEnvelope, ProgramId, Publication,
        SyncMessage,
    },
};
pub use privacy_preserving_circuit::{
    PRIVACY_PRESERVING_CIRCUIT_ELF, PRIVACY_PRESERVING_CIRCUIT_ID,
};
pub use privacy_preserving_transaction::{
    PrivacyPreservingTransaction,
    circuit::{
        Presenter, Presenting, Simulation, execute_and_prove,
        execute_and_prove_with_cross_messages, execute_and_prove_with_stats, execute_unproven,
        execute_unproven_with_cross_messages, simulate_privacy_preserving_transaction,
        simulate_public_transaction,
    },
};
pub use public_transaction::PublicTransaction;
pub use signature::{PrivateKey, PublicKey, Signature};
pub use state::{GenesisBuilder, PublicationsPage, V03State};
pub use transaction_message::{
    InvalidTransaction, MessageDomain, PublicAccountEvidence, SignedTransaction,
    TransactionMessage, actor_map, nonce_map,
};
pub use validated_state_diff::{
    ExecutionCharge, HeadAuthError, ValidatedStateDiff, authenticate_transaction_at_head,
};

pub mod encoding;
pub mod error;
pub mod fees;
mod merkle_tree;
pub mod privacy_preserving_transaction;
pub mod program;
pub mod public_transaction;
pub mod signature;
mod state;
#[cfg(any(test, feature = "test-signer"))]
pub mod test_utils;
mod transaction_message;
mod validated_state_diff;

/// Not a guarantee: a `[profile.release] debug-assertions = true` override slips past this.
#[cfg(all(feature = "test-utils", not(debug_assertions)))]
compile_error!(
    "`test-utils` exposes validation-bypassing state-mutation helpers and must never be \
     enabled in a release build."
);

mod privacy_preserving_circuit {
    include!(concat!(
        env!("OUT_DIR"),
        "/lee/privacy_preserving_circuit/mod.rs"
    ));
}

#[cfg(test)]
mod test_methods {
    use std::borrow::Cow;

    use crate::program::Program;

    #[cfg(feature = "prove")]
    #[must_use]
    pub const fn keccak_permuter() -> Program {
        Program::new_unchecked(
            test_methods::KECCAK_PERMUTER_ID,
            Cow::Borrowed(test_methods::KECCAK_PERMUTER_ELF),
        )
    }

    #[cfg(feature = "prove")]
    #[must_use]
    pub const fn multi_segment_burner() -> Program {
        Program::new_unchecked(
            test_methods::MULTI_SEGMENT_BURNER_ID,
            Cow::Borrowed(test_methods::MULTI_SEGMENT_BURNER_ELF),
        )
    }

    #[cfg(feature = "prove")]
    #[must_use]
    pub const fn panics_with_session_limit_text() -> Program {
        Program::new_unchecked(
            test_methods::PANICS_WITH_SESSION_LIMIT_TEXT_ID,
            Cow::Borrowed(test_methods::PANICS_WITH_SESSION_LIMIT_TEXT_ELF),
        )
    }

    #[must_use]
    pub const fn malformed_journal() -> Program {
        Program::new_unchecked(
            test_methods::MALFORMED_JOURNAL_ID,
            Cow::Borrowed(test_methods::MALFORMED_JOURNAL_ELF),
        )
    }

    #[must_use]
    pub const fn exits_nonzero() -> Program {
        Program::new_unchecked(
            test_methods::EXITS_NONZERO_ID,
            Cow::Borrowed(test_methods::EXITS_NONZERO_ELF),
        )
    }

    #[must_use]
    pub const fn scripted() -> Program {
        Program::new_unchecked(
            test_methods::SCRIPTED_ID,
            Cow::Borrowed(test_methods::SCRIPTED_ELF),
        )
    }

    #[must_use]
    pub const fn forges_echo() -> Program {
        Program::new_unchecked(
            test_methods::FORGES_ECHO_ID,
            Cow::Borrowed(test_methods::FORGES_ECHO_ELF),
        )
    }

    #[must_use]
    pub const fn flash_swap_initiator() -> Program {
        Program::new_unchecked(
            test_methods::FLASH_SWAP_INITIATOR_ID,
            Cow::Borrowed(test_methods::FLASH_SWAP_INITIATOR_ELF),
        )
    }

    #[must_use]
    pub const fn flash_swap_callback() -> Program {
        Program::new_unchecked(
            test_methods::FLASH_SWAP_CALLBACK_ID,
            Cow::Borrowed(test_methods::FLASH_SWAP_CALLBACK_ELF),
        )
    }
}
