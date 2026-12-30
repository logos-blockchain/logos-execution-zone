//! Proof for finding 20261229T034613-cdfb28/2.
//!
//! Spec, Circuit input, `ProvingInput.ciphertext_padding`: "Minimum plaintext length of each
//! note, at most MAX_CIPHERTEXT_PADDING."
//!
//! The bound is only asserted inside the encryption routine, so a transaction whose circuit
//! encrypts no note (a public root with only dummy inputs) is proven with a padding above it.

use std::collections::BTreeSet;

use lee::{
    AccountId, Actor, Authority, DummyOutput, EncryptedNote, EphemeralPublicKey, MessageBody,
    ProvingInput, PublicExecutionContext, RootCall, SenderPresentation, TransactionEntry,
    execute_unproven_with_cross_messages,
    privacy_preserving_transaction::circuit::ProgramCatalog,
};
use lee_core::{
    DummyInput, ML_KEM_768_CIPHERTEXT_LEN,
    encryption::{Ciphertext, MAX_CIPHERTEXT_PADDING},
};

#[test]
fn elf_rejects_ciphertext_padding_above_the_maximum() {
    let public = Actor::new(AccountId::new([7; 32]), AccountId::new([8; 32]));
    let padding = MAX_CIPHERTEXT_PADDING + 1;
    let len = usize::try_from(padding).unwrap();
    let mut encoded = u32::try_from(len).unwrap().to_le_bytes().to_vec();
    encoded.extend(std::iter::repeat_n(0xAB_u8, len));
    let ciphertext: Ciphertext = borsh::from_slice(&encoded).unwrap();
    let input = ProvingInput {
        root: TransactionEntry::Sync(RootCall {
            to: public,
            message: b"m".to_vec(),
        }),
        claims: Vec::new(),
        fee: None,
        public_context: PublicExecutionContext::new([(public, Authority::None)], []),
        private_witnesses: Vec::new(),
        dummy_inputs: vec![DummyInput {
            nullifier_seed: [1; 32],
            commitment_root: [0; 32],
            output: DummyOutput {
                commitment_seed: [2; 32],
                note: EncryptedNote {
                    ciphertext,
                    epk: EphemeralPublicKey(vec![0; ML_KEM_768_CIPHERTEXT_LEN]),
                },
            },
        }],
        ciphertext_padding: Some(padding),
        recoveries: Vec::new(),
        private_promotions: BTreeSet::new(),
    };
    let result = execute_unproven_with_cross_messages(
        input,
        vec![Vec::new()],
        &ProgramCatalog::default(),
        |_: Actor| SenderPresentation::Canonical,
        |_, _: &MessageBody| false,
        |_: &[MessageBody]| Ok(Vec::new()),
    );
    assert!(
        result.is_err(),
        "spec: ciphertext_padding is at most MAX_CIPHERTEXT_PADDING ({MAX_CIPHERTEXT_PADDING}), \
         but the circuit accepted Some({padding}) and produced an output"
    );
}
