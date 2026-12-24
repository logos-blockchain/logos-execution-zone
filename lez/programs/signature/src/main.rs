//! Signature Program.
//!
//! The guest of the signature program, run privately in a privacy transaction. It verifies a
//! private signer's authorization and rotates its key, or performs a manual rotation: for each
//! account it checks that the secret owns the account, then sends `SetKey` to the account's
//! signature actor, which the sequencer handles natively.

use lee_core::program::{ReceiveInput, Response};

lee_core::actor_entrypoint!(raw handle_message);

fn handle_message(input: &ReceiveInput) -> Response {
    signature_core::handle_message(input).unwrap_or_else(|error| panic!("{error}"))
}
