//! Proof for finding 20261229T020343-7c7802/1.
//!
//! Spec (builtin_programs.md#bridge-program): "`Withdraw { amount, bedrock_account_pk }` —
//! **disabled**: the message is defined, but the program refuses it."
//!
//! The program does refuse it (lez/programs/bridge/src/main.rs panics "Withdraws are disabled"),
//! but the public `bridge_core::Message::Withdraw` doc comment still documents it as a working
//! transfer into the bridge PDA. This test reads the doc comment from the scanned source and
//! asserts it states what the spec says: that the message is disabled/refused.

const LIB_RS: &str = include_str!("../src/lib.rs");

/// The `///` doc lines immediately above the `Withdraw {` variant.
fn withdraw_doc() -> String {
    let lines: Vec<&str> = LIB_RS.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_start().starts_with("Withdraw {"))
        .expect("Message::Withdraw variant is present");
    let mut doc = Vec::new();
    for line in lines[..at].iter().rev() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("///") {
            doc.push(rest.trim().to_owned());
        } else {
            break;
        }
    }
    doc.reverse();
    doc.join(" ")
}

#[test]
fn withdraw_doc_states_the_message_is_disabled() {
    let doc = withdraw_doc();
    println!("Message::Withdraw doc comment: {doc:?}");
    let lower = doc.to_lowercase();
    assert!(
        lower.contains("disabled") || lower.contains("refuse"),
        "spec: Withdraw is disabled and the program refuses it; \
         but Message::Withdraw is documented as a live transfer: {doc:?}"
    );
    assert!(
        !doc.contains("Transfers native tokens from a user account to the bridge PDA account"),
        "Message::Withdraw doc claims a transfer the program never performs: {doc:?}"
    );
}
