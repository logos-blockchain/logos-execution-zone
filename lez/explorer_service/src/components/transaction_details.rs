use leptos::prelude::*;
use leptos_router::components::A;

use super::{ActorList, DeclaredActorList, TxTypeBadge};
use crate::types::{
    AccountId, BoundaryStep, FeeDeclaration, FeeReceipt, PrivacyPreservingMessage,
    PrivacyPreservingTransaction, ProvenFee, PublicExecutionContext, PublicMessage,
    PublicTransaction, RootCall, TransactionReceipt, WitnessEntry, WitnessSet,
};

/// One "label  value" row of a detail card.
fn info_row(label: &'static str, value: impl IntoView) -> impl IntoView {
    view! {
        <div class="info-row">
            <span class="info-label">{label}</span>
            <span class="info-value">{value}</span>
        </div>
    }
}

fn mono(value: String) -> impl IntoView {
    view! { <span class="hash">{value}</span> }
}

fn account_link(account_id: AccountId) -> impl IntoView {
    let account_id = account_id.to_string();
    let href = format!("/account/{account_id}");
    view! { <A href=href attr:class="hash">{account_id}</A> }
}

/// Public transaction details component
#[component]
pub fn PublicTxDetails(
    tx: PublicTransaction,
    receipt: Option<TransactionReceipt>,
) -> impl IntoView {
    let PublicTransaction {
        hash,
        message,
        witness_set,
    } = tx;
    let PublicMessage {
        public_context,
        root: RootCall { to, message_len },
        fee,
        nonces,
    } = message;
    let public_actors = public_context.actors;
    let WitnessSet {
        entries,
        proof_len: _,
    } = witness_set;

    view! {
        <div class="info-grid">
            {info_row("Hash", mono(hash.to_string()))}
            {info_row("Type", view! { <TxTypeBadge private=false /> })}
            {info_row("Program Account", account_link(to.program_account_id))}
            {info_row("Message", format!("{message_len} bytes"))}
            {info_row("Witness Entries", mono(or_none(witness_entries(&entries))))}
            {info_row("Signer Nonces", mono(or_none(signer_nonces(&nonces))))}
        </div>

        <ReceiptCard receipt=receipt />

        <h2>"Fee Declaration"</h2>
        <FeeDeclarationCard fee=fee />

        <h2>"Root Actor"</h2>
        <ActorList actors=vec![to] />

        <h2>{format!("Public Actors ({})", public_actors.len())}</h2>
        <DeclaredActorList actors=public_actors />
    }
}

/// Privacy-preserving transaction details component
#[component]
pub fn PrivacyPreservingTxDetails(
    tx: PrivacyPreservingTransaction,
    receipt: Option<TransactionReceipt>,
) -> impl IntoView {
    let PrivacyPreservingTransaction {
        hash,
        message,
        witness_set,
    } = tx;
    let PrivacyPreservingMessage {
        public_context,
        boundary,
        nonces,
        private_action_count,
        block_validity_window,
        timestamp_validity_window,
        proven_fee,
        fee,
    } = message;
    let PublicExecutionContext {
        actors: public_actors,
        authorized_accounts,
    } = public_context;
    let steps_str = boundary
        .iter()
        .map(|step| match step {
            BoundaryStep::PrivateToPublic(_) => "PrivateToPublic",
            BoundaryStep::PublicToPrivate(_) => "PublicToPrivate",
            BoundaryStep::EndPrivateSubtree => "EndPrivateSubtree",
            BoundaryStep::EndPublicSubtree => "EndPublicSubtree",
        })
        .collect::<Vec<_>>()
        .join(", ");
    // The public actors the private execution called, and those that called into it.
    let mut delivery_receivers = Vec::new();
    let mut cross_message_senders = Vec::new();
    for step in boundary {
        match step {
            BoundaryStep::PrivateToPublic(receiver) => delivery_receivers.push(receiver),
            BoundaryStep::PublicToPrivate(sender) => cross_message_senders.push(sender),
            BoundaryStep::EndPrivateSubtree | BoundaryStep::EndPublicSubtree => {}
        }
    }
    let WitnessSet {
        entries: _,
        proof_len,
    } = witness_set;

    view! {
        <div class="info-grid">
            {info_row("Hash", mono(hash.to_string()))}
            {info_row("Type", view! { <TxTypeBadge private=true /> })}
            {info_row("Private Actions", private_action_count.to_string())}
            {info_row("Authorized Accounts", authorized_accounts.len().to_string())}
            {info_row("Proof Size", format!("{proof_len} bytes"))}
            {info_row("Block Validity", block_validity_window.to_string())}
            {info_row("Timestamp Validity", timestamp_validity_window.to_string())}
            {info_row("Signer Nonces", mono(or_none(signer_nonces(&nonces))))}
            {info_row("Boundary Steps", or_none(steps_str))}
        </div>

        <ReceiptCard receipt=receipt />

        // Only when a public signer pays; otherwise the fee, if any, is paid in the proof.
        {fee
            .map(|fee| {
                view! {
                    <h2>"Fee Declaration"</h2>
                    <FeeDeclarationCard fee=Some(fee) />
                }
            })}

        // The amount and payer stay private; only the tip and the refund target are public.
        {proven_fee
            .map(|ProvenFee { refund_to, tip, has_fallback }| {
                let refund_to = refund_to
                    .map_or_else(
                        || "Payer's alias".into_any(),
                        |account_id| account_link(account_id).into_any(),
                    );
                view! {
                    <h2>"Fee In Proof"</h2>
                    <div class="info-grid">
                        {info_row("Paid", "In proof (private)")}
                        {info_row("Tip", tip.to_string())}
                        {info_row("Refund To", refund_to)}
                        {info_row("Fallback Action", if has_fallback { "Committed" } else { "None" })}
                    </div>
                }
            })}

        <h2>{format!("Declared Public Actors ({})", public_actors.len())}</h2>
        <DeclaredActorList actors=public_actors />

        <h2>{format!("Boundary Public Deliveries ({})", delivery_receivers.len())}</h2>
        <ActorList actors=delivery_receivers />

        <h2>{format!("Boundary Private Deliveries ({})", cross_message_senders.len())}</h2>
        <ActorList actors=cross_message_senders />
    }
}

/// What the transaction was charged; a block's fee and clock transactions have no receipt.
#[component]
fn ReceiptCard(receipt: Option<TransactionReceipt>) -> impl IntoView {
    let card = receipt.map_or_else(
        || view! { <div class="info-grid muted">"None (system transaction)"</div> }.into_any(),
        |receipt| {
            let outcome = match (receipt.success, receipt.is_exempt()) {
                (true, true) => "Applied (fee-exempt)",
                (true, false) => "Applied",
                (false, _) => "Reverted (fee still charged)",
            };
            let fee_paid = receipt.fee_paid();
            let FeeReceipt {
                gas_exec,
                gas_stor,
                fee_base,
                tip,
                refund,
            } = receipt.fee;
            view! {
                <div class="info-grid">
                    {info_row("Outcome", outcome)}
                    {info_row("Execution Gas", gas_exec.to_string())}
                    {info_row("Storage Gas", gas_stor.to_string())}
                    {info_row("Base Fee", fee_base.to_string())}
                    {info_row("Tip", tip.to_string())}
                    {info_row("Fee Paid", fee_paid.to_string())}
                    {info_row("Refund", refund.to_string())}
                </div>
            }
            .into_any()
        },
    );

    view! {
        <h2>"Receipt"</h2>
        {card}
    }
}

/// The declared caps, not the amount charged.
#[component]
fn FeeDeclarationCard(fee: Option<FeeDeclaration>) -> impl IntoView {
    fee.map_or_else(
        || {
            view! { <div class="info-grid muted">"Fee-exempt (system transaction)"</div> }
                .into_any()
        },
        |FeeDeclaration {
             payer,
             gas_limit,
             tip,
             max_fee,
         }| {
            view! {
                <div class="info-grid">
                    {info_row("Payer", account_link(payer))}
                    {info_row("Gas Limit", gas_limit.to_string())}
                    {info_row("Tip", tip.to_string())}
                    {info_row("Max Fee", max_fee.to_string())}
                </div>
            }
            .into_any()
        },
    )
}

fn or_none(value: String) -> String {
    if value.is_empty() {
        "None".to_owned()
    } else {
        value
    }
}

fn witness_entries(entries: &[WitnessEntry]) -> String {
    entries
        .iter()
        .map(|entry| {
            format!(
                "{} (next: {:?} {})",
                hex::encode(&entry.auth_data),
                entry.next.key_type,
                hex::encode(entry.next.key_commitment)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn signer_nonces(nonces: &[(AccountId, u128)]) -> String {
    nonces
        .iter()
        .map(|(account_id, nonce)| format!("{account_id}: {nonce}"))
        .collect::<Vec<_>>()
        .join(", ")
}
