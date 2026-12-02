use std::collections::BTreeSet;

use leptos::prelude::*;
use leptos_router::components::A;

use crate::types::{Transaction, TransactionReceipt};

/// Transaction-type pill.
#[component]
pub fn TxTypeBadge(private: bool) -> impl IntoView {
    let (class, text) = if private {
        ("badge badge-primary", "Privacy-Preserving")
    } else {
        ("badge badge-info", "Public")
    };
    view! { <span class=class>{text}</span> }
}

/// Transaction preview component
#[component]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Leptos component props are passed by value by framework convention"
)]
pub fn TransactionPreview(
    transaction: Transaction,
    #[prop(default = None)] receipt: Option<TransactionReceipt>,
) -> impl IntoView {
    let hash_str = transaction.hash().to_string();

    // Get additional metadata based on transaction type
    let (private, metadata) = match &transaction {
        Transaction::Public(tx) => {
            let accounts: BTreeSet<_> = tx
                .message
                .public_context
                .actors
                .iter()
                .map(|declared| declared.actor.account_id)
                .collect();
            (false, format!("{} accounts involved", accounts.len()))
        }
        Transaction::PrivacyPreserving(tx) => (
            true,
            format!(
                "{} public actors, {} private actions",
                tx.message.public_context.actors.len(),
                tx.message.private_action_count
            ),
        ),
    };

    let metadata = match receipt {
        Some(receipt) if !receipt.is_exempt() => {
            format!("{metadata} · fee {}", receipt.fee_paid())
        }
        _ => metadata,
    };
    let reverted = receipt.is_some_and(|receipt| !receipt.success);

    view! {
        <A href=format!("/transaction/{hash_str}") attr:class="row">
            <div class="row-main">
                <div class="row-hash hash">{hash_str}</div>
                <div class="row-meta">{metadata}</div>
            </div>
            {reverted.then(|| view! { <span class="badge badge-error">"Reverted"</span> })}
            <TxTypeBadge private=private />
        </A>
    }
}
