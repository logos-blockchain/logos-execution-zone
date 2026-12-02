use leptos::prelude::*;
use leptos_router::components::A;

use crate::types::{AccountId, AccountSummary};

/// Account preview component
#[component]
pub fn AccountPreview(account_id: AccountId, account: AccountSummary) -> impl IntoView {
    let account_id_str = account_id.to_string();
    let AccountSummary {
        nonce,
        balance,
        actor_states,
    } = account;
    let balance = balance.map_or_else(|| "<malformed>".to_owned(), |balance| balance.to_string());
    let actor_states_bytes: u64 = actor_states.iter().map(|actor_state| actor_state.len).sum();
    let meta = format!(
        "Balance {balance} · Nonce {nonce} · {} programs, {actor_states_bytes} bytes",
        actor_states.len()
    );

    view! {
        <A href=format!("/account/{account_id_str}") attr:class="row">
            <div class="row-main">
                <div class="row-hash hash">{account_id_str}</div>
                <div class="row-meta">{meta}</div>
            </div>
        </A>
    }
}
