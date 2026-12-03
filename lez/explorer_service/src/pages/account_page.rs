use std::str::FromStr as _;

use leptos::prelude::*;
use leptos_router::hooks::use_params_map;

use crate::{
    api,
    components::TransactionPreview,
    types::{AccountId, AccountSummary},
};

/// Account page component
#[component]
pub fn AccountPage() -> impl IntoView {
    let params = use_params_map();
    let (tx_offset, set_tx_offset) = signal(0_u64);
    let (all_transactions, set_all_transactions) = signal(Vec::new());
    let (is_loading, set_is_loading) = signal(false);
    let (has_more, set_has_more) = signal(true);
    let tx_limit = 10_u64;

    // Parse account ID from URL params
    let account_id = move || {
        let account_id_str = params.read().get("id").unwrap_or_default();
        AccountId::from_str(&account_id_str).ok()
    };

    // Load account data
    let account_resource = Resource::new(account_id, |acc_id_opt| async move {
        match acc_id_opt {
            Some(acc_id) => api::get_account_summary(acc_id).await,
            None => Err(leptos::prelude::ServerFnError::ServerError(
                "Invalid account ID".to_owned(),
            )),
        }
    });

    // Load initial transactions
    let transactions_resource = Resource::new(account_id, move |acc_id_opt| async move {
        match acc_id_opt {
            Some(acc_id) => api::get_transactions_by_account(acc_id, 0, tx_limit).await,
            None => Err(leptos::prelude::ServerFnError::ServerError(
                "Invalid account ID".to_owned(),
            )),
        }
    });

    // Update all_transactions when initial load completes
    Effect::new(move || {
        if let Some(Ok(txs)) = transactions_resource.get() {
            set_all_transactions.set(txs.clone());
            set_has_more.set(
                u64::try_from(txs.len()).expect("Transaction count should fit in u64") == tx_limit,
            );
        }
    });

    // Load more transactions handler
    let load_more = move |_| {
        let Some(acc_id) = account_id() else {
            return;
        };

        set_is_loading.set(true);
        let current_offset = tx_offset.get().saturating_add(tx_limit);
        set_tx_offset.set(current_offset);

        leptos::task::spawn_local(async move {
            match api::get_transactions_by_account(acc_id, current_offset, tx_limit).await {
                Ok(mut new_txs) => {
                    let txs_count =
                        u64::try_from(new_txs.len()).expect("Transaction count should fit in u64");
                    set_all_transactions.update(|txs| {
                        // A transaction landing between pages shifts the offset, repeating rows.
                        new_txs.retain(|tx| txs.iter().all(|seen| seen.hash() != tx.hash()));
                        txs.extend(new_txs);
                    });
                    set_has_more.set(txs_count == tx_limit);
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to load more transactions");
                    // Also where the sequencer stops serving an account's history.
                    set_has_more.set(false);
                }
            }
            set_is_loading.set(false);
        });
    };

    view! {
        <div class="account-page">
            <Suspense fallback=move || view! { <div class="loading">"Loading..."</div> }>
                {move || {
                    account_resource
                        .get()
                        .map(|result| match result {
                            Ok(acc) => {
                                let AccountSummary {
                                    nonce,
                                    balance,
                                    actor_states,
                                } = acc;
                                let balance_str = balance.map_or_else(
                                    || "<malformed>".to_owned(),
                                    |balance| balance.to_string(),
                                );

                                let acc_id = account_id().expect("Account ID should be set");
                                let account_id_str = acc_id.to_string();
                                let nonce_str = nonce.to_string();
                                view! {
                                    <div class="account-detail">
                                        <h1>"Account Details"</h1>

                                        <div class="info-grid">
                                            <div class="info-row">
                                                <span class="info-label">"Account ID"</span>
                                                <span class="info-value hash">{account_id_str}</span>
                                            </div>
                                            <div class="info-row">
                                                <span class="info-label">"Balance"</span>
                                                <span class="info-value positive">{balance_str}</span>
                                            </div>
                                            <div class="info-row">
                                                <span class="info-label">"Nonce"</span>
                                                <span class="info-value">{nonce_str}</span>
                                            </div>
                                        </div>

                                        <div class="account-actor-states">
                                            <h2>{format!("Actor States ({})", actor_states.len())}</h2>
                                            {if actor_states.is_empty() {
                                                view! { <div class="muted">"No actor states"</div> }
                                                    .into_any()
                                            } else {
                                                view! {
                                                    <div class="accounts-list">
                                                        {actor_states
                                                            .into_iter()
                                                            .map(|actor_state| {
                                                                let program_str = actor_state
                                                                    .program_account_id
                                                                    .to_string();
                                                                let data_len = actor_state.len;
                                                                view! {
                                                                    <div class="row">
                                                                        <div class="row-main">
                                                                            <div class="row-hash hash">
                                                                                {program_str}
                                                                            </div>
                                                                            <div class="row-meta">
                                                                                {format!("{data_len} bytes")}
                                                                            </div>
                                                                        </div>
                                                                    </div>
                                                                }
                                                            })
                                                            .collect::<Vec<_>>()}
                                                    </div>
                                                }
                                                    .into_any()
                                            }}
                                        </div>

                                        <div class="account-transactions">
                                            <h2>"Transaction History"</h2>
                                            <Suspense fallback=move || {
                                                view! { <div class="loading">"Loading..."</div> }
                                            }>
                                                {move || {
                                                    transactions_resource
                                                        .get()
                                                        .map(|load_tx_result| match load_tx_result {
                                                            Ok(_) => {
                                                                let txs = all_transactions.get();
                                                                if txs.is_empty() {
                                                                    view! {
                                                                        <div class="muted">
                                                                            "No transactions found"
                                                                        </div>
                                                                    }
                                                                        .into_any()
                                                                } else {
                                                                    view! {
                                                                        <div>
                                                                            <div class="transactions-list">
                                                                                {txs
                                                                                    .into_iter()
                                                                                    .map(|tx| {
                                                                                        view! { <TransactionPreview transaction=tx /> }
                                                                                    })
                                                                                    .collect::<Vec<_>>()}
                                                                            </div>
                                                                            {move || {
                                                                                if has_more.get() {
                                                                                    view! {
                                                                                        <button
                                                                                            class="load-more-button"
                                                                                            on:click=load_more
                                                                                            disabled=move || is_loading.get()
                                                                                        >
                                                                                            {move || {
                                                                                                if is_loading.get() {
                                                                                                    "Loading..."
                                                                                                } else {
                                                                                                    "Load more"
                                                                                                }
                                                                                            }}

                                                                                        </button>
                                                                                    }
                                                                                        .into_any()
                                                                                } else {
                                                                                    ().into_any()
                                                                                }
                                                                            }}

                                                                        </div>
                                                                    }
                                                                        .into_any()
                                                                }
                                                            }
                                                            Err(e) => {
                                                                view! {
                                                                    <div class="error">
                                                                        {format!("Failed to load transactions: {e}")}
                                                                    </div>
                                                                }
                                                                    .into_any()
                                                            }
                                                        })
                                                }}
                                            </Suspense>
                                        </div>
                                    </div>
                                }
                                    .into_any()
                            }
                            Err(e) => {
                                view! {
                                    <div class="error">{format!("Failed to load account: {e}")}</div>
                                }
                                    .into_any()
                            }
                        })
                }}
            </Suspense>
        </div>
    }
}
