use std::str::FromStr as _;

use leptos::prelude::*;
use leptos_router::hooks::use_params_map;

use crate::{
    api,
    components::{PrivacyPreservingTxDetails, PublicTxDetails},
    types::{HashType, Transaction},
};

/// Transaction page component
#[component]
pub fn TransactionPage() -> impl IntoView {
    let params = use_params_map();

    let transaction_resource = Resource::new(
        move || {
            let s = params.read().get("hash")?;
            HashType::from_str(&s).ok()
        },
        |hash_opt| async move {
            let Some(hash) = hash_opt else {
                return Err(ServerFnError::ServerError(
                    "Invalid transaction hash".to_owned(),
                ));
            };
            Ok::<_, ServerFnError>((
                api::get_transaction(hash).await?,
                api::get_transaction_receipt(hash).await?,
            ))
        },
    );

    view! {
        <div class="transaction-page">
            <h1>"Transaction Details"</h1>
            <Suspense fallback=move || view! { <div class="loading">"Loading..."</div> }>
                {move || {
                    transaction_resource
                        .get()
                        .map(|result| match result {
                            Ok((Transaction::Public(tx), receipt)) => {
                                view! { <PublicTxDetails tx=tx receipt=receipt /> }.into_any()
                            }
                            Ok((Transaction::PrivacyPreserving(tx), receipt)) => {
                                view! { <PrivacyPreservingTxDetails tx=tx receipt=receipt /> }
                                    .into_any()
                            }
                            Err(e) => {
                                view! {
                                    <div class="error">
                                        {format!("Failed to load transaction: {e}")}
                                    </div>
                                }
                                    .into_any()
                            }
                        })
                }}

            </Suspense>
        </div>
    }
}
