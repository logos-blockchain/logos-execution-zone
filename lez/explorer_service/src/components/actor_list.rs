use leptos::prelude::*;
use leptos_router::components::A;

use crate::types::{Actor, Authority, DeclaredActor};

/// One actor: its account, linked, and the program whose state it selects.
fn actor_row(actor: Actor, signer: bool) -> impl IntoView {
    let account_id_str = actor.account_id.to_string();
    let program_str = actor.program_account_id.to_string();
    view! {
        <div class="row">
            <div class="row-main">
                <A href=format!("/account/{account_id_str}") attr:class="row-hash hash">
                    {account_id_str}
                </A>
                <div class="row-meta">"Program " <span class="hash">{program_str}</span></div>
            </div>
            {signer.then(|| view! { <span class="badge badge-primary">"Signer"</span> })}
        </div>
    }
}

#[component]
pub fn ActorList(actors: Vec<Actor>) -> impl IntoView {
    view! {
        <div class="accounts-list">
            {actors.into_iter().map(|actor| actor_row(actor, false)).collect::<Vec<_>>()}
        </div>
    }
}

#[component]
pub fn DeclaredActorList(actors: Vec<DeclaredActor>) -> impl IntoView {
    view! {
        <div class="accounts-list">
            {actors
                .into_iter()
                .map(|DeclaredActor { actor, authority }| {
                    actor_row(actor, authority == Authority::Signer)
                })
                .collect::<Vec<_>>()}
        </div>
    }
}
