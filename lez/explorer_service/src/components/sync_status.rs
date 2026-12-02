use std::time::Duration;

use leptos::prelude::*;

use crate::{
    api,
    types::{BlockId, SyncStatus},
};

const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Height of the chain as the sync status last reported it, for pages that follow the tip.
#[derive(Clone, Copy)]
pub struct ChainTip(pub RwSignal<Option<BlockId>>);

/// The sequencer's sync progress, polled while the page is open.
#[component]
pub fn SyncStatusBadge() -> impl IntoView {
    let ChainTip(tip) = expect_context();
    let (tick, set_tick) = signal(0_u64);
    let status = Resource::new(move || tick.get(), |_| api::get_sync_status());
    // Effects run in the browser only, so the server renders the first status and stops there.
    Effect::new(move || {
        set_interval(
            move || set_tick.update(|count| *count = count.wrapping_add(1)),
            POLL_INTERVAL,
        );
    });
    Effect::new(move || {
        if let Some(Ok(status)) = status.get() {
            tip.set(match status {
                SyncStatus::Syncing { height, .. } => height,
                SyncStatus::Synced { height } => Some(height),
            });
        }
    });

    view! {
        <Transition fallback=|| ()>
            {move || {
                status
                    .get()
                    .map(|result| {
                        let (class, text) = match result {
                            Ok(SyncStatus::Synced { height }) => {
                                ("badge-success", format!("Up to date · block {height}"))
                            }
                            Ok(SyncStatus::Syncing {
                                height,
                                replayed_up_to_slot,
                                target_slot,
                            }) => {
                                let text = match (replayed_up_to_slot, target_slot, height) {
                                    (Some(replayed), Some(target), _) => {
                                        format!("Syncing · slot {replayed} of {target}")
                                    }
                                    (_, _, Some(height)) => format!("Syncing · block {height}"),
                                    _ => "Starting...".to_owned(),
                                };
                                ("badge-warning", text)
                            }
                            Err(_) => ("badge-error", "Sequencer unreachable".to_owned()),
                        };
                        view! { <span class=format!("badge sync-status {class}")>{text}</span> }
                    })
            }}
        </Transition>
    }
}
