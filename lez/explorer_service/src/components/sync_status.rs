use std::time::Duration;

use leptos::prelude::*;

use crate::{api, types::SyncStatus};

const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// The sequencer's sync progress, polled while the page is open.
#[component]
pub fn SyncStatusBadge() -> impl IntoView {
    let (tick, set_tick) = signal(0_u64);
    // Effects run in the browser only, so the server renders the first status and stops there.
    Effect::new(move || {
        set_interval(
            move || set_tick.update(|tick| *tick = tick.wrapping_add(1)),
            POLL_INTERVAL,
        );
    });
    let status = Resource::new(move || tick.get(), |_| api::get_sync_status());

    view! {
        <Transition fallback=|| ()>
            {move || {
                status
                    .get()
                    .map(|result| {
                        let (class, text) = match result {
                            Ok(SyncStatus::Synced { height }) => {
                                ("status-finalized", format!("Synced · block {height}"))
                            }
                            Ok(SyncStatus::Syncing {
                                height,
                                replayed_up_to_slot,
                                target_slot,
                            }) => {
                                let slots = match (replayed_up_to_slot, target_slot) {
                                    (Some(replayed), Some(target)) => {
                                        format!(" · slot {replayed} / {target}")
                                    }
                                    _ => String::new(),
                                };
                                (
                                    "status-pending",
                                    format!("Syncing · block {}{slots}", height.unwrap_or(0)),
                                )
                            }
                            Err(_) => ("status-pending", "Sequencer unreachable".to_owned()),
                        };
                        view! { <span class=format!("block-status sync-status {class}")>{text}</span> }
                    })
            }}
        </Transition>
    }
}
