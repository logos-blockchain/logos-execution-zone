use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

use crate::{
    api,
    components::{BlockPreview, ChainTip, SearchResultsView},
    types::Block,
};

const RECENT_BLOCKS_LIMIT: u64 = 10;

/// Main page component
#[component]
pub fn MainPage() -> impl IntoView {
    let query_map = use_query_map();

    // Search results resource based on URL query parameter
    let search_resource = Resource::new(
        move || query_map.read().get("q").unwrap_or_default(),
        |query| async move {
            if query.is_empty() {
                return None;
            }
            match api::search(query).await {
                Ok(result) => Some(result),
                Err(e) => {
                    tracing::error!(error = %e, "Search failed");
                    None
                }
            }
        },
    );

    // Pagination state for blocks
    let (all_blocks, set_all_blocks) = signal(Vec::<Block>::new());
    let (is_loading_blocks, set_is_loading_blocks) = signal(false);
    let (has_more_blocks, set_has_more_blocks) = signal(true);
    let (oldest_loaded_block_id, set_oldest_loaded_block_id) = signal(None::<u64>);
    // Once older pages are loaded the list stops following the tip, which would drop them.
    let (paged, set_paged) = signal(false);

    // Load recent blocks on mount
    let recent_blocks_resource = Resource::new(
        || (),
        |()| async { api::get_blocks(None, RECENT_BLOCKS_LIMIT).await },
    );

    // Update all_blocks when a load of the newest blocks completes, unless older pages were
    // loaded meanwhile, which it would drop.
    Effect::new(move || {
        if let Some(Ok(blocks)) = recent_blocks_resource.get()
            && !paged.get_untracked()
        {
            let oldest_id = blocks.last().map(|b| b.header.block_id);
            set_has_more_blocks.set(
                u64::try_from(blocks.len()).expect("usize should fit in u64")
                    == RECENT_BLOCKS_LIMIT
                    && oldest_id.unwrap_or(0) > 1,
            );
            set_oldest_loaded_block_id.set(oldest_id);
            set_all_blocks.set(blocks);
        }
    });

    // Follow the tip: reload whenever the sync status reports a block the list lacks.
    let ChainTip(tip) = expect_context();
    Effect::new(move || {
        let Some(tip) = tip.get() else {
            return;
        };
        let newest = all_blocks.with_untracked(|blocks| blocks.first().map(|b| b.header.block_id));
        if !paged.get_untracked() && newest != Some(tip) {
            recent_blocks_resource.refetch();
        }
    });

    // Load more blocks handler
    let load_more_blocks = move |_| {
        let before_id = oldest_loaded_block_id.get();

        if before_id.is_none() {
            return;
        }

        set_paged.set(true);
        set_is_loading_blocks.set(true);

        leptos::task::spawn_local(async move {
            match api::get_blocks(before_id, RECENT_BLOCKS_LIMIT).await {
                Ok(new_blocks) => {
                    let blocks_count =
                        u64::try_from(new_blocks.len()).expect("usize should fit in u64");
                    let new_oldest_id = new_blocks.last().map(|b| b.header.block_id);
                    set_all_blocks.update(|blocks| blocks.extend(new_blocks));
                    set_oldest_loaded_block_id.set(new_oldest_id);
                    set_has_more_blocks
                        .set(blocks_count == RECENT_BLOCKS_LIMIT && new_oldest_id.unwrap_or(0) > 1);
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to load more blocks");
                }
            }
            set_is_loading_blocks.set(false);
        });
    };

    view! {
        <div class="main-page">
            <Suspense fallback=move || view! { <div class="loading">"Searching..."</div> }>
                {move || {
                    search_resource
                        .get()
                        .flatten()
                        .map(|results| view! { <SearchResultsView results=results /> })
                }}

            </Suspense>

            <h1>"Recent Blocks"</h1>
            // A transition, so reloading for a new tip keeps the list on screen.
            <Transition fallback=move || view! { <div class="loading">"Loading..."</div> }>
                {move || {
                    recent_blocks_resource
                        .get()
                        .map(|result| match result {
                            Ok(_) => {
                                let blocks = all_blocks.get();
                                if blocks.is_empty() {
                                    view! {
                                        <div class="muted">
                                            "No blocks yet. They appear here as the sequencer syncs."
                                        </div>
                                    }
                                        .into_any()
                                } else {
                                    view! {
                                        <div class="blocks-list">
                                            {blocks
                                                .into_iter()
                                                .map(|block| view! { <BlockPreview block=block /> })
                                                .collect::<Vec<_>>()}
                                        </div>
                                        {move || {
                                            has_more_blocks
                                                .get()
                                                .then(|| {
                                                    view! {
                                                        <button
                                                            class="load-more-button"
                                                            on:click=load_more_blocks
                                                            disabled=move || is_loading_blocks.get()
                                                        >
                                                            {move || {
                                                                if is_loading_blocks.get() {
                                                                    "Loading..."
                                                                } else {
                                                                    "Load more"
                                                                }
                                                            }}

                                                        </button>
                                                    }
                                                })
                                        }}
                                    }
                                        .into_any()
                                }
                            }
                            Err(e) => {
                                view! { <div class="error">{format!("Error: {e}")}</div> }
                                    .into_any()
                            }
                        })
                }}

            </Transition>
        </div>
    }
}
