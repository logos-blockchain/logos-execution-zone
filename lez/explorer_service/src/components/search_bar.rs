use leptos::prelude::*;
use leptos_router::hooks::use_query_map;

/// Search box shown on every page; the main page renders the results of its `q`.
#[component]
pub fn SearchBar() -> impl IntoView {
    let query_map = use_query_map();
    let query = move || query_map.read().get("q").unwrap_or_default();

    view! {
        <form method="get" action="/" class="search-form">
            <input
                type="search"
                name="q"
                class="search-input"
                placeholder="Search by block id, block hash, transaction hash, or account id"
                value=query
            />
            <button type="submit" class="search-button">
                "Search"
            </button>
        </form>
    }
}
