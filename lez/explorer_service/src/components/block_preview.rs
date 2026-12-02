use leptos::prelude::*;
use leptos_router::components::A;

use crate::{
    format_utils,
    types::{BedrockStatus, Block, BlockBody, BlockHeader},
};

/// Bedrock status pill.
#[component]
pub fn StatusBadge(status: BedrockStatus) -> impl IntoView {
    let (class, text) = match status {
        BedrockStatus::Pending => ("badge badge-muted", "Pending"),
        BedrockStatus::Safe => ("badge badge-warning", "Safe"),
        BedrockStatus::Finalized => ("badge badge-success", "Finalized"),
    };
    view! { <span class=class>{text}</span> }
}

/// Block preview component
#[component]
pub fn BlockPreview(block: Block) -> impl IntoView {
    let Block {
        header:
            BlockHeader {
                block_id,
                prev_block_hash: _,
                hash,
                timestamp,
            },
        body: BlockBody {
            transactions,
            receipts,
        },
        bedrock_status,
    } = block;

    let tx_count = transactions.len();
    let reverted_count = receipts.iter().filter(|receipt| !receipt.success).count();
    let txs_str = if reverted_count == 0 {
        format!("{tx_count} txs")
    } else {
        format!("{tx_count} txs ({reverted_count} reverted)")
    };
    let time_str = format_utils::format_timestamp(timestamp);

    view! {
        <A href=format!("/block/{block_id}") attr:class="row">
            <div class="row-main">
                <div class="row-title">"Block #" {block_id}</div>
                <div class="row-hash hash">{hash.to_string()}</div>
                <div class="row-meta">{txs_str} " \u{b7} " {time_str}</div>
            </div>
            <StatusBadge status=bedrock_status />
        </A>
    }
}
