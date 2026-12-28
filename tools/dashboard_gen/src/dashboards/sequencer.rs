//! The sequencer dashboard: chain progress, block timings, mempool, gossip
//! admission and transaction outcomes of one sequencer, picked from a dropdown.

#![expect(
    clippy::non_ascii_literal,
    reason = "legend separators use `·` intentionally, matching the rendered Grafana labels"
)]

use dashboard_gen::{
    Color, Dashboard, FieldOverride, GradientMode, Panel, Selector, Target, Thresholds, Unit, avg,
    explore_logs_url, label_values_variable, percentile_legend, percentile_variable, rate_per_min,
    selected_percentile, sum_rate_per_min,
};

const PERCENTILES: &[u32] = &[50, 90, 95, 99];
const DEFAULT_PERCENTILE: u32 = 95;

pub const UID: &str = "sequencer";

/// Dashboard variable holding the sequencer every panel shows.
pub const SEQUENCER_VAR: &str = "sequencer";

/// `metric`'s series from the selected sequencer only.
fn seq(metric: &str) -> Selector {
    Selector::new(metric).label_eq(
        sequencer_service_metrics::names::SEQUENCER_LABEL,
        format!("${SEQUENCER_VAR}"),
    )
}

pub fn dashboard() -> Dashboard {
    Dashboard::new("Sequencer", UID)
        .tag(super::TAG)
        .link_tagged("Dashboards", super::TAG)
        .variable(label_values_variable(
            SEQUENCER_VAR,
            "Sequencer",
            sequencer_core_metrics::names::CHAIN_HEIGHT,
            sequencer_service_metrics::names::SEQUENCER_LABEL,
        ))
        .variable(percentile_variable(PERCENTILES, DEFAULT_PERCENTILE))
        .row(
            7,
            [
                Panel::stat("Chain height")
                    .width(6)
                    .unit(Unit::Short)
                    .decimals(0)
                    .color(Color::fixed("blue"))
                    .target(
                        Target::new(seq(sequencer_core_metrics::names::CHAIN_HEIGHT).to_string()).legend("height"),
                    ),
                Panel::stat("Blocks produced by this sequencer since startup")
                    .description("Counted once finalized: until then a conflict can orphan a block.")
                    .width(6)
                    .unit(Unit::Short)
                    .decimals(0)
                    .color(Color::fixed("green"))
                    .target(
                        Target::new(seq(sequencer_core_metrics::names::BLOCKS_PRODUCED_TOTAL).to_string())
                            .legend("produced"),
                    ),
                Panel::timeseries("Block production rate")
                    .width(12)
                    .unit(Unit::Short)
                    .target(rate_per_min(&seq(sequencer_core_metrics::names::BLOCKS_PRODUCED_TOTAL),
                        "produced · blocks/min",
                    ))
                    .with_override(
                        FieldOverride::by_name("produced · blocks/min").color(Color::fixed("green")),
                    ),
            ],
        )
        .row(
            5,
            [
                Panel::state_timeline("Turn to write")
                    .width(12)
                    .value_mapping("0", "waiting", "transparent")
                    .value_mapping("1", "writing", "blue")
                    .target(
                        Target::new(seq(sequencer_executor_actor_metrics::names::TURN_TO_WRITE).to_string())
                            .legend("turn"),
                    ),
                Panel::stat("Turns to write since startup")
                    .width(6)
                    .unit(Unit::Short)
                    .decimals(0)
                    .color(Color::fixed("blue"))
                    .target(
                        Target::new(seq(sequencer_executor_actor_metrics::names::TURNS_TO_WRITE_TOTAL).to_string())
                            .legend("turns"),
                    ),
                // Each failed turn costs a block, while every other signal
                // reads like an idle sequencer.
                Panel::stat("Failed production turns in a row")
                    .width(6)
                    .unit(Unit::Short)
                    .decimals(0)
                    .thresholds(Thresholds::base("green").step(1.0, "orange").step(3.0, "red"))
                    .target(
                        Target::new(seq(sequencer_executor_actor_metrics::names::PRODUCTION_FAILED_ATTEMPTS).to_string())
                            .legend("failed"),
                    ),
            ],
        )
        .row(
            9,
            [Panel::timeseries("Block creation time")
                .width(24)
                .unit(Unit::Seconds)
                .target(selected_percentile(&seq(sequencer_core_metrics::names::BLOCK_CREATION_TIME),
                    &[],
                    &percentile_legend(),
                ))
                .target(avg(&seq(sequencer_core_metrics::names::BLOCK_CREATION_TIME)))
                .with_override(
                    FieldOverride::by_name("avg")
                        .dashed_line()
                        .color(Color::fixed("text")),
                )],
        )
        .row(
            9,
            [
                Panel::timeseries("Transaction application time")
                    .width(12)
                    .unit(Unit::Seconds)
                    .target(selected_percentile(&seq(sequencer_core_metrics::names::MEMPOOL_TRANSACTION_APPLICATION_TIME),
                        &["kind", "origin", "status"],
                        "{{kind}} · {{origin}} · {{status}}",
                    )),
                Panel::timeseries("Transactions per block")
                    .width(12)
                    .unit(Unit::Short)
                    .target(selected_percentile(&seq(sequencer_core_metrics::names::TRANSACTIONS_PER_BLOCK),
                        &[],
                        &percentile_legend(),
                    ))
                    .target(avg(&seq(sequencer_core_metrics::names::TRANSACTIONS_PER_BLOCK)))
                    .with_override(
                        FieldOverride::by_name("avg")
                            .dashed_line()
                            .color(Color::fixed("text")),
                    ),
            ],
        )
        .row(
            8,
            [
                Panel::gauge("Mempool utilization")
                    .width(6)
                    .unit(Unit::Percent)
                    .decimals(1)
                    .min(0.0)
                    .max(100.0)
                    .thresholds(
                        Thresholds::base("green")
                            .step(70.0, "orange")
                            .step(90.0, "red"),
                    )
                    .target(
                        Target::new(format!(
                            "100 * {size} / {max_size}",
                            size = seq(sequencer_core_metrics::names::MEMPOOL_SIZE),
                            max_size = seq(sequencer_core_metrics::names::MEMPOOL_MAX_SIZE),
                        ))
                        .legend("utilization"),
                    ),
                Panel::timeseries("Mempool size vs capacity")
                    .width(18)
                    .unit(Unit::Short)
                    .span_nulls()
                    .min(0.0)
                    .target(
                        Target::new(seq(sequencer_core_metrics::names::MEMPOOL_SIZE).to_string()).legend("queued"),
                    )
                    .target(
                        Target::new(seq(sequencer_core_metrics::names::MEMPOOL_MAX_SIZE).to_string())
                            .legend("capacity"),
                    )
                    .with_override(
                        FieldOverride::by_name("capacity")
                            .dashed_line()
                            .color(Color::fixed("red")),
                    )
                    .with_override(FieldOverride::by_name("queued").color(Color::fixed("blue"))),
            ],
        )
        .row(
            8,
            [Panel::timeseries("Mempool drops by reason (per minute)")
                .description("Pending transactions dropped before any block took them: evicted, expired, replaced or stale.")
                .width(24)
                .unit(Unit::Short)
                .min(0.0)
                .target(sum_rate_per_min(
                    &seq(sequencer_core_metrics::names::MEMPOOL_DROPPED_TRANSACTIONS_TOTAL),
                    &[sequencer_core_metrics::names::DROP_REASON_LABEL],
                    "{{reason}}",
                ))],
        )
        .row(
            8,
            [
                Panel::gauge("Gossip admission queue utilization")
                    .description("Gossiped transactions awaiting this node's verdict, as a share of the limit; no data with gossip off.")
                    .width(6)
                    .unit(Unit::Percent)
                    .decimals(1)
                    .min(0.0)
                    .max(100.0)
                    .thresholds(
                        Thresholds::base("green")
                            .step(70.0, "orange")
                            .step(90.0, "red"),
                    )
                    .target(
                        Target::new(format!(
                            "100 * {size} / {capacity}",
                            size = seq(sequencer_gossip_actor_metrics::names::GOSSIP_ADMISSION_QUEUE_SIZE),
                            capacity = seq(sequencer_gossip_actor_metrics::names::GOSSIP_ADMISSION_QUEUE_CAPACITY),
                        ))
                        .legend("utilization"),
                    ),
                Panel::timeseries("Gossip admission queue size vs capacity")
                    .width(9)
                    .unit(Unit::Short)
                    .span_nulls()
                    .min(0.0)
                    .target(
                        Target::new(seq(sequencer_gossip_actor_metrics::names::GOSSIP_ADMISSION_QUEUE_SIZE).to_string())
                            .legend("awaiting"),
                    )
                    .target(
                        Target::new(seq(sequencer_gossip_actor_metrics::names::GOSSIP_ADMISSION_QUEUE_CAPACITY).to_string())
                            .legend("capacity"),
                    )
                    .with_override(
                        FieldOverride::by_name("capacity")
                            .dashed_line()
                            .color(Color::fixed("red")),
                    )
                    .with_override(FieldOverride::by_name("awaiting").color(Color::fixed("blue"))),
                Panel::timeseries("Gossiped transactions ignored, admission queue full (per minute)")
                    .description("A gossiped transaction arriving at a full queue is ignored: neither checked nor forwarded.")
                    .width(9)
                    .unit(Unit::Short)
                    .min(0.0)
                    .target(rate_per_min(
                        &seq(sequencer_gossip_actor_metrics::names::GOSSIP_ADMISSION_QUEUE_OVERFLOW_TOTAL),
                        "ignored",
                    ))
                    .with_override(FieldOverride::by_name("ignored").color(Color::fixed("red"))),
            ],
        )
        .row(
            8,
            [Panel::timeseries("Gossip peers")
                .description("Without a connected peer the node is L1-only: its transactions reach no other sequencer.")
                .width(24)
                .unit(Unit::Short)
                .min(0.0)
                .target(
                    Target::new(seq(sequencer_gossip_actor_metrics::names::GOSSIP_CONNECTED_PEERS).to_string())
                        .legend("connected"),
                )
                .target(
                    Target::new(seq(sequencer_gossip_actor_metrics::names::GOSSIP_MESH_PEERS).to_string())
                        .legend("in mesh"),
                )],
        )
        .row(
            8,
            [
                Panel::gauge("Failed transactions share")
                    .width(6)
                    .unit(Unit::Percent)
                    .decimals(2)
                    .min(0.0)
                    .max(100.0)
                    .thresholds(
                        Thresholds::base("green")
                            .step(1.0, "orange")
                            .step(5.0, "red"),
                    )
                    .target(
                        Target::new(format!(
                            // Both failure stages against the same submission base;
                            // `clamp_min` keeps an idle window (nothing submitted)
                            // reading as 0% instead of a division by zero.
                            "100 * (increase({before_mempool}[$__range]) + increase({in_mempool}[$__range])) / clamp_min(increase({submitted}[$__range]), 1)",
                            before_mempool = seq(sequencer_rpc_server_actor_metrics::names::BEFORE_MEMPOOL_FAILED_TRANSACTIONS_TOTAL),
                            in_mempool = seq(sequencer_core_metrics::names::MEMPOOL_FAILED_TRANSACTIONS_TOTAL),
                            submitted = seq(sequencer_rpc_server_actor_metrics::names::SUBMITTED_TRANSACTIONS_TOTAL),
                        ))
                        .legend("failed"),
                    ),
                Panel::timeseries("Submitted vs failed transactions (per minute)")
                    .width(18)
                    .unit(Unit::Short)
                    .min(0.0)
                    .fill_opacity(35)
                    .gradient_mode(GradientMode::Opacity)
                    .target(rate_per_min(&seq(sequencer_rpc_server_actor_metrics::names::SUBMITTED_TRANSACTIONS_TOTAL),
                        "submitted",
                    ))
                    .target(rate_per_min(&seq(sequencer_rpc_server_actor_metrics::names::BEFORE_MEMPOOL_FAILED_TRANSACTIONS_TOTAL),
                        "failed · before mempool",
                    ))
                    .target(rate_per_min(&seq(sequencer_core_metrics::names::MEMPOOL_FAILED_TRANSACTIONS_TOTAL),
                        "failed · in mempool",
                    ))
                    .with_override(
                        FieldOverride::by_name("submitted").color(Color::fixed("green")),
                    )
                    .with_override(
                        FieldOverride::by_name("failed · before mempool")
                            .color(Color::fixed("orange")),
                    )
                    .with_override(
                        FieldOverride::by_name("failed · in mempool").color(Color::fixed("red")),
                    ),
            ],
        )
        .row(12, [warnings_and_errors()])
}

/// The selected sequencer's warnings and errors; the header links to all its
/// logs in Explore.
fn warnings_and_errors() -> Panel {
    let sequencer = format!(
        r#"{label}="${SEQUENCER_VAR}""#,
        label = sequencer_service_metrics::names::SEQUENCER_LABEL,
    );
    Panel::logs("Warnings and errors")
        .width(24)
        .header_link(
            "All logs in Explore",
            explore_logs_url(&super::logs(&[&sequencer])),
        )
        .target(Target::logs(super::logs(&[
            &sequencer,
            super::WARNINGS_AND_ERRORS,
        ])))
}
