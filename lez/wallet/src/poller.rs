use std::time::Duration;

use anyhow::Result;
use common::{HashType, block::Block, transaction::LeeTransaction};
use lee_core::BlockId;
use tracing::warn;

use crate::{WalletSequencerClient, config::WalletConfig};

#[derive(Clone)]
/// Helperstruct to poll transactions.
pub struct TxPoller<C: WalletSequencerClient> {
    polling_max_blocks_to_query: usize,
    polling_max_error_attempts: u64,
    polling_delay: Duration,
    block_poll_max_amount: u64,
    client: C,
}

impl<C: WalletSequencerClient> TxPoller<C> {
    #[must_use]
    pub const fn new(config: &WalletConfig, client: C) -> Self {
        Self {
            polling_delay: config.seq_poll_timeout,
            polling_max_blocks_to_query: config.seq_tx_poll_max_blocks,
            polling_max_error_attempts: config.seq_poll_max_retries,
            block_poll_max_amount: config.seq_block_poll_max_amount,
            client,
        }
    }

    // TODO: this polling is not based on blocks, but on timeouts, need to fix this.
    pub async fn poll_tx(&self, tx_hash: HashType) -> Result<(LeeTransaction, BlockId)> {
        let max_blocks_to_query = self.polling_max_blocks_to_query;

        tracing::info!(%tx_hash, "Starting poll for transaction");
        for poll_id in 1..max_blocks_to_query {
            tracing::info!(poll_id, "Polling");

            let mut try_error_counter = 0_u64;

            loop {
                match self.client.get_transaction(tx_hash).await {
                    Ok(Some((tx, block_id))) => return Ok((tx, block_id)),
                    Ok(None) => {}
                    Err(err) => {
                        warn!(%tx_hash, error = ?err, "Failed to get transaction by hash");
                    }
                }

                try_error_counter = try_error_counter
                    .checked_add(1)
                    .expect("We check error counter in this loop");

                if try_error_counter > self.polling_max_error_attempts {
                    break;
                }
            }

            tokio::time::sleep(self.polling_delay).await;
        }

        anyhow::bail!("Transaction not found in preconfigured amount of blocks");
    }

    pub fn poll_block_range(
        &self,
        range: std::ops::RangeInclusive<u64>,
    ) -> impl futures::Stream<Item = Result<Block>> {
        async_stream::stream! {
            let mut chunk_start = *range.start();
            let mut chunk_len = self.block_poll_max_amount;

            loop {
                let chunk_end = std::cmp::min(chunk_start.saturating_add(chunk_len).saturating_sub(1), *range.end());

                let blocks = match self.client.get_block_range(chunk_start, chunk_end).await {
                    Err(err) if chunk_start < chunk_end && C::is_oversized_response(&err) => {
                        // Half the blocks just asked for, rounded down.
                        chunk_len = chunk_end.saturating_sub(chunk_start).div_ceil(2);
                        continue;
                    }
                    result => result.map_err(anyhow::Error::from)?,
                };
                for block in blocks {
                    yield Ok(block);
                }

                chunk_start = chunk_end.saturating_add(1);
                if chunk_start > *range.end() {
                    break;
                }
            }
        }
    }
}
