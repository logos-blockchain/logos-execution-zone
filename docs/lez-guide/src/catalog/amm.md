# Automated market maker

A constant-product pool over a token program. It is a real deployed program, but not an actor program.

## Where it is

`logos-blockchain/lez-programs: programs/amm`, deployed on the legacy testnet, which runs the `v0.2.4` line, with a published image id, alongside `programs/token`, `programs/twap_oracle` and `programs/token_mint_authority`. The repository also holds `programs/ata` and `programs/stablecoin`, which its deployment record does not list.

It uses `ChainedCall`, `lee_core::account::Data` and whole-account outputs, the interface of the `v0.2.x` releases: `AccountPostState` in the deployed build (tag `v2.0.1`, built against `v0.2.4`), `AccountStateDiff` on the repository's main branch, which targets `v0.2.5-rc2`. So the deployed build runs on the legacy testnet, and neither is an example of the model in Part III.

## The accounts

| Account | Placement | Holds |
|---|---|---|
| Config | public PDA, `compute_config_pda` | the AMM's own configuration and namespace, including the swap fee |
| Pool | public PDA, `compute_pool_pda` | `PoolDefinition`: the pair, the vaults, the LP definition, reserves |
| Vault A, Vault B | public PDAs, `compute_vault_pda` | token holdings spendable only by the AMM's seed |
| LP definition | public PDA, `compute_liquidity_token_pda` | a token definition the AMM mints and burns by seed |
| LP lock holding | public PDA, `compute_lp_lock_holding_pda` | the permanently locked minimum liquidity |
| Protocol fee | public PDA, `compute_protocol_fee_pda`, one per instance and token | accrued protocol fees, withdrawable by the config's `authority` |
| Current tick | public PDA of `programs/twap_oracle`, `compute_current_tick_account_pda` | the pool's spot price, refreshed by chained call on every swap and liquidity change |
| Trader holdings | any: public or private token holdings | the trader's side |

Every pool account is public. The pool's reserves, its price and every trade against it are on chain in the clear. A private transaction can hide which trader traded, never what was traded.

## The instructions

`Initialize`, `UpdateConfig`, `CreatePriceObservations`, `CreateOraclePriceAccount`, `NewDefinition`, `AddLiquidity`, `RemoveLiquidity`, `SwapExactInput`, `SwapExactOutput`, `SyncReserves`, `WithdrawProtocolFees`.

`SwapExactInput { swap_amount_in, min_amount_out, deadline }` computes the output at execution from live reserves, through `amm_core::swap_exact_in_amounts`. An off-chain client calls the same core function to preview a quote, so a preview matches settlement when the reserves have not moved. `SwapExactOutput { exact_amount_out, max_amount_in, deadline }` is the other direction, through `swap_exact_out_amounts`. The `deadline`, in milliseconds, becomes the transaction's validity window, so the swap is invalid from that time on.

The swap fee is set once per AMM instance at `Initialize`, any value below `FEE_BPS_DENOMINATOR` (10,000 basis points), and applies to every pool of that instance. A share of the swap fee, `protocol_fee_bps` basis points of it (at most 10,000, the whole fee), accrues to the protocol fee account via `protocol_fee_amount`. `MINIMUM_LIQUIDITY` (1,000 LP units) is locked permanently on the first deposit (`NewDefinition`), in the LP lock holding, so the pool can never be fully drained and re-seeded at a manipulated price.

The TWAP oracle lives in `programs/twap_oracle`: the AMM creates its price observation and oracle price accounts for a pool (`CreatePriceObservations`, `CreateOraclePriceAccount`) and feeds them through the current tick account. Other programs read the oracle price account, `programs/stablecoin` among them.

## What it leaks

| Trader input | Trader output | Transaction | Chain sees |
|---|---|---|---|
| public holding | public holding | public | the trade and the trader |
| private holding | private holding | private | the trade in full: pair, direction, size, price. Not the trader |
| private holding | public holding | private | the trade, and the public recipient |

The pool is public because traders need its price, so every swap publishes its size and direction. Swaps of an unusual amount can be linked to each other by that amount, without breaking any cryptography.

[The idea catalog](ideas.md) records the stronger version as a negative result: an AMM with hidden reserves does not work under this model.
