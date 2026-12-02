# Automated market maker

A constant-product pool over a token program. It is a real deployed program, written against neither the actor interface nor plan/apply.

## Where it is

`logos-blockchain/lez-programs: programs/amm`, deployed on the legacy testnet with a published image id, alongside `programs/token`, `programs/twap_oracle` and `programs/token_mint_authority`. The repository also holds `programs/ata` and `programs/stablecoin`, which its deployment record does not list.

It uses `ChainedCall`, `AccountStateDiff` and `lee_core::account::Data`, the whole-account interface LEZ ran before `v0.3.0`. So a reader can use it on the legacy testnet but cannot read it as an example of the model in Part III, or of plan/apply either. See [Which interface you are writing for](../understand/which-interface.md) for the translation.

## The accounts

| Account | Placement | Holds |
|---|---|---|
| Config | public PDA, `compute_config_pda` | the AMM's own configuration and namespace, including the swap fee |
| Pool | public PDA, `compute_pool_pda` | `PoolDefinition`: the pair, the vaults, the LP definition, reserves |
| Vault A, Vault B | public PDAs, `compute_vault_pda` | token holdings spendable only by the AMM's seed |
| LP definition | public PDA, `compute_liquidity_token_pda` | a token definition the AMM mints and burns by seed |
| LP lock holding | public PDA, `compute_lp_lock_holding_pda` | the permanently locked minimum liquidity |
| Protocol fee | public PDA, `compute_protocol_fee_pda` | accrued protocol fees, withdrawable by authority |
| Trader holdings | any: public or private token holdings | the trader's side |

Every pool account is public. The pool's reserves, its price and every trade against it are on chain in the clear. What a private transaction hides is which trader traded, never what was traded.

## The instructions

`Initialize`, `UpdateConfig`, `CreatePriceObservations`, `CreateOraclePriceAccount`, `NewDefinition`, `AddLiquidity`, `RemoveLiquidity`, `SwapExactInput`, `SwapExactOutput`, `SyncReserves`, `WithdrawProtocolFees`.

`SwapExactInput { swap_amount_in, min_amount_out, deadline }` computes the output at execution from live reserves, through `amm_core::swap_exact_in_amounts`. The same core function is what an off-chain client calls to preview a quote, so the preview and the settlement agree by construction. `SwapExactOutput { exact_amount_out, max_amount_in, deadline }` is the other direction, through `swap_exact_out_amounts`. The `deadline`, in milliseconds, becomes the transaction's validity window, so the swap is invalid from that time on.

The swap fee is set once per AMM instance at `Initialize`, any value below `FEE_BPS_DENOMINATOR` (10,000 basis points), and applies to every pool of that instance. A share set by `protocol_fee_bps` accrues to the protocol fee account via `protocol_fee_amount`. `MINIMUM_LIQUIDITY` is locked permanently on the first deposit, in the LP lock holding, so the pool can never be fully drained and re-seeded at a manipulated price.

A TWAP oracle is maintained in price observation accounts and consumed by other programs, `programs/stablecoin` among them.

## What it leaks

| Trader input | Trader output | Transaction | Chain sees |
|---|---|---|---|
| public holding | public holding | public | the trade and the trader |
| private holding | private holding | private | the trade in full: pair, direction, size, price. Not the trader |
| private holding | public holding | private | the trade, and the public recipient |

The middle row is the whole privacy story of an AMM on LEZ: a private swap hides who traded, not what was traded. The pool is public because an AMM without a public price is not an AMM, so every swap publishes its own size and direction. A trader who swaps an unusual amount is identifiable by that amount alone, across transactions, without anyone breaking any cryptography.

[The idea catalog](ideas.md) records the stronger version as a negative result: an AMM with hidden reserves does not work under this model.
