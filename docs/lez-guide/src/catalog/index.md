# How to read the catalog

Each entry opens with a Shows line naming the patterns it demonstrates, by number as in "(pattern 7)", defined in [The pattern language](../patterns/index.md). The sections follow; not every entry has all of them:

- Goal. What the program does for its users.
- Actors. Which actors exist, where each lives (see [Where state lives](../patterns/state-placement.md)), and who authorizes it.
- Messages. The message types, with who may send each.
- Handler. Illustrative Rust. It follows the real API and has not been built or tested. Helper names such as `decode` and `Ship::from_bytes` stand for ordinary serialization code.
- What to notice. The points the example exists to make.
- Public and private. What changes, and what an observer sees, for each mix of participants.
- Going further. What a real version would add, and what does not work.

## Reading the diagrams

Most entries include a diagram of an example execution:

![Diagram legend](../diagrams/legend.svg)

- One column per participant: a wallet, an actor, the sequencer, the mailbox. An actor named in blue is private, one in amber is public.
- One row per message, in order, grouped into phases.
- The line says what kind of message it is: solid amber for a signed public transaction, dashed blue for a private one (a proof), solid black for a call inside a transaction, dashed black for an AsyncMessage delivered in the same transaction, dotted amber or blue for a message stored in the mailbox in the clear or sealed, and red for a step that is refused. A box on one column is a step one party takes alone, on its own machine or to its own state.
- In the rendered guide, click a row or step through with the arrow keys to see what happens and what an observer of the chain learns at that step. Observer's view greys out every step that never reaches the chain.

## The entries

Most entries are the smallest program that shows their idea. A real token has freezing, metadata and allowances; the one here has three messages.

| Entry | The one idea |
|---|---|
| [Private donations](donations.md) | paying someone who is offline and unknown |
| [Payment requests](requests.md) | why collecting a message is not consent, and what is |
| [Multisig](multisig.md) | one program in every public/private combination |
| [A minimal token](tokens.md) | each actor changes only itself |
| [Automated market maker](amm.md) | a pool deployed on the legacy testnet, and how it fits the actor model |
| [Payment streams](streams.md) | a public actor that anyone can move forward |
| [Payment channels](channels.md) | many off-chain payments, two transactions |
| [Private voting](voting.md) | a public tally that trusts hidden voters |
| [Credentials](credentials.md) | proving a fact about yourself under a pseudonym |
| [Rate-limiting nullifiers](rln.md) | a public registry that members can join anonymously |
| [Escrow and sealed bids](escrow-auctions.md) | a public actor between two private parties |
| [Deep Space Radio](radio.md) | all of it, as a game |
| [Battleship](hidden-games.md) | a player who cannot lie about what they hide |
| [Idea catalog](ideas.md) | many shorter designs, and what does not fit |

## What works with the reference wallet today

The protocol supports every design in the catalog except those the [Idea catalog](ideas.md) lists as not fitting the model. The reference wallet (`lez/wallet`) lacks four things some of them need, and those need a client built on the [wallet library](../integrate/wallet-sdk.md):

- A stable blinded address. The wallet presents a private sender at a fresh blinded address for each message (`WalletPresenter`, `lez/wallet/src/account_manager.rs`; the fee payer keeps one alias per transaction). A design that recognises a private party by the address it registered (a multisig seat, an escrow party, an auction paddle, a Battleship board, a radio call sign) works with the wallet only for public parties.
- Registering an address. No CLI command publishes a [recovery binding](../build/private-accounts.md#recovery-bindings) for an address on its own, and the CLI pays a private account only at an id it holds or by the recipient's keys, never at a bare blinded address.
- Private calls. `wallet program call` sends only public transactions. The CLI runs a deployed program privately only to collect a stored message (`wallet pending receive`); `auth-transfer send` runs only the native token privately.
- Group PDAs of a deployed program. `wallet account new private-gms --pda`, and the library's `create_shared_pda_account` behind it, take the program's account id to be its image id's bytes (`AccountId::from_builtin_program`), where only test programs sit, so for a deployed program the derived account does not match the chain. A client derives the id itself with `AccountId::for_private_pda` and the program's account id ([Shared private accounts](../build/private-accounts.md#shared-private-accounts)).

## A caution

Privacy claims here assume the protocol as it is, including interim choices of the reference wallet: it pads every private transaction up to seven private actions, and claims only native credits alongside a send. Re-check them against [What you cannot do privately](../privacy/limits.md) when those change.
