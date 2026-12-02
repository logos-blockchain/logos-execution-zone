# How to read the catalog

Each entry follows the same shape.

- **Goal.** What the program does for its users.
- **Actors.** Which actors exist, where each lives (see [Where state lives](../patterns/state-placement.md)), and who authorizes it.
- **Messages.** The message types, with who may send each.
- **Handler.** Illustrative Rust. It follows the real API and has not been built or tested. Helper names such as `decode` and `Ship::from_bytes` stand for ordinary serialization code.
- **What to notice.** The points the example exists to make.
- **Public and private.** What changes, and what an observer sees, for each mix of participants.
- **Going further.** What a real version would add, and what does not work.

Patterns are cited by number, as in "(pattern 7)". They are defined in [The pattern language](../patterns/index.md).

## Reading the diagrams

Most entries include a diagram of an example execution:

![Diagram legend](../diagrams/legend.svg)

- One column per participant: a wallet, an actor, the sequencer, the mailbox. An actor named in blue is private, one in amber is public.
- One row per message, in order, grouped into phases.
- The line says what kind of message it is: solid amber for a signed public transaction, dashed blue for a private one (a proof), solid black for a call inside a transaction, dashed black for an AsyncMessage delivered in the same transaction, dotted amber or blue for a message stored in the mailbox in the clear or sealed, and red for a step that is refused. A box on one column is something a single party does alone, on its own machine or to its own state.
- In the built book, click a row or step through with the arrow keys to see what happens and what an observer of the chain learns at that step. Observer's view greys out every step that never reaches the chain.

The diagrams are terse on purpose. The text around each one explains it.

## Small on purpose

Every entry is the smallest program that shows its idea. A real token has freezing, metadata and allowances; the one here has three messages. Each entry ends with "Going further" for what a real version would add.

Each entry opens with a **Shows** line naming the patterns it demonstrates.

| Entry | The one idea |
|---|---|
| [Private donations](donations.md) | paying someone who is offline and unknown |
| [Payment requests](requests.md) | accepting a message by collecting it |
| [A minimal token](tokens.md) | each actor changes only itself |
| [Multisig](multisig.md) | one program in every public/private combination |
| [Payment streams](streams.md) | a public actor that anyone can move forward |
| [Payment channels](channels.md) | many off-chain payments, two transactions |
| [Private voting](voting.md) | a public tally that trusts hidden voters |
| [Credentials](credentials.md) | proving a fact about yourself under a pseudonym |
| [Rate-limiting nullifiers](rln.md) | a public registry that members can join anonymously |
| [Escrow and sealed bids](escrow-auctions.md) | a public actor between two private parties |
| [Deep Space Radio](radio.md) | all of it, as a game |
| [Battleship](hidden-games.md) | a player who cannot lie about what they hide |
| [Idea catalog](ideas.md) | many shorter designs, and what does not fit |

## A caution

Privacy claims here are made against the protocol as it is, including interim choices: padding to seven private actions, and a reference wallet that presents a fresh blinded address per message and claims only native credits alongside a send. Re-check them against [What you cannot do privately](../privacy/limits.md) when those change.

Nothing in this part has been run. The designs come from reading the engine and the shipped programs.
