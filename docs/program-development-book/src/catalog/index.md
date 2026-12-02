# How to read the catalog

Most entries give the goal; the accounts, where each lives ([Where state lives](../patterns/state-placement.md)) and who authorizes it; the `Instruction` and `Effect` enums, noting which effects are guards; a sketch in the `plan`/`apply` style; an interoperability matrix (Pub for a public account, Priv for a private one) saying for each placement whether the design works, how the transaction is built and what it reveals; what leaks ([What a private transaction reveals](../privacy/what-leaks.md)); and variations, including designs that do not work and why.

The sketches are written to the real API and to compile in shape, but have not been built, deployed or tested: treat them as design sketches, not a library. Where a builtin program implements the idea, the entry points at its code.

## Reading the execution diagrams

Most entries include small diagrams of example executions, all drawn the same way:

{{#include ../diagrams/legend.svg}}

- One column per step (or, where the subtitle says so, per alternative).
- Hidden (blue) is what stays with the participants: who they are, their secrets, amounts in private accounts.
- On chain (amber) is what everyone can see for that step.
- Only unlinkable notes means the step left nothing on chain but nullifiers and commitments: every wallet-built private transaction shows seven of them, indistinguishable from each other. A deployed program that runs in a private transaction is also named in its claims, unless it is undisclosed or shadow; the diagrams show that as a "program named" chip where it applies.
- The arrow is the transaction: dashed for a private one (a proof), solid for a signed public one. A red step was refused and changed nothing.
- A grey step with no arrow happens off chain, between the participants. No transaction is sent.

Entries run from simplest to most involved: donations (the smallest complete use of the private receive model), multisig (every public/private combination), the plan/apply token and AMM programs (removed before v0.3.1) as case studies, streams and [payment channels](channels.md), voting, rate-limiting nullifiers (a toy version of a registry Logos runs on LEZ), escrow, auctions and attestations. Three games follow: [LeZork](lezork.md), [Battleship](battleship.md) and [Deep Space Radio](radio.md), which show hidden state that still has to answer truthfully. The [idea catalog](ideas.md) closes with many shorter designs and a list of things that do not fit.

Privacy claims are made against the protocol as it is, including the interim choices (no private fees, seven-account padding, one-byte view tags). Re-check them against [What you cannot do privately](../privacy/limits.md) when those change.
