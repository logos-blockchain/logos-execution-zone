# Private donations

Shows: the mailbox · async message for strangers (9) · pseudonym (8)

## Goal

A cause publishes one address. Anyone can donate to it, from a public or a private account. Nobody can see who runs the cause, what it holds, or when it spends. Donors who give from a private account hide who they are, and hide the amount too when they can seal the gift.

This needs no new program: only the native token and the mailbox.

## Actors

| Actor | Placement | Authorized by |
|---|---|---|
| the donor's balance | public or private | the donor |
| the cause's balance | private | the cause's keys |

The cause publishes a blinded address of its private account and registers it once (a recovery binding, see [Private accounts](../build/private-accounts.md)).

## Messages

Only the native token's own:

- `Transfer { to, amount }`, sent by the donor to their own balance actor;
- `Credit(amount)`, sent as an async message by the donor's balance actor to the cause's address.

## How it runs

![A donation to a private cause](../diagrams/donations-mailbox.svg)

1. Donate. The donor sends `Transfer { to: cause_address, amount }`. Their balance actor debits and sends `Credit` as an async message. The address is not a declared public actor, so the credit is stored.
2. Wait. The credit sits in the mailbox. The cause does not need to be online.
3. Collect. The cause's wallet finds the credit, and collects it in a private transaction. Its balance grows inside a new commitment.

A public donor sends a plain signed transfer, with no proof.

## Placements

| Donor | What an observer sees | Proofs |
|---|---|---|
| Public | the donor's account, the amount, the cause's address | none to donate, one to collect |
| Private | if sealed, a sealed message; if not, the amount and the cause's address, from the donor's blinded address; in both cases, the fee | one to donate, one to collect |

## What leaks

- From a public donor: who gave, how much, and to which address. The total given to that address can be summed by anyone.
- From a private donor who seals: that some private transaction sent a sealed message, and its fee. Sealing needs the cause's keys and factor; a private donor who has only the published address sends the credit in the clear, so the amount and the address show, under the donor's blinded address.
- Never: which account is behind the address, whether or when the credits were collected, and what the cause's balance is.

## Going further

- One address per campaign. The cause publishes a different blinded address for each campaign. All pay into the same account, and observers cannot link the public totals. A donor who gives privately needs the cause's keys and the factor to seal the gift, so that donor can tell that two campaigns are the same cause.
- One address per donor, for donors who want a private relationship.
- What does not work: automatic refunds, since a stored credit [is never returned](../privacy/limits.md#a-stored-message-is-never-returned). If a campaign fails, the cause has to send the money back itself.
