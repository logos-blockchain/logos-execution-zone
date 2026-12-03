# Pending messages

Advancing a private account requires a proof, and only a holder of its keys can produce one. So when someone else's transaction sends a message to your private account, it cannot be written there. It is stored on chain, addressed to you, and waits in the mailbox.

## Using it

```bash
wallet pending list
wallet pending receive --position <n>
```

`list` shows the messages waiting for accounts this wallet owns. `receive` collects one, which means running its handler on your machine, proving it, and submitting the result as your own transaction.

The `--position` is the message's position in the commitment tree, and `list` is where you get it.

## What to expect

Collecting costs a proof, so it takes as long as any private transaction ([What it costs](../understand/what-lez-is.md#what-it-costs)).

A collection carries more than its own message. Any privacy-preserving send, including a `pending receive`, first claims up to four pending native credits addressed to the private accounts it signs for or to its fee payer, largest first, in whatever private-action slots the transaction has left. So collecting one message can clear up to five. The wallet only does this when it is synced to within 64 blocks of the tip; further behind, it claims none and says so in an info log line, `Pending credits are not claimed: the wallet is not synced to the head` (run with `RUST_LOG=info` to see it, or the `Claiming pending credits before the root` line when it does claim). When a private account pays the fee, a `--dry-run` reports how many it would claim and how much of them reaches the fee payer; with a public signer paying, it does not show the claims.

An uncollected message is not in your balance, so `wallet account get` does not show it; `wallet pending list` does. If a balance looks wrong, check the mailbox first.

A credit can also leave your mailbox without a `receive`, because a later private send that signed for that account, or that it paid for, swept it.

Nothing comes back from a stored message you never collect: the sender's transaction finished when it was stored, and there is no refund ([A stored message is never returned](../privacy/limits.md#a-stored-message-is-never-returned)). That matters when you are the sender rather than the recipient.

## Why the sender cannot write to you

Because writing to an account means executing against its current state, and a private account's state is known only to the holders of its keys. Updating it also spends the current version's nullifier, which only the nullifier secret key can derive. A sender has neither.

So the asymmetry is deliberate: anyone can address you, nobody can act as you. [Private accounts, addresses and the mailbox](../build/private-accounts.md) has the mechanism, including how a sender addresses you without learning your account id.

## Public accounts do not have this

If the recipient is a public account, the sequencer can run its handler, so delivery happens inside the sender's transaction and nothing waits. The mailbox exists only because private recipients cannot be executed by anyone but themselves.
