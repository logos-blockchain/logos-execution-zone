# Pending messages

A program cannot pay you. It can only offer, and wait for you to take it.

That sounds like a limitation and it is the direct consequence of privacy working. Advancing a private account requires a proof, and only you can produce one. So when a program or another person sends something to your private account, it cannot be written there. It is stored on chain, addressed to you, and waits.

That store is the mailbox.

## Using it

```bash
wallet pending list
wallet pending receive --position <n>
```

`list` shows the messages waiting for accounts this wallet owns. `receive` collects one, which means running its handler on your machine, proving it, and submitting the result as your own transaction.

The `--position` is the message's position in the commitment tree, and `list` is where you get it.

## What to expect

Collecting costs a proof, so it takes as long as any private transaction ([What it costs](../understand/what-lez-is.md#what-it-costs)).

A collection carries more than its own message. Any privacy-preserving send, including a `pending receive`, first claims up to four of your own pending native credits, largest first, in whatever private-action slots the transaction has left. So collecting one message can clear up to five. The wallet only does this when it is synced to within 64 blocks of the tip; further behind, it claims none and says so in its log. A `--dry-run` is the readable way to see what it would claim.

An uncollected message is not in your balance. This is the part that confuses people: `wallet account get` will not show money that has been sent to you but not collected, because it is not in your account yet. `wallet pending list` is where it is. If a balance looks wrong, check the mailbox before anything else.

The reverse surprise is also possible: a credit can leave your mailbox without you collecting it, because an unrelated private send swept it for you.

A stored message cannot bounce: if you never collect it, the sender does not get it back ([What you cannot do privately](../privacy/limits.md#a-stored-message-cannot-bounce)). That matters when you are the sender rather than the recipient.

## Why the sender cannot just write to you

Because then anyone could. The property that makes a private account private is that only its owner can produce a valid transition for it. If a program could advance your account without your proof, it could also drain it, and the privacy would be decorative.

So the asymmetry is deliberate: anyone can address you, nobody can act as you. [Private accounts, addresses and the mailbox](../build/private-accounts.md) has the mechanism, including how a sender addresses you without learning your account id.

## Public accounts do not have this

If the recipient is a public account, the sequencer can run its handler, so delivery happens inside the sender's transaction and nothing waits. The mailbox exists only because private recipients cannot be executed by anyone but themselves.

This is why a program written to pay people with async messages works for both: public recipients are paid immediately, private ones are paid when they collect, and the program is identical either way.
