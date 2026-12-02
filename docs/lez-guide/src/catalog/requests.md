# Payment requests

**Shows:** accept by answering (10)

## Goal

Bob asks Alice for money. Alice sees the request, decides, and pays with one action.

The design used to rest on a property that was also a hazard: a stored message ran with the owner's authority if the owner collected it with their spending key, so collecting was consent. That is gone. A claim now arrives with no grants at all, so a stored `Transfer` can never debit its recipient however it is collected. Consent is expressed the other way round: Alice answers the request with a transaction of her own, marking the one actor the payment needs.

## Actors

| Actor | Placement | Authorized by |
|---|---|---|
| Alice's balance | private | a grant Alice marks on her own transaction |
| Alice's `mandate` actor | private | holds the requests addressed to her, and pays them |
| Bob's `requester` actor | public or private | Bob |

## Messages

The request is no longer the payment. It is a record that someone asked:

```rust
enum Message {
    /// Bob -> Alice's mandate, async. Anyone may send one; it carries no authority.
    Ask { to: AccountId, amount: u128 },
    /// Alice -> her own mandate, as a transaction root. Pays a recorded ask.
    Pay { index: u32 },
}
```

Bob needs a program to send the `Ask` for him, because an async message comes from an actor:

```rust
/// The whole requester program: send the given bytes to the given actor, async.
fn handle_message(input: &ReceiveInput, (to, message): (Actor, Vec<u8>)) -> Response {
    assert!(input.is_authorized() && input.from.is_none(), "only the owner sends requests");
    Response::keep_state().send(AsyncMessage { to, message })
}
```

Alice's mandate records asks, and pays one only when she is the one asking it to:

```rust
fn handle_message(input: &ReceiveInput, message: Message) -> Response {
    match message {
        // Anyone may ask. Recording is all this does.
        Message::Ask { to, amount } => {
            let mut asks = Asks::from_bytes(&input.pre_state);
            asks.push(to, amount);
            Response::set_state(asks.to_bytes())
        }
        // Only Alice, and only as a root call: `from` is None at a root, and the
        // grant over her balance exists only because her transaction marked it.
        Message::Pay { index } => {
            assert!(input.is_authorized() && input.from.is_none(), "only the owner pays");
            let mut asks = Asks::from_bytes(&input.pre_state);
            let (to, amount) = asks.take(index);
            let payer = Actor::native_balance(input.receiver.account_id);
            Response::set_state(asks.to_bytes()).send(
                SyncMessage::new(payer, &native_token::Message::Transfer { to, amount })
                    .with_grants([payer]),
            )
        }
    }
}
```

## How it runs

![A payment request: private requester](../diagrams/requests-accept.svg)

1. **Request.** Bob's requester sends `Ask` to Alice's mandate as an async message. It is stored, then collected into her mandate's state. If Bob's requester is public, the ask is published in the clear, so the mandate's address needs its [recovery binding](../build/private-accounts.md#recovery-bindings) on chain first, or the ask fails with `UnboundAsyncDestination`. Nothing has happened to Alice's money, and nothing could have.
2. **Read.** Alice's wallet shows the recorded asks: "pay 10 to this account". The mandate does not record who asked.
3. **Decide.**

| Alice | Effect |
|---|---|
| ignores it | nothing, forever |
| sends `Pay` without marking her mandate | the handler refuses: `is_authorized()` is false |
| sends `Pay` marking the mandate but not her balance actor | attaching the grant fails with `UnheldGrant`, so the `Transfer` is never sent |
| sends `Pay` marking both the mandate and her balance | her balance is debited and a credit goes to Bob |

The ask is removed from the mandate's state when paid, so it cannot be paid twice.

## Why it works

Three facts line up. A `Transfer` needs a grant over the balance actor it debits. Only Alice's own transaction can mint that grant, by marking the actor. And her mandate can pass the grant on, because the root call handed it one.

So the authority to pay never exists until Alice makes it exist, and it reaches exactly one actor: her native balance. The mandate cannot touch her token holdings, her other programs or her other accounts, because she did not mark them.

With the wallet CLI that is one command, and the `:sign` marks are the consent. Both actors need one: the mandate because its own handler checks `is_authorized()`, and the balance because that is the grant it passes on. An unmarked actor gets `Authority::None` and no grant.

```bash
wallet program call --program <mandate> --to alice@<mandate>:sign \
  --actor alice@native_token:sign --message-hex <Pay{index}>
```

> **Improvement over plan/apply.** The request itself is unchanged: a stranger can still put a message in front of you without your involvement. What changed is that answering it is now an ordinary authorized call rather than a special property of collection, so the dangerous version of this design, where a wallet could pay a bill by attaching a key, no longer exists to get wrong.

## Public and private

| Requester | What an observer sees of the request |
|---|---|
| Public | who asked, the payer's address, the amount |
| Private | a sealed message |

The payment itself is a private transaction. If Bob is public, the credit to him crosses to the public side and is visible, with Alice hidden. If Bob is private, the ask carries only his address, so Alice's wallet needs more from him off chain: his keys and factor to seal the credit, or an address of his whose recovery binding is on chain, to send it in the clear.

![A payment request: public requester](../diagrams/requests-public-requester.svg)

A **public** payer can be asked this way now, which the old design could not manage: the ask is just a record, and the payer answers with a signed public transaction marking their own balance actor.

## Going further

- **Limits on chain.** Let the mandate accept an allowance: a sender and a maximum, set by Alice in an authorized call. It can then pay matching asks on a later root call without her reviewing each one, while still only ever spending through the grant her transaction supplies.
- **Requests for anything.** The same move works for any message an owner might want to approve: a swap offer, a vote delegation, a multisig proposal. Record the ask, authorize the answer.
- **What does not work: forcing payment.** Nobody can make Alice answer.
