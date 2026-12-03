# The model in one page

An account is a nonce plus a map from program account ids to byte strings. Each entry in that map is the state of one actor: a pair of an account and a program. "Alice's token actor" means the token program's state on Alice's account.

A transaction delivers one [root](../build/messages.md#order-of-execution) message to one actor. The program's handler runs with that actor's state and the message, and returns a new state, a list of synchronous messages and a list of asynchronous messages.

A handler can only ever reason about itself. It sees its own state on one account and nothing else. To affect another actor it sends a message, and the receiver decides what to do with it.

A `SyncMessage` is delivered inside the same transaction, and if anything in it fails the whole transaction fails. An `AsyncMessage` to an actor the transaction can run (a public actor it declares, or one of the submitter's own private actors when the submitter asks for it) is also delivered at once. An `AsyncMessage` to another private address is stored on chain for its owner to collect later, in their own transaction, with their own proof.

Handlers of public actors run on the sequencer. Handlers of private actors run on the owner's machine inside a zero-knowledge proof, and the sequencer checks only the proof and the messages that crossed between the two sides.

A program is not told whether the accounts it was given are public or private, and the same bytecode runs either way, so privacy is a property of the transaction, not of the program. A program can only infer it from what it is given ([Public and private state](../build/actors.md#public-and-private-state)).

## Properties

Four properties follow, and they make the designs in [the catalog](../catalog/index.md) possible.

Public and private actors work together. Because a program can serve both kinds of account, a public actor and a private actor of the same program can exchange messages: a private balance pays a public pool in one transaction, and a public treasury pays a private member at a registered address through a stored message, without a separate shielded pool or a bridge between the two.

A program only reasons about itself, so you can audit a handler without reading the rest of the system.

A message can wait. An `AsyncMessage` addressed to a stranger's private account sits on chain like a letter until its owner collects it, so a public program can pay a private person who is offline.

A private actor cannot lie. When a private actor sends a message, the proof covers the handler that produced it, so a public actor of the same program can trust that message as a true statement about state it cannot see.

## Where to go from here

[Build on LEZ](../build/quickstart.md) starts from an empty shell and ends with a program you wrote running on chain. [Accounts, actors and state](../build/actors.md) covers this page at full depth.
