"""Content of every sequence diagram in the LEZ guide.

Regenerate with `python3 docs/ci/render_sequences.py docs/lez-guide` from the repository root.
CI fails if the committed output no longer matches.

A diagram has actors (the columns) and one or more scenarios. A scenario lists the actors it
uses, which of them are private or public, and its messages (the rows), in order.

A message is a dict:
    from, to   actor ids; equal for a step one actor takes alone
    kind       public | private | call | async | store | sealed | local | exec | refused
    label      the text on the arrow, at most 34 characters
    what       what happens, one to three sentences
    sees       what an observer of the chain learns, or None when nothing reaches the chain
    phase      optional, starts a new phase heading
    src        optional, a repository path that backs the claim; CI checks it exists
    fx         optional, {actor: change} applied to tracked values

Backticks in `what` and `sees` render as code. Keep labels short: the detail panel carries
the explanation, and the chapter carries the argument.
"""

TOKENS = [
    {
        "id": "tokens-four-transfers",
        "title": "One token transfer, four placements",
        "subtitle": "Alice sends Bob 5. The handler is the same in all four; only the accounts differ.",
        "actors": {
            "alice": ("Alice's wallet", "her machine"),
            "aliceA": ("(Alice, token)", "her balance"),
            "seq": ("Sequencer", "runs code, checks proofs"),
            "mail": ("Mailbox", "stored messages"),
            "bobA": ("(Bob, token)", "his balance"),
            "bob": ("Bob's wallet", "his machine"),
        },
        "track": {"aliceA": {"start": 100}, "bobA": {"start": 0},
                  "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
    },
]


def _sign_and_run(bob_private):
    return [
        {"phase": "On Alice's machine", "from": "alice", "to": "alice", "kind": "local",
         "label": "sign Transfer{to: Bob, 5}",
         "what": "The wallet builds the message for Alice's balance actor and signs it with her key.",
         "sees": None},
        {"phase": "One transaction", "from": "alice", "to": "seq", "kind": "public",
         "label": "signed transaction",
         "what": "The signed transaction carries the message and Alice's nonce.",
         "sees": "Alice's account, the message, the amount, and the address it is for."
         if bob_private else "Everything: Alice, the amount, and Bob."},
        {"from": "seq", "to": "aliceA", "kind": "call", "label": "Transfer{to: Bob, 5}",
         "fx": {"aliceA": -5},
         "what": "The sequencer runs the token's handler for Alice's actor. `is_authorized()` holds "
                 "because her signature covers this actor. The handler debits 100 to 95 and never "
                 "touches Bob's balance.",
         "sees": "Alice's balance going from 100 to 95.",
         "src": "lee/state_machine/core/src/program/mod.rs"},
    ]


def _bob_collects(sealed):
    return [
        {"phase": "Bob, whenever he chooses", "from": "bob", "to": "bob", "kind": "local",
         "label": "wallet pending list",
         "what": ("Bob's wallet scans publications and decrypts the sealed note."
                  if sealed else
                  "Bob's wallet scans publications and reads the recovery note, which tells it "
                  "this address is his.")
                 + " Until he collects, `wallet account get` shows 0: the credit is in the "
                   "mailbox, not in his account.",
         "sees": None},
        {"from": "bob", "to": "bob", "kind": "local", "label": "run Credit(5), prove",
         "what": "The Credit handler runs on Bob's machine with `from` set to Alice's actor, and "
                 "the wallet proves it, which takes minutes. Collection is "
                 "voluntary: a message never collected has no effect, and it does not bounce back.",
         "sees": None},
        {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
         "what": "The collection is Bob's own transaction. Its root is the stored message.",
         "sees": "A proof, a nullifier for the message, a new commitment and an encrypted note. "
                 "Not which account collected."},
        {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the message",
         "fx": {"mail": -5},
         "what": "The sequencer verifies the proof and records the message's nullifier, so it "
                 "cannot be collected twice.",
         "sees": "A nullifier paired with a dummy commitment, which looks like any account update "
                 "and cannot be linked to the publication it spends.",
         "src": "lee/privacy_preserving_circuit/src/output.rs"},
        {"from": "seq", "to": "bobA", "kind": "private", "label": "new commitment",
         "fx": {"bobA": 5},
         "what": "Bob's account advances to 5: the old version's nullifier and the new version's "
                 "commitment, with a note encrypted to his viewing key.",
         "sees": "A nullifier and a commitment, neither linkable to Bob. Nothing about the amount."},
    ]


TOKENS[0]["scenarios"] = [
    {"name": "Public to public", "actors": ["alice", "aliceA", "seq", "bobA", "bob"],
     "public": ["aliceA", "bobA"], "rows": [
        *_sign_and_run(False),
        {"from": "aliceA", "to": "bobA", "kind": "async", "label": "Credit(5)",
         "what": "The handler tells the recipient with an AsyncMessage. Bob's actor is public and "
                 "the transaction declares it, so the sequencer runs its handler and delivers the "
                 "message inside the same transaction. `from_own_program()` is the only check: a credit is accepted "
                 "because the token itself sent it.",
         "sees": "A credit of 5 from Alice's actor to Bob's.",
         "src": "lee/state_machine/core/src/program/mod.rs"},
        {"from": "bobA", "to": "bobA", "kind": "exec", "label": "balance 0 → 5", "fx": {"bobA": 5},
         "what": "An empty state reads as zero, so the first credit creates Bob's balance. "
                 "No setup was needed.",
         "sees": "Bob's balance going from 0 to 5."},
        {"phase": "Afterwards", "from": "bob", "to": "bob", "kind": "local",
         "label": "wallet account get → 5",
         "what": "Bob reads his balance. There is nothing to collect.", "sees": None},
    ]},
    {"name": "Public to private", "actors": ["alice", "aliceA", "seq", "mail", "bobA", "bob"],
     "public": ["aliceA"], "private": ["bobA"], "rows": [
        *_sign_and_run(True),
        {"from": "aliceA", "to": "mail", "kind": "store", "label": "Credit(5), stored",
         "fx": {"mail": 5},
         "what": "Same handler, same AsyncMessage. Bob's actor is private, so nobody but Bob can "
                 "run its handler, and the message becomes a clear publication in the mailbox. It "
                 "needs a recovery binding for Bob's address, already on chain or published by "
                 "the same transaction; without one the transaction fails with "
                 "`UnboundAsyncDestination`.",
         "sees": "The sender, the amount, and the destination address. A blinded address hides "
                 "Bob's account id.",
         "src": "lee/state_machine/core/src/recovery.rs"},
        *_bob_collects(False),
    ]},
    {"name": "Private to public", "actors": ["alice", "aliceA", "seq", "bobA", "bob"],
     "private": ["aliceA"], "public": ["bobA"], "rows": [
        {"phase": "On Alice's machine", "from": "alice", "to": "alice", "kind": "local",
         "label": "run Transfer, prove",
         "what": "The token handler runs on Alice's machine. Her authorization key authorizes her "
                 "actor, and the wallet proves the execution. The debit and the outgoing Credit "
                 "are both inside the proof.",
         "sees": None},
        {"phase": "One transaction", "from": "alice", "to": "seq", "kind": "private",
         "label": "private transaction",
         "what": "There is no signature from Alice's account: the proof stands in for it.",
         "sees": "A proof, a nullifier, a commitment, an encrypted note, and the public credit "
                 "to Bob. Not Alice."},
        {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
         "what": "The sequencer never sees Alice's balance. It checks that the proof is valid for "
                 "the token program.",
         "sees": None},
        {"from": "seq", "to": "aliceA", "kind": "private", "label": "nullifier + commitment",
         "fx": {"aliceA": -5},
         "what": "Alice's old version is spent and her new one, at 95, is committed.",
         "sees": "A nullifier and a commitment, unlinkable to Alice's earlier versions."},
        {"from": "aliceA", "to": "bobA", "kind": "async", "label": "Credit(5)",
         "what": "The Credit was emitted inside the proof. Bob's actor is public and declared, so "
                 "the sequencer runs its handler in this transaction. The reference wallet presents "
                 "Alice's actor under a fresh blinded address, so Bob sees a one-time pseudonym.",
         "src": "lez/wallet/src/account_manager.rs",
         "sees": "A credit of 5 to Bob. The sender is hidden or a pseudonym."},
        {"from": "bobA", "to": "bobA", "kind": "exec", "label": "balance 0 → 5", "fx": {"bobA": 5},
         "what": "Bob's handler adds the credit. Nothing waits.",
         "sees": "Bob's balance going from 0 to 5."},
    ]},
    {"name": "Private to private", "actors": ["alice", "aliceA", "seq", "mail", "bobA", "bob"],
     "private": ["aliceA", "bobA"], "rows": [
        {"phase": "On Alice's machine", "from": "alice", "to": "alice", "kind": "local",
         "label": "run Transfer, seal Credit, prove",
         "what": "The handler runs on Alice's machine. The Credit for Bob is sealed to him, which "
                 "needs his public keys (`seal_message`). The wallet proves the whole execution.",
         "sees": None, "src": "lee/state_machine/core/src/sealing.rs"},
        {"phase": "One transaction", "from": "alice", "to": "seq", "kind": "private",
         "label": "private transaction",
         "what": "One proof covers the debit and the sealed message.",
         "sees": "A proof, a nullifier, commitments and encrypted notes. The fee reserve's amount is the only readable value."},
        {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
         "what": "The sequencer checks the proof against the token program.", "sees": None},
        {"from": "seq", "to": "aliceA", "kind": "private", "label": "nullifier + commitment",
         "fx": {"aliceA": -5},
         "what": "Alice's balance moves to 95 as a new commitment.",
         "sees": "A nullifier and a commitment."},
        {"from": "aliceA", "to": "mail", "kind": "sealed", "label": "sealed Credit",
         "fx": {"mail": 5},
         "what": "The message is stored as a sealed publication: a commitment and a note only Bob "
                 "can decrypt. It needs no recovery binding, because its own note tells Bob which "
                 "address it was for.",
         "sees": "A commitment and an encrypted note. Not the sender, the recipient or the amount."},
        *_bob_collects(True),
    ]},
]


# Donations, payment requests, credentials

SEQ = ("Sequencer", "runs code, checks proofs")
MAIL = ("Mailbox", "stored messages")

NATIVE = "lee/state_machine/core/src/native_token.rs"
RECOVERY = "lee/state_machine/core/src/recovery.rs"
SEALING = "lee/state_machine/core/src/sealing.rs"
EXECUTION = "lee/state_machine/core/src/execution_state.rs"
PROGRAM = "lee/state_machine/core/src/program/mod.rs"
PENDING = "lez/wallet/src/cli/pending.rs"


# Donations

def _cause_collects(sealed):
    return [
        {"phase": "The cause, whenever it chooses", "from": "cause", "to": "cause",
         "kind": "local", "label": "wallet pending list",
         "what": ("The cause's wallet scans publications and decrypts the sealed note."
                  if sealed else
                  "The cause's wallet scans publications and reads the recovery note, which "
                  "tells it the address is its own.")
                 + " The credit waited in the mailbox; the cause did not need to be online.",
         "sees": None, "src": PENDING},
        {"from": "cause", "to": "cause", "kind": "local", "label": "run Credit(10), prove",
         "what": "The Credit handler runs on the cause's machine with `from` set to the donor's "
                 "balance actor, and accepts it because `from_own_program()` holds. The wallet "
                 "proves the run.",
         "sees": None, "src": NATIVE},
        {"from": "cause", "to": "seq", "kind": "private", "label": "private transaction",
         "what": "The collection is the cause's own transaction, with the stored credit as its "
                 "root. Only its fee reserve's amount is readable.",
         "sees": "A proof, a nullifier, a commitment and an encrypted note. Not which credit "
                 "was collected."},
        {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the credit",
         "fx": {"mail": -10},
         "what": "The sequencer verifies the proof and records the message's nullifier, so the "
                 "credit cannot be collected twice.",
         "sees": "A nullifier, unlinkable to the publication it spends."},
        {"from": "seq", "to": "causeA", "kind": "private", "label": "new commitment",
         "fx": {"causeA": 10},
         "what": "The cause's balance grows inside a new commitment. Every donation lands in "
                 "this same account.",
         "sees": "A commitment. Nothing about the cause or its balance."},
    ]


DONATIONS = [
    {
        "id": "donations-mailbox",
        "title": "A donation to a private cause",
        "subtitle": "The credit waits on chain until the cause collects it.",
        "actors": {
            "donor": ("Donor's wallet", "their machine"),
            "donorA": ("(donor, native)", "their balance"),
            "seq": SEQ,
            "mail": MAIL,
            "causeA": ("(cause, native)", "its balance"),
            "cause": ("Cause's wallet", "their machine"),
        },
        "track": {"donorA": {"start": 100}, "causeA": {"start": 0},
                  "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
        "scenarios": [
            {"name": "Public donor", "actors": ["donor", "donorA", "seq", "mail", "causeA", "cause"],
             "public": ["donorA"], "private": ["causeA"], "rows": [
                {"phase": "Once, before any donation", "from": "cause", "to": "seq",
                 "kind": "private", "label": "register address",
                 "what": "The cause publishes a blinded address of its private account and "
                         "registers it once: a private transaction that publishes a recovery "
                         "binding, a note encrypted to the cause's viewing key.",
                 "sees": "That an address was registered, and by which transaction.",
                 "src": RECOVERY},
                {"phase": "Donate", "from": "donor", "to": "donor", "kind": "local",
                 "label": "sign Transfer{to: cause, 10}",
                 "what": "The wallet builds `Transfer { to: cause_address, amount: 10 }` for the "
                         "donor's own balance actor and signs it.",
                 "sees": None},
                {"from": "donor", "to": "seq", "kind": "public", "label": "signed transaction",
                 "what": "A plain signed transfer. No proof is needed to donate.",
                 "sees": "The donor's account, the amount, and the cause's address."},
                {"from": "seq", "to": "donorA", "kind": "call", "label": "Transfer{to: cause, 10}",
                 "fx": {"donorA": -10},
                 "what": "The sequencer runs the native token's handler for the donor's actor. "
                         "`is_authorized()` holds because the signature covers it, and the "
                         "handler debits 10.",
                 "sees": "The donor's balance going from 100 to 90.", "src": NATIVE},
                {"from": "donorA", "to": "mail", "kind": "store", "label": "Credit(10), stored",
                 "fx": {"mail": 10},
                 "what": "The handler sends `Credit` as an async message. The address is not a "
                         "declared public actor, so the credit becomes a clear publication. The "
                         "cause's recovery binding supplies the note that lets it recognise the "
                         "credit; without one the transaction fails with "
                         "`UnboundAsyncDestination`.",
                 "sees": "Who gave, how much, and to which address. Anyone can sum the total "
                         "given to that address.",
                 "src": RECOVERY},
                *_cause_collects(False),
            ]},
            {"name": "Private donor", "actors": ["donor", "donorA", "seq", "mail", "causeA", "cause"],
             "private": ["donorA", "causeA"], "rows": [
                {"phase": "Donate", "from": "donor", "to": "donor", "kind": "local",
                 "label": "run Transfer, seal Credit, prove",
                 "what": "The native token handler runs on the donor's machine. The Credit is "
                         "sealed to the cause, which needs the cause's public keys and the "
                         "address factor (`seal_message`). So a private donor can tell that two "
                         "campaign addresses belong to one cause.",
                 "sees": None, "src": SEALING},
                {"from": "donor", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "One proof covers the debit and the sealed message.",
                 "sees": "A proof, nullifiers, commitments, encrypted notes and a sealed message. "
                         "The fee reserve's amount is the only readable value."},
                {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
                 "what": "The sequencer checks the proof against the native token program. It "
                         "never sees the donor's balance.",
                 "sees": None},
                {"from": "seq", "to": "donorA", "kind": "private", "label": "nullifier + commitment",
                 "fx": {"donorA": -10},
                 "what": "The donor's old version is spent and the new one, at 90, is committed.",
                 "sees": "A nullifier and a commitment, unlinkable to the donor."},
                {"from": "donorA", "to": "mail", "kind": "sealed", "label": "sealed Credit",
                 "fx": {"mail": 10},
                 "what": "The credit is stored as a sealed publication: a commitment and a note "
                         "only the cause can decrypt. It needs no recovery binding, because its "
                         "own note tells the cause which address it was for.",
                 "sees": "That some private transaction sent a sealed message. Not the donor, "
                         "the amount or the cause."},
                *_cause_collects(True),
            ]},
        ],
    },
]


# Payment requests

REQ_ACTORS = {
    "bob": ("Bob's wallet", "his machine"),
    "bobR": ("(Bob, requester)", "sends his asks"),
    "bobA": ("(Bob, native)", "his balance"),
    "seq": SEQ,
    "mail": MAIL,
    "mandate": ("(Alice, mandate)", "asks addressed to her"),
    "aliceA": ("(Alice, native)", "her balance"),
    "alice": ("Alice's wallet", "her machine"),
}

REQ_TRACK = {"aliceA": {"start": 100},
             "mandate": {"start": 0, "fmt": "{} asks", "zero": "no asks"},
             "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}}


def _alice_collects_ask(sealed):
    return [
        {"phase": "Alice collects the ask", "from": "alice", "to": "alice", "kind": "local",
         "label": "run Ask, prove",
         "what": ("Alice's wallet decrypts the sealed note" if sealed else
                  "Alice's wallet reads the recovery note")
                 + " and runs her mandate's `Ask` arm, which only records the ask. The claim "
                   "arrives with no grants, so nothing could have touched her money.",
         "sees": None, "src": EXECUTION},
        {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
         "what": "The collection is Alice's own transaction, with the stored ask as its root.",
         "sees": "A proof, a nullifier, a commitment and an encrypted note."},
        {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the ask",
         "fx": {"mail": -1},
         "what": "The message's nullifier is recorded, so it cannot be collected twice.",
         "sees": "A nullifier, unlinkable to the publication it spends."},
        {"from": "seq", "to": "mandate", "kind": "private", "label": "new commitment",
         "fx": {"mandate": 1},
         "what": "The mandate's state now holds the ask: pay 10 to Bob's account.",
         "sees": "A commitment."},
        {"phase": "Alice reads and decides", "from": "alice", "to": "alice", "kind": "local",
         "label": "list asks: pay Bob 10",
         "what": "Alice's wallet shows the recorded asks. If she ignores this one, nothing "
                 "happens, forever.",
         "sees": None},
        {"from": "alice", "to": "alice", "kind": "local", "label": "run Pay{index: 0}, prove",
         "what": "Alice marks both her mandate and her balance actor (`:sign` in the wallet "
                 "CLI). The marks are her consent. The wallet runs the handlers and proves them.",
         "sees": None},
    ]


def _alice_pays(credit_rows, sees):
    return [
        {"phase": "One transaction", "from": "alice", "to": "seq", "kind": "private",
         "label": "private transaction",
         "what": "The root is `Pay` to her mandate, a private actor, so the root is not "
                 "published.",
         "sees": sees},
        {"from": "mandate", "to": "aliceA", "kind": "call", "label": "Transfer{to: Bob, 10}+grant",
         "fx": {"mandate": -1},
         "what": "The mandate checks `is_authorized()` and that `from` is None, removes the ask "
                 "so it cannot be paid twice, and sends a SyncMessage `with_grants([payer])`. It "
                 "holds that grant only because the root call marked her balance. This ran on "
                 "Alice's machine, inside the proof.",
         "sees": "Nothing: messages between private actors are not published.", "src": EXECUTION},
        {"from": "seq", "to": "aliceA", "kind": "private", "label": "nullifier + commitment",
         "fx": {"aliceA": -10},
         "what": "The debit's `is_authorized()` check holds through the passed grant. Alice's "
                 "account is recommitted with the ask removed and her balance at 90.",
         "sees": "A nullifier and a commitment, unlinkable to Alice.", "src": NATIVE},
        *credit_rows,
    ]


def _requests_refused():
    return [
        {"phase": "Alice does not pay", "from": "alice", "to": "alice", "kind": "local",
         "label": "ignore the ask",
         "what": "Nothing happens, forever. The ask stays in her mandate's state, and nobody "
                 "can make her answer it.",
         "sees": None},
        {"from": "alice", "to": "mandate", "kind": "refused", "label": "Pay, mandate unmarked",
         "what": "The mandate's handler refuses: `is_authorized()` is false. The handler panics, "
                 "so no proof can be made and nothing is submitted.",
         "sees": None},
        {"from": "mandate", "to": "aliceA", "kind": "refused", "label": "Transfer, balance unmarked",
         "what": "The mandate is marked, so its handler runs, but it attaches a grant over her "
                 "balance that it does not hold. Attaching it fails with `UnheldGrant` on Alice's "
                 "machine, so the `Transfer` is never sent, no proof is made and nothing is "
                 "submitted.",
         "sees": None, "src": "lee/state_machine/core/src/execution_state/tests.rs"},
    ]


REQUESTS = [
    {
        "id": "requests-accept",
        "title": "A payment request: private requester",
        "subtitle": "The ask is a record. Alice pays only by answering it with her own marks.",
        "actors": REQ_ACTORS,
        "track": REQ_TRACK,
        "scenarios": [
            {"name": "Alice pays",
             "actors": ["bob", "bobR", "seq", "mail", "mandate", "aliceA", "alice"],
             "private": ["bobR", "mandate", "aliceA"], "rows": [
                {"phase": "Bob asks", "from": "bob", "to": "bob", "kind": "local",
                 "label": "run requester, seal Ask, prove",
                 "what": "Bob's requester checks that he marked it and sent it as a root, then "
                         "sends `Ask { to: Bob, amount: 10 }` to Alice's mandate as an async "
                         "message. The mandate is someone else's private actor, so the ask is "
                         "sealed to Alice, which needs her public keys.",
                 "sees": None, "src": SEALING},
                {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "One proof covers the requester run and the sealed ask.",
                 "sees": "A proof, padded private actions and a sealed message."},
                {"from": "bobR", "to": "mail", "kind": "sealed", "label": "sealed Ask{to: Bob, 10}",
                 "fx": {"mail": 1},
                 "what": "The ask is stored as a sealed publication that only Alice can read. "
                         "Nothing has happened to her money.",
                 "sees": "A commitment and an encrypted note. Not who asked, whom, or for how "
                         "much."},
                *_alice_collects_ask(True),
                *_alice_pays([
                    {"from": "aliceA", "to": "mail", "kind": "sealed", "label": "sealed Credit(10)",
                     "fx": {"mail": 1},
                     "what": "The native token sends `Credit` to Bob's balance as an async "
                             "message. His account is private, so it is sealed to him. The ask "
                             "names only his address, so Alice's wallet must get his keys, and "
                             "the factor if the address is blinded, from him off chain. It waits "
                             "until he collects it.",
                     "src": SEALING,
                     "sees": "A commitment and an encrypted note."},
                ], "A proof, nullifiers, commitments, encrypted notes and a sealed message. "
                   "The fee reserve's amount is the only readable value."),
            ]},
            {"name": "Alice declines or marks too little",
             "actors": ["mandate", "aliceA", "alice"],
             "private": ["mandate", "aliceA"], "rows": _requests_refused()},
        ],
    },
    {
        "id": "requests-public-requester",
        "title": "A payment request: public requester",
        "subtitle": "The request is readable by everyone. The payer stays hidden.",
        "actors": REQ_ACTORS,
        "track": {**REQ_TRACK, "bobA": {"start": 0}},
        "scenarios": [
            {"name": "Public requester",
             "actors": ["bob", "bobR", "bobA", "seq", "mail", "mandate", "aliceA", "alice"],
             "public": ["bobR", "bobA"], "private": ["mandate", "aliceA"], "rows": [
                {"phase": "Bob asks", "from": "bob", "to": "bob", "kind": "local",
                 "label": "sign (mandate, Ask{to: Bob, 10})",
                 "what": "Bob's wallet builds a root call to his requester, marked with his "
                         "signature, carrying the destination and the encoded ask.",
                 "sees": None},
                {"from": "bob", "to": "seq", "kind": "public", "label": "signed transaction",
                 "what": "A plain signed public transaction.",
                 "sees": "Bob's account and the whole request."},
                {"from": "seq", "to": "bobR", "kind": "call", "label": "(to, Ask{to: Bob, 10})",
                 "what": "The requester checks `is_authorized()` and that `from` is None, then "
                         "sends the bytes to Alice's mandate as an async message.",
                 "sees": "Bob's requester running."},
                {"from": "bobR", "to": "mail", "kind": "store", "label": "Ask{to: Bob, 10}, stored",
                 "fx": {"mail": 1},
                 "what": "The mandate is not a declared public actor, so the ask becomes a clear "
                         "publication. A public sender needs a recovery binding for Alice's "
                         "address, or it fails with `UnboundAsyncDestination`.",
                 "sees": "Who asked, the payer's address, and the amount.", "src": RECOVERY},
                *_alice_collects_ask(False),
                *_alice_pays([
                    {"from": "aliceA", "to": "bobA", "kind": "async", "label": "Credit(10)",
                     "what": "The native token sends `Credit` to Bob's balance. His actor is "
                             "public and declared, so the sequencer runs its handler in this "
                             "transaction. The credit crosses to the public side.",
                     "sees": "A credit of 10 to Bob. The sender is hidden or a pseudonym.",
                     "src": NATIVE},
                    {"from": "bobA", "to": "bobA", "kind": "exec", "label": "balance 0 → 10",
                     "fx": {"bobA": 10},
                     "what": "Bob's handler accepts the credit because it came from the native "
                             "token program. Nothing waits.",
                     "sees": "Bob's balance going from 0 to 10."},
                ], "A proof, a nullifier, a commitment, an encrypted note, and the public "
                   "credit to Bob. Not Alice."),
            ]},
        ],
    },
]


# Credentials

def _issue_head(holder_address):
    return [
        {"phase": "Issue", "from": "issuer", "to": "issuer", "kind": "local",
         "label": "sign Issue{to: " + holder_address + "}",
         "what": "The issuer's wallet builds `Issue` for the issuer's badges actor, as a root "
                 "call, and signs it.",
         "sees": None},
        {"from": "issuer", "to": "seq", "kind": "public", "label": "signed transaction",
         "what": "A plain signed public transaction.",
         "sees": "The issuer's account and the destination of the badge."},
        {"from": "seq", "to": "issuerA", "kind": "call", "label": "Issue{to}",
         "what": "The handler checks `is_authorized()` and that `from` is None: only the issuer "
                 "issues. It sends `Badge` to the holder's badges actor as an async message.",
         "sees": "The issuer's actor issuing a badge."},
    ]


CREDENTIALS = [
    {
        "id": "credentials-public-holder",
        "title": "Showing a badge: public holder",
        "subtitle": "The same program. The venue learns who is showing the badge.",
        "actors": {
            "issuer": ("Issuer's wallet", "their machine"),
            "issuerA": ("(issuer, badges)", "issues badges"),
            "seq": SEQ,
            "venue": ("Venue", "public, any program"),
            "badge": ("(Hal, badges)", "his badge"),
            "hal": ("Hal's wallet", "his machine"),
        },
        "scenarios": [
            {"name": "Public holder",
             "actors": ["issuer", "issuerA", "seq", "venue", "badge", "hal"],
             "public": ["issuerA", "venue", "badge"], "rows": [
                *_issue_head("Hal"),
                {"from": "issuerA", "to": "badge", "kind": "async", "label": "Badge",
                 "what": "Hal's badge actor is public and declared by the transaction, so the "
                         "message is delivered in this transaction.",
                 "sees": "A badge from the issuer delivered to Hal."},
                {"from": "badge", "to": "badge", "kind": "exec", "label": "store issuer X",
                 "what": "The `Badge` arm accepts the message only from the badges program "
                         "(`from_own_program()`) and writes the issuer's id once.",
                 "sees": "Hal's badge state naming issuer X.", "src": PROGRAM},
                {"phase": "Show", "from": "hal", "to": "hal", "kind": "local",
                 "label": "sign Show{venue}",
                 "what": "Hal's wallet builds `Show` for his badge actor, as a root call, and "
                         "signs it.",
                 "sees": None},
                {"from": "hal", "to": "seq", "kind": "public", "label": "signed transaction",
                 "what": "A plain signed public transaction.",
                 "sees": "Hal's account and the venue."},
                {"from": "seq", "to": "badge", "kind": "call", "label": "Show{venue}",
                 "what": "The `Show` arm checks that Hal marked it and sent it as a root, reads "
                         "the issuer from its state, and sends `Attested` to the venue as a "
                         "SyncMessage.",
                 "sees": "Hal's badge being shown."},
                {"from": "badge", "to": "venue", "kind": "call", "label": "Attested{issuer: X}",
                 "what": "The venue's handler runs in the same transaction.",
                 "sees": "An attestation from Hal's badge naming issuer X."},
                {"from": "venue", "to": "venue", "kind": "exec", "label": "admit Hal",
                 "what": "The venue checks that the sender's program is the badges program and "
                         "that it trusts issuer X. It checks no signature and no membership "
                         "proof.",
                 "sees": "The venue admitting Hal."},
            ]},
        ],
    },
    {
        "id": "credentials-show",
        "title": "Showing a badge: private holder",
        "subtitle": "The venue learns that a real badge was shown, not whose.",
        "actors": {
            "issuer": ("Issuer's wallet", "their machine"),
            "issuerA": ("(issuer, badges)", "issues badges"),
            "seq": SEQ,
            "venue": ("Venue", "public, any program"),
            "mail": MAIL,
            "badge": ("(holder, badges)", "the badge"),
            "holder": ("Holder's wallet", "their machine"),
        },
        "scenarios": [
            {"name": "Private holder",
             "actors": ["issuer", "issuerA", "seq", "venue", "mail", "badge", "holder"],
             "public": ["issuerA", "venue"], "private": ["badge"], "rows": [
                *_issue_head("address"),
                {"from": "issuerA", "to": "mail", "kind": "store", "label": "Badge, stored",
                 "what": "The holder's address is not a declared public actor, so `Badge` "
                         "becomes a clear publication. A public sender needs a recovery binding "
                         "for the address, or it fails with `UnboundAsyncDestination`.",
                 "sees": "That the issuer gave a badge to an address.", "src": RECOVERY},
                {"phase": "Collect", "from": "holder", "to": "holder", "kind": "local",
                 "label": "run Badge, prove",
                 "what": "The holder's wallet finds the publication and runs the `Badge` arm with "
                         "`from` set to the issuer's actor. It accepts `Badge` only from the "
                         "badges program and writes the issuer's id once.",
                 "sees": None, "src": PROGRAM},
                {"from": "holder", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "The collection is the holder's own transaction, with the stored badge "
                         "as its root.",
                 "sees": "A proof, a nullifier, a commitment and an encrypted note."},
                {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the Badge",
                 "what": "The message's nullifier is recorded, so it cannot be collected twice.",
                 "sees": "A nullifier, unlinkable to the publication it spends."},
                {"from": "seq", "to": "badge", "kind": "private", "label": "new commitment",
                 "what": "The badge's state now names the issuer.",
                 "sees": "A commitment. Not that the holder has a badge."},
                {"phase": "Show", "from": "holder", "to": "holder", "kind": "local",
                 "label": "run Show{venue}, prove",
                 "what": "The `Show` arm checks that the holder marked it and sent it as a root, "
                         "reads the issuer from its state, and sends `Attested` to the venue as a "
                         "SyncMessage. The badge presents a fresh blinded address as the sender.",
                 "sees": None},
                {"from": "holder", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "The root goes to a private actor, so it is not published. The message "
                         "to the venue crosses to the public side and is published in full.",
                 "sees": "A proof, padded private actions, and the message to the venue."},
                {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
                 "what": "The sequencer checks the proof against the badges program.",
                 "sees": None},
                {"from": "badge", "to": "venue", "kind": "call", "label": "Attested{issuer: X}",
                 "what": "The sequencer runs the venue's handler. A blinded address keeps the "
                         "sender's program, so the venue sees the badges program speaking from a "
                         "one-time address.",
                 "sees": "A badge from issuer X, shown to this venue at this time. Not which "
                         "badge, or who.",
                 "src": EXECUTION},
                {"from": "venue", "to": "venue", "kind": "exec", "label": "venue admits",
                 "what": "The venue checks that the sender's program is the badges program and "
                         "that it trusts issuer X. It checks which program spoke, not who.",
                 "sees": "The venue admitting an unnamed holder."},
            ]},
        ],
    },
]


# Multisig

PROGRAM_MOD = "lee/state_machine/core/src/program/mod.rs"
GROUP = "lee/key_protocol/src/key_management/group_key_holder.rs"
PUBLISH = "lee/state_machine/src/validated_state_diff/mod.rs"


def _actors(members, hidden_vault):
    actors = {}
    for key, name, pronoun in members:
        actors[key] = (f"{name}'s wallet", f"{pronoun} machine")
        actors[key + "S"] = (f"({name}, multisig)", f"{pronoun} seat")
    actors["seq"] = ("Sequencer", "runs code, checks proofs")
    if hidden_vault:
        actors["mail"] = ("Mailbox", "stored messages")
    actors["vault"] = ("(vault, multisig)", "threshold 2, seat list")
    actors["vaultN"] = ("(vault, native)", "the funds, same account")
    if hidden_vault:
        actors["op"] = ("A member's wallet", "holds the group secret")
    else:
        actors["daveN"] = ("(Dave, native)", "his balance")
    return actors


def _track(hidden_vault):
    track = {"vaultN": {"start": 500}}
    if hidden_vault:
        track["mail"] = {"start": 0, "fmt": "{} waiting", "zero": "empty"}
    else:
        track["daveN"] = {"start": 0}
    return track


def _public_approval(w, name, her, sees_tx):
    """A public member signs and their seat runs on the sequencer."""
    return [
        {"phase": f"{name} approves", "from": w, "to": w, "kind": "local",
         "label": "sign Approve{to: Dave, 100}",
         "what": f"{name}'s wallet builds a root call to {her} seat, marks the seat as signer, "
                 f"and signs with {her} key. There is no propose step: the payment exists once "
                 "one member has approved it.",
         "sees": None},
        {"from": w, "to": "seq", "kind": "public", "label": "signed transaction",
         "what": f"The signed transaction carries the Approve message for {her} seat.",
         "sees": sees_tx},
        {"from": "seq", "to": w + "S", "kind": "call", "label": "Approve{vault, Dave, 100}",
         "what": f"The sequencer runs the seat's handler. `is_authorized()` holds because {her} "
                 "signature marked the seat, and `from` is `None` because the transaction "
                 f"submitted the message, so nobody but {name} can use this seat. The seat "
                 "keeps its state.",
         "sees": f"{name}'s seat approving 100 to Dave.",
         "src": PROGRAM_MOD},
    ]


def _delivered(seat, who, count, sees):
    """An Approved AsyncMessage delivered to the public vault and counted."""
    rows = [
        {"from": seat, "to": "vault", "kind": "async", "label": "Approved{to: Dave, 100}",
         "what": "The seat sends an AsyncMessage to the vault actor. The vault is public and the "
                 "transaction declares it, so the sequencer runs its handler in the same "
                 "transaction. The vault checks "
                 f"`from_own_program()` and that `from`, {who}, is in its seat list.",
         "sees": sees, "src": PROGRAM_MOD},
    ]
    if count == 1:
        rows.append(
            {"from": "vault", "to": "vault", "kind": "exec", "label": "1 of 2 approvals",
             "what": "The vault adds the seat to the approval set for (Dave, 100). One is below "
                     "the threshold of 2, so it stores the set and stops.",
             "sees": "The pending payment and its 1 of 2 approvals."})
    else:
        rows.append(
            {"from": "vault", "to": "vault", "kind": "exec", "label": "2 of 2: threshold met",
             "what": "This is the second approval. The vault removes the pending entry and pays "
                     "from its own balance in the same transaction.",
             "sees": "The threshold being met."})
    return rows


def _public_payout():
    return [
        {"from": "vault", "to": "vaultN", "kind": "call", "label": "Transfer{Dave, 100} + seed",
         "fx": {"vaultN": -100},
         "what": "The vault sends `custody_transfer`: a SyncMessage to its own native balance "
                 "actor with its PDA seed attached. The engine checks that the seed with the "
                 "multisig program's id derives the vault's account and grants that one message, "
                 "so the native debit is authorized. The vault has no key: its code is the only "
                 "way to move the funds.",
         "sees": "The vault's balance going from 500 to 400.",
         "src": NATIVE},
        {"from": "vaultN", "to": "daveN", "kind": "async", "label": "Credit(100)",
         "fx": {"daveN": 100},
         "what": "The native Transfer sends the credit as an AsyncMessage. Dave's actor is public, "
                 "so it is delivered in this transaction, and his handler accepts it because "
                 "`from_own_program()` holds.",
         "sees": "Dave's balance going from 0 to 100."},
    ]


def _multisig_collect(seat_name, count, blinded=False):
    """A member who holds the group secret collects one stored approval for the hidden vault."""
    first = count == 1
    rows = [
        {"phase": f"A member collects {seat_name}'s approval", "from": "op", "to": "op",
         "kind": "local", "label": "derive vault keys, scan" if first else "wallet pending list",
         "what": ("The member's wallet derives the vault's keys from the Group Master Secret, for "
                  "the multisig program and the vault's seed. Every member derives the same "
                  "keys, so any of them can find the vault's messages."
                  if first else
                  "The wallet finds the second approval waiting for the vault."),
         "sees": None, "src": GROUP if first else None},
        {"from": "op", "to": "op", "kind": "local",
         "label": "run Approved, prove" if first else "run Approved, pay, prove",
         "what": (f"The vault's handler runs on the member's machine with `from` set to "
                  f"{seat_name}'s seat{' address' if blinded else ''}. The claim carries no grants, and the vault needs none: it "
                  "checks `from_own_program()` and the seat list. 1 of 2, so it stores the "
                  "approval."
                  if first else
                  f"The handler counts {seat_name}'s seat as the second approval and sends "
                  "`custody_transfer` with the vault's seed. The seed grant authorizes the vault's "
                  "private native balance, which debits 100 and sends a Credit to Dave. The grant "
                  "is minted fresh for that one message, not carried by the claim. One proof "
                  "covers all of it."),
         "sees": None, "src": PROGRAM_MOD if first else EXECUTION},
        {"from": "op", "to": "seq", "kind": "private", "label": "private transaction",
         "what": "The collection is a private transaction whose root is the stored message. "
                 + ("" if first else
                    "If two members collect at once, both spend the same vault version: one "
                    "lands, the other fails and must be rebuilt."),
         "sees": "A proof, nullifiers, commitments and encrypted notes. Not the vault."
         if first else
         "A proof, nullifiers, commitments, encrypted notes and a sealed publication."},
        {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the message",
         "fx": {"mail": -1},
         "what": "The sequencer verifies the proof and records the message's nullifier, so it "
                 "cannot be collected twice.",
         "sees": "A nullifier with a dummy commitment, alike to an account update and unlinkable "
                 "to the publication."},
    ]
    if first:
        rows.append(
            {"from": "seq", "to": "vault", "kind": "private", "label": "new commitment: 1 of 2",
             "what": "The vault's account advances to a version holding one approval. The chain "
                     "holds the old version's nullifier, the new commitment and a note encrypted "
                     "to the vault's viewing key.",
             "sees": "A nullifier and a commitment, neither linkable to the vault."})
    else:
        rows += [
            {"from": "seq", "to": "vaultN", "kind": "private", "label": "new commitment: 400",
             "fx": {"vaultN": -100},
             "what": "(vault, multisig) and (vault, native) are actors on one account, so one new "
                     "version records both: the pending entry cleared and the balance at 400. The old "
                     "version's nullifier is published with it.",
             "sees": "A nullifier and a commitment, neither linkable to the vault."},
            {"from": "vaultN", "to": "mail", "kind": "sealed", "label": "sealed Credit(100), Dave",
             "fx": {"mail": 1},
             "what": "Dave is private here, so the credit is stored, and the vault is private, so "
                     "it is sealed. Sealing needs Dave's keys and the factor of his address, which "
                     "the member's wallet must hold: `Approved` carries only the address. It waits "
                     "until Dave collects it.",
             "sees": "A commitment and an encrypted note. Not the vault, Dave or the amount.",
             "src": SEALING},
        ]
    return rows


ALICE = ("alice", "Alice", "her")
BOB = ("bob", "Bob", "his")
CAROL = ("carol", "Carol", "her")

MULTISIG = [
    {
        "id": "multisig-all-public",
        "title": "Multisig: public vault, public members",
        "subtitle": "Each approval is delivered to the vault at once. The second one pays.",
        "actors": _actors([ALICE, BOB], False),
        "track": _track(False),
        "scenarios": [
            {"name": "Alice and Bob approve, threshold 2",
             "actors": ["alice", "aliceS", "bob", "bobS", "seq", "vault", "vaultN", "daveN"],
             "public": ["aliceS", "bobS", "vault", "vaultN", "daveN"],
             "rows": [
                 *_public_approval("alice", "Alice", "her", "Everything: Alice, her seat, the "
                                   "vault, Dave and 100."),
                 *_delivered("aliceS", "Alice's seat", 1, "An approval from Alice's seat to the vault."),
                 *_public_approval("bob", "Bob", "his", "Everything: Bob, his seat, the vault, "
                                   "Dave and 100."),
                 *_delivered("bobS", "Bob's seat", 2, "An approval from Bob's seat to the vault."),
                 *_public_payout(),
             ]},
        ],
    },
    {
        "id": "multisig-hidden-members",
        "title": "Multisig: public vault, hidden member",
        "subtitle": "Carol's seat approves from a blinded address. The vault counts seat #3.",
        "actors": {**_actors([ALICE, CAROL], False),
                   "carolS": ("(Carol, multisig)", "seat #3, a blinded address")},
        "track": _track(False),
        "scenarios": [
            {"name": "Alice approves in public, Carol in private",
             "actors": ["alice", "aliceS", "carol", "carolS", "seq", "vault", "vaultN", "daveN"],
             "public": ["aliceS", "vault", "vaultN", "daveN"], "private": ["carolS"],
             "rows": [
                 *_public_approval("alice", "Alice", "her", "Everything: Alice, her seat, the "
                                   "vault, Dave and 100."),
                 *_delivered("aliceS", "Alice's seat", 1, "An approval from Alice's seat to the vault."),
                 {"phase": "Carol approves", "from": "carol", "to": "carol", "kind": "local",
                  "label": "run Approve, prove",
                  "what": "Carol's seat handler runs on her machine, and her authorization key "
                          "authorizes the seat. Her wallet must present the seat at the blinded "
                          "address registered in the vault's seat list, with the same factor every "
                          "time (the reference wallet picks a fresh one per message). It proves the "
                          "run and its outgoing AsyncMessage.",
                  "sees": None, "src": "lez/wallet/src/account_manager.rs"},
                 {"from": "carol", "to": "seq", "kind": "private", "label": "private transaction",
                  "what": "There is no signature from Carol: the proof stands in for it.",
                  "sees": "A proof, nullifiers, commitments, encrypted notes and an approval from "
                          "seat #3's address. Not Carol."},
                 {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
                  "what": "The sequencer checks that the proof is valid for the multisig program. "
                          "It never sees Carol's account.",
                  "sees": None},
                 *_delivered("carolS", "seat #3's blinded address", 2,
                             "Seat #3 approving. Nobody learns who holds seat #3."),
                 *_public_payout(),
             ]},
        ],
    },
    {
        "id": "multisig-hidden-vault-public-members",
        "title": "Multisig: hidden vault, public members",
        "subtitle": "The weak combination: approvals are readable, the vault is not.",
        "actors": _actors([ALICE, BOB], True),
        "track": _track(True),
        "scenarios": [],
    },
    {
        "id": "multisig-hidden-vault",
        "title": "Multisig: hidden vault, hidden members",
        "subtitle": "Approvals are sealed messages. Any member collects them.",
        "actors": _actors([ALICE, BOB], True),
        "track": _track(True),
        "scenarios": [],
    },
]


def _stored_public(w, name, her):
    return [
        {"phase": f"{name} approves", "from": w, "to": w, "kind": "local",
         "label": "sign Approve{to: Dave, 100}",
         "what": f"{name}'s wallet builds a root call to {her} seat, marks the seat as signer, "
                 f"and signs with {her} key.",
         "sees": None},
        {"from": w, "to": "seq", "kind": "public", "label": "signed transaction",
         "what": f"The signed transaction carries the Approve message for {her} seat.",
         "sees": f"{name}, {her} seat, the vault's address, Dave and 100."},
        {"from": "seq", "to": w + "S", "kind": "call", "label": "Approve{vault, Dave, 100}",
         "what": f"The seat's handler runs on the sequencer, authorized by {her} signature with "
                 "`from` set to `None`. It is the same code as with a public vault.",
         "sees": f"{name}'s seat approving 100 to Dave.", "src": PROGRAM_MOD},
        {"from": w + "S", "to": "mail", "kind": "store", "label": "Approved{Dave, 100}, stored",
         "fx": {"mail": 1},
         "what": "The vault is private, so nobody but a key holder can run its handler, and the "
                 "AsyncMessage becomes a clear publication. It needs a recovery binding for the "
                 "vault's address already on chain, published earlier by a member in a private "
                 "transaction, since a signed public transaction cannot carry one. Without it the "
                 "transaction fails with `UnboundAsyncDestination`.",
         "sees": f"A readable approval from {name}'s seat to the vault's address. The vault's "
                 "balance stays hidden.",
         "src": PUBLISH},
    ]


def _stored_sealed(w, name, her):
    return [
        {"phase": f"{name} approves", "from": w, "to": w, "kind": "local",
         "label": "run Approve, seal, prove",
         "what": f"{name}'s seat handler runs on {her} machine, authorized by {her} authorization "
                 "key. Its Approved message is sealed to the vault, which needs the vault's public "
                 f"keys: {name} derives them from the Group Master Secret. The sender is {her} seat's "
                 "registered blinded address, which needs a client that reuses that factor (the "
                 "reference wallet picks a fresh one per message).",
         "sees": None, "src": SEALING},
        {"from": w, "to": "seq", "kind": "private", "label": "private transaction",
         "what": "One proof covers the seat's run and the sealed message.",
         "sees": "A proof, nullifiers, commitments, encrypted notes and a sealed publication. "
                 "The fee reserve's amount is the only readable value."},
        {"from": w + "S", "to": "mail", "kind": "sealed", "label": "sealed Approved",
         "fx": {"mail": 1},
         "what": "Stored as a sealed publication: a commitment and a note only holders of the "
                 "vault's viewing key can decrypt. It needs no recovery binding, because its own "
                 "note says which address it was for.",
         "sees": "A commitment and an encrypted note. Not the seat, the vault or the payment."},
    ]


MULTISIG[2]["scenarios"] = [
    {"name": "Alice and Bob approve in public, a member collects",
     "actors": ["alice", "aliceS", "bob", "bobS", "seq", "mail", "vault", "vaultN", "op"],
     "public": ["aliceS", "bobS"], "private": ["vault", "vaultN"],
     "rows": [
         *_stored_public("alice", "Alice", "her"),
         *_stored_public("bob", "Bob", "his"),
         *_multisig_collect("Alice", 1),
         *_multisig_collect("Bob", 2),
     ]},
]

MULTISIG[3]["scenarios"] = [
    {"name": "Alice and Bob approve in private, a member collects",
     "actors": ["alice", "aliceS", "bob", "bobS", "seq", "mail", "vault", "vaultN", "op"],
     "private": ["aliceS", "bobS", "vault", "vaultN"],
     "rows": [
         *_stored_sealed("alice", "Alice", "her"),
         *_stored_sealed("bob", "Bob", "his"),
         *_multisig_collect("Alice", 1, blinded=True),
         *_multisig_collect("Bob", 2, blinded=True),
     ]},
]


# Payment streams and channels

KEEPER = ("A keeper's wallet", "their machine")

ADMISSION = "lee/state_machine/src/transaction_message.rs"
WINDOW = "lee/state_machine/src/validated_state_diff/mod.rs"


def _seeded(src_actor, dst_actor, label, fx, what, sees):
    return {"from": src_actor, "to": dst_actor, "kind": "call", "label": label, "fx": fx,
            "what": what, "sees": sees, "src": NATIVE}


def _window_check(bound, earlier, who):
    return {"from": "seq", "to": "seq", "kind": "exec", "label": f"check: block time ≥ {bound}",
            "what": f"After execution the sequencer intersects the handlers' validity windows and "
                    f"checks the result against the block's timestamp, the same value the clock "
                    f"records at the end of the block. {earlier} The transaction would fail with "
                    f"`OutOfValidityWindow`: everything is reverted and {who} still pays the fee.",
            "sees": "That the transaction succeeded.", "src": WINDOW}


def _channel_collect(wallet, actor, mail_amount, whose, what_first):
    return [
        {"from": wallet, "to": wallet, "kind": "local", "label": "pending receive, prove",
         "what": what_first + " The wallet runs the Credit handler with `from` set to the "
                 "sending actor and proves it, which takes minutes.",
         "sees": None},
        {"from": wallet, "to": "seq", "kind": "private", "label": "private transaction",
         "what": f"The collection is {whose} own transaction. Its root is the stored message.",
         "sees": "A proof, a nullifier for the message, a new commitment and an encrypted note. "
                 "Not which account collected."},
        {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the message",
         "fx": {"mail": -mail_amount},
         "what": "The sequencer verifies the proof and records the message's nullifier, so it "
                 "cannot be collected twice.",
         "sees": "A nullifier, unlinkable to the publication it spends."},
        {"from": "seq", "to": actor, "kind": "private", "label": "new commitment",
         "fx": {actor: mail_amount},
         "what": f"{whose} account advances by {mail_amount}. The chain holds only the new "
                 "version's commitment and a note encrypted to the owner's viewing key.",
         "sees": "A commitment. Nothing about the owner or the amount."},
    ]


# Payment streams

def _stream_open_and_fund(recipient_text):
    return [
        {"phase": "Alice opens the stream", "from": "alice", "to": "alice", "kind": "local",
         "label": "build Open{Bob, rate, start, seed}",
         "what": f"The wallet picks a seed and derives the stream's account from the streams "
                 f"program and that seed. The recipient is {recipient_text}.",
         "sees": None},
        {"from": "alice", "to": "seq", "kind": "public", "label": "signed transaction",
         "what": "The root is `Open` for the stream actor. The stream's account is new, so the "
                 "transaction carries the program and seed as admission evidence.",
         "sees": "Alice's account, the stream's account, the recipient's address, the rate, "
                 "the start and the seed.",
         "src": ADMISSION},
        {"from": "seq", "to": "stream", "kind": "call", "label": "Open{recipient, rate, start}",
         "what": "The handler checks that `for_public_pda(program, seed)` is its own account, "
                 "then stores the settings with `write_once`. A wrong seed stored here would make "
                 "every later payout fail.",
         "sees": "The stream's settings, in the clear.", "src": PROGRAM},
        {"phase": "Alice funds it", "from": "alice", "to": "seq", "kind": "public",
         "label": "Transfer{to: stream, 100}",
         "what": "Funding is a plain native transfer to the stream's account, in its own signed "
                 "transaction.",
         "sees": "Alice's account, the amount and the stream's account."},
        {"from": "seq", "to": "aliceN", "kind": "call", "label": "Transfer{to: stream, 100}",
         "fx": {"aliceN": -100},
         "what": "The native handler debits Alice's balance. Her signature authorizes it.",
         "sees": "Alice's balance going down by 100.", "src": NATIVE},
        {"from": "aliceN", "to": "streamN", "kind": "async", "label": "Credit(100)",
         "fx": {"streamN": 100},
         "what": "The stream's balance actor is public and declared, so the credit lands in the "
                 "same transaction. From here no key can move these funds: only the streams "
                 "program holds the seed.",
         "sees": "The stream's balance going from 0 to 100."},
    ]


def _release(now_text):
    return [
        {"phase": "Anyone releases, later", "from": "keeper", "to": "seq", "kind": "public",
         "label": f"Release{{now: {now_text}}}",
         "what": "`Release` needs no authorization, so the recipient or anyone else can send it. "
                 "The keeper's account signs only as the fee payer.",
         "sees": "The keeper's account, the stream, and the stated `now`."},
        {"from": "seq", "to": "stream", "kind": "call", "label": f"Release{{now: {now_text}}}",
         "what": "In this design the handler does not read the clock: it takes the stated `now` and computes "
                 "`due = (now - start) * rate_per_ms - released`, here 30, then adds it to "
                 "`released`. Its response carries `timestamp_window(now..)` and a custody "
                 "transfer.",
         "sees": "`released` going up by 30.", "src": PROGRAM},
        _seeded("stream", "streamN", "Transfer{to: Bob, 30} + seed", {"streamN": -30},
                "A SyncMessage carrying the stream's seed. The engine checks that the seed, "
                "hashed with the streams program's id, gives this account, so `is_authorized()` "
                "holds and the native handler debits.",
                "The stream's balance going from 100 to 70."),
    ]


STREAMS = [
    {
        "id": "streams-private-recipient",
        "title": "A stream: private recipient",
        "subtitle": "Anyone can release. The credit waits until Bob collects it.",
        "actors": {
            "alice": ("Alice's wallet", "her machine"),
            "aliceN": ("(Alice, native)", "her balance"),
            "stream": ("(stream, streams)", "settings, released so far"),
            "streamN": ("(stream, native)", "money not yet released"),
            "keeper": KEEPER,
            "seq": SEQ,
            "mail": MAIL,
            "bobN": ("(Bob, native)", "his balance"),
            "bob": ("Bob's wallet", "his machine"),
        },
        "track": {"aliceN": {"start": 100}, "streamN": {"start": 0}, "bobN": {"start": 0},
                  "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
        "scenarios": [
            {"name": "Public payer, private recipient",
             "actors": ["alice", "aliceN", "stream", "streamN", "keeper", "seq", "mail",
                        "bobN", "bob"],
             "public": ["aliceN", "stream", "streamN"], "private": ["bobN"], "rows": [
                *_stream_open_and_fund("an address Bob gave Alice, not his account id"),
                *_release("t"),
                _window_check("now", "Stating an earlier `now` passes and releases less. "
                              "Stating a later one does not.", "the keeper"),
                {"from": "streamN", "to": "mail", "kind": "store", "label": "Credit(30), stored",
                 "fx": {"mail": 30},
                 "what": "Bob's address is private, so nobody but Bob can run its handler and the "
                         "credit becomes a clear publication. A public transaction cannot "
                         "introduce a recovery binding, so one for Bob's address must already be "
                         "on chain; without it the release fails with `UnboundAsyncDestination`.",
                 "sees": "The stream's balance actor as sender, the amount, and Bob's address.",
                 "src": RECOVERY},
                *_channel_collect("bob", "bobN", 30, "Bob's",
                          "Whenever he chooses, Bob's wallet scans publications and reads the "
                          "recovery note, which tells it the address is his. Until he collects, "
                          "his balance shows 0."),
            ]},
        ],
    },
    {
        "id": "streams-all-public",
        "title": "A stream: all public",
        "subtitle": "The credit lands in the same transaction as the release.",
        "actors": {
            "alice": ("Alice's wallet", "her machine"),
            "aliceN": ("(Alice, native)", "her balance"),
            "stream": ("(stream, streams)", "settings, released so far"),
            "streamN": ("(stream, native)", "money not yet released"),
            "keeper": KEEPER,
            "seq": SEQ,
            "bobN": ("(Bob, native)", "his balance"),
        },
        "track": {"aliceN": {"start": 100}, "streamN": {"start": 0}, "bobN": {"start": 0}},
        "scenarios": [
            {"name": "Open, fund, release",
             "actors": ["alice", "aliceN", "stream", "streamN", "keeper", "seq", "bobN"],
             "public": ["aliceN", "stream", "streamN", "bobN"], "rows": [
                *_stream_open_and_fund("Bob's public account"),
                *_release("t"),
                {"from": "streamN", "to": "bobN", "kind": "async", "label": "Credit(30)",
                 "what": "The keeper's transaction declares Bob's balance actor, so the sequencer "
                         "delivers the credit in the same transaction. Nothing waits.",
                 "sees": "A credit of 30 from the stream to Bob.", "src": NATIVE},
                {"from": "bobN", "to": "bobN", "kind": "exec", "label": "balance 0 → 30",
                 "fx": {"bobN": 30},
                 "what": "The native handler accepts the credit because it came from the native "
                         "program, and adds it.",
                 "sees": "Bob's balance going from 0 to 30."},
                _window_check("now", "Stating an earlier `now` passes and releases less. "
                              "Stating a later one does not.", "the keeper"),
            ]},
            {"name": "A release that claims the future",
             "actors": ["keeper", "seq", "stream"],
             "public": ["stream"], "rows": [
                {"from": "keeper", "to": "seq", "kind": "public",
                 "label": "Release{now: t + 1 hour}",
                 "what": "The keeper states a time later than the block being built, hoping to "
                         "release money early.",
                 "sees": "The keeper's account, the stream, and the stated `now`."},
                {"from": "seq", "to": "stream", "kind": "call",
                 "label": "Release{now: t + 1 hour}",
                 "what": "The handler computes a larger `due` from the stated time and returns "
                         "`timestamp_window(now..)`.",
                 "sees": None},
                {"from": "seq", "to": "keeper", "kind": "refused",
                 "label": "OutOfValidityWindow",
                 "what": "The block's timestamp is before the stated `now`, so the window does "
                         "not hold. The state changes are dropped, and the keeper pays the fee "
                         "and its nonce advances.",
                 "sees": "A failed transaction from the keeper's account.", "src": WINDOW},
            ]},
        ],
    },
]


# Payment channels

def _vouchers():
    return [
        {"phase": "Pay, many times (off chain)", "from": "alice", "to": "alice", "kind": "local",
         "label": "sign vouchers: total 1 … 64",
         "what": "Each payment is a signature with the voucher key over `(channel, total)`, sent "
                 "to Bob directly. To pay 1 more, Alice signs the next total.",
         "sees": None},
        {"from": "bob", "to": "bob", "kind": "local", "label": "keep voucher: total 64",
         "what": "Bob keeps only the latest voucher, since it is worth more than all earlier "
                 "ones. Nothing has touched the chain.",
         "sees": None},
    ]


def _channel_open(sender, sender_text, refund_text):
    return [
        {"from": sender, "to": "seq", "kind": "public",
         "label": "Open{key, Bob, refund, 100, exp}",
         "what": f"{sender_text} The channel's account is new, so the transaction carries the "
                 f"program and seed as admission evidence. The refund address is "
                 f"{refund_text}.",
         "sees": "The submitting account and every setting: voucher key, recipient, refund "
                 "address, capacity, expiry and seed.",
         "src": ADMISSION},
        {"from": "seq", "to": "chan", "kind": "call", "label": "Open{...}",
         "what": "The handler checks that `for_public_pda(program, seed)` is its own account, "
                 "then stores the settings with `write_once`. They cannot change afterwards.",
         "sees": "The channel's settings, in the clear.", "src": PROGRAM},
    ]


def _bob_checks():
    return {"from": "bob", "to": "bob", "kind": "local", "label": "check channel holds 100",
            "what": "In this design the channel's handler never reads its own balance (it could, "
                    "with the native token's `ReadState`). So Bob reads the channel's public balance and expiry before "
                    "accepting any voucher.",
            "sees": None}


def _redeem():
    return [
        {"phase": "Redeem", "from": "bob", "to": "seq", "kind": "public",
         "label": "Redeem{64, signature}",
         "what": "`Redeem` needs no authorization: the voucher is the authorization. Anyone "
                 "holding it can submit it, and the money goes to Bob's address either way.",
         "sees": "The submitting account, the total 64 and the voucher signature."},
        {"from": "seq", "to": "chan", "kind": "call", "label": "Redeem{64, signature}",
         "what": "The handler checks the signature against the stored voucher key with "
                 "`verify_strict`, computes `due = 64 - paid`, here 64, and sets `paid` to 64. "
                 "An older voucher would make the subtraction fail.",
         "sees": "`paid` going from 0 to 64."},
        _seeded("chan", "chanN", "Transfer{to: Bob, 64} + seed", {"chanN": -64},
                "A custody transfer: the channel's seed authorizes its balance actor, and the "
                "native handler debits.",
                "The channel's balance going from 100 to 36."),
    ]


def _close(sender):
    return [
        {"phase": "Close, after the expiry", "from": sender, "to": "seq", "kind": "public",
         "label": "Close",
         "what": "`Close` needs no authorization. Anyone can send it once the expiry has passed.",
         "sees": "The submitting account and the channel."},
        {"from": "seq", "to": "chan", "kind": "call", "label": "Close",
         "what": "The handler computes `rest = capacity - paid`, here 36, keeps its state and "
                 "returns `timestamp_window(expiry..)` with a custody transfer to the refund "
                 "address.",
         "sees": None, "src": PROGRAM},
        _seeded("chan", "chanN", "Transfer{to: refund, 36} + seed", {"chanN": -36},
                "The seed authorizes the channel's balance actor again, and the native handler "
                "debits the rest.",
                "The channel's balance going from 36 to 0."),
    ]


CHANNELS = [
    {
        "id": "channels-all-public",
        "title": "A payment channel: all public",
        "subtitle": "The same program with a public payer and a public recipient.",
        "actors": {
            "alice": ("Alice's wallet", "her machine"),
            "aliceN": ("(Alice, native)", "her balance"),
            "chan": ("(channel, channels)", "voucher key, paid, expiry"),
            "chanN": ("(channel, native)", "the channel's funds"),
            "seq": SEQ,
            "bobN": ("(Bob, native)", "his balance"),
            "bob": ("Bob's wallet", "his machine"),
        },
        "track": {"aliceN": {"start": 100}, "chanN": {"start": 0}, "bobN": {"start": 0}},
        "scenarios": [
            {"name": "Open, pay, redeem, close",
             "actors": ["alice", "aliceN", "chan", "chanN", "seq", "bobN", "bob"],
             "public": ["aliceN", "chan", "chanN", "bobN"], "rows": [
                {"phase": "Open and fund", "from": "alice", "to": "alice", "kind": "local",
                 "label": "new voucher key",
                 "what": "Alice makes a key for this one channel. It is not an account key, so it "
                         "links to nothing.",
                 "sees": None},
                *_channel_open("alice", "Alice signs the transaction.",
                               "Alice's own account"),
                {"from": "alice", "to": "seq", "kind": "public",
                 "label": "Transfer{to: channel, 100}",
                 "what": "Funding is a plain native transfer of the capacity to the channel's "
                         "account, in its own signed transaction.",
                 "sees": "Alice's account, the amount and the channel's account."},
                {"from": "seq", "to": "aliceN", "kind": "call",
                 "label": "Transfer{to: channel, 100}", "fx": {"aliceN": -100},
                 "what": "The native handler debits Alice's balance. Her signature authorizes it.",
                 "sees": "Alice's balance going from 100 to 0.", "src": NATIVE},
                {"from": "aliceN", "to": "chanN", "kind": "async", "label": "Credit(100)",
                 "fx": {"chanN": 100},
                 "what": "The channel's balance actor is public and declared, so the credit "
                         "lands now. No key controls it: Alice cannot take it back before the "
                         "expiry.",
                 "sees": "The channel's balance going from 0 to 100."},
                _bob_checks(),
                *_vouchers(),
                *_redeem(),
                {"from": "chanN", "to": "bobN", "kind": "async", "label": "Credit(64)",
                 "fx": {"bobN": 64},
                 "what": "Bob's balance actor is public and declared, so the payout lands in "
                         "the same transaction.",
                 "sees": "Bob's balance going from 0 to 64.", "src": NATIVE},
                *_close("alice"),
                {"from": "chanN", "to": "aliceN", "kind": "async", "label": "Credit(36)",
                 "fx": {"aliceN": 36},
                 "what": "The refund address is Alice's public account, so the remainder lands "
                         "at once.",
                 "sees": "Alice's balance going from 0 to 36."},
                _window_check("expiry", "A `Close` sent before the expiry fails the check.",
                              "the sender"),
            ]},
        ],
    },
    {
        "id": "channels-one-way",
        "title": "A payment channel: private payer and recipient",
        "subtitle": "Alice funds from a private account. Payout and refund wait to be collected.",
        "actors": {
            "alice": ("Alice's wallet", "her machine"),
            "aliceN": ("(Alice, native)", "her balance"),
            "chan": ("(channel, channels)", "voucher key, paid, expiry"),
            "chanN": ("(channel, native)", "the channel's funds"),
            "keeper": KEEPER,
            "seq": SEQ,
            "mail": MAIL,
            "bobN": ("(Bob, native)", "his balance"),
            "bob": ("Bob's wallet", "his machine"),
        },
        "track": {"aliceN": {"start": 100}, "chanN": {"start": 0}, "bobN": {"start": 0},
                  "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
        "scenarios": [
            {"name": "Private payer, private recipient",
             "actors": ["alice", "aliceN", "chan", "chanN", "keeper", "seq", "mail", "bobN",
                        "bob"],
             "public": ["chan", "chanN"], "private": ["aliceN", "bobN"], "rows": [
                {"phase": "Open", "from": "alice", "to": "alice", "kind": "local",
                 "label": "voucher key, refund address",
                 "what": "Alice makes a voucher key for this channel and picks a blinded address "
                         "of hers for the refund, registered beforehand. She gives both to Bob.",
                 "sees": None},
                *_channel_open("bob", "`Open` needs no authorization and writes once, so Bob "
                               "sends it, naming his own address as recipient. Any account "
                               "can sign and pay the fee, so it need not be his.",
                               "Alice's blinded address"),
                {"phase": "Fund", "from": "alice", "to": "alice", "kind": "local",
                 "label": "read and check settings",
                 "what": "Alice reads the public record and confirms every setting. The order "
                         "matters: a payer who funds before checking can be robbed by whoever "
                         "wrote the settings first.",
                 "sees": None},
                {"from": "alice", "to": "alice", "kind": "local",
                 "label": "run Transfer{to: channel}, prove",
                 "what": "The wallet sends `Transfer{to: channel, amount: 100}` to her own "
                         "private balance and proves it. The debit happens inside the proof.",
                 "sees": None},
                {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "One private transaction. Alice never sends a public one.",
                 "sees": "A proof, a nullifier, a commitment, an encrypted note, a fee reserve, "
                         "and the credit to the channel. Not Alice."},
                {"from": "seq", "to": "aliceN", "kind": "private",
                 "label": "nullifier + commitment", "fx": {"aliceN": -100},
                 "what": "Alice's old version is spent and her new one, at 0, is committed.",
                 "sees": "A nullifier and a commitment, unlinkable to Alice's earlier versions."},
                {"from": "aliceN", "to": "chanN", "kind": "async", "label": "Credit(100)",
                 "fx": {"chanN": 100},
                 "what": "The credit crosses the boundary to the channel's public balance, and "
                         "the sequencer runs its handler. The sender is the address Alice's "
                         "wallet presented.",
                 "sees": "The channel receiving 100 from a private balance, at an address that "
                         "reveals nothing if blinded."},
                _bob_checks(),
                *_vouchers(),
                *_redeem(),
                {"from": "chanN", "to": "mail", "kind": "store", "label": "Credit(64), stored",
                 "fx": {"mail": 64},
                 "what": "Bob's address is private, so the payout becomes a clear publication. "
                         "A recovery binding for his address must already be on chain, or the "
                         "redeem fails with `UnboundAsyncDestination`.",
                 "sees": "The channel's balance actor as sender, 64, and Bob's address.",
                 "src": RECOVERY},
                *_close("keeper"),
                _window_check("expiry", "A `Close` sent before the expiry fails the check.",
                              "the keeper"),
                {"from": "chanN", "to": "mail", "kind": "store", "label": "Credit(36), stored",
                 "fx": {"mail": 36},
                 "what": "The refund address is Alice's registered blinded address, so the "
                         "remainder is stored for her as a clear publication.",
                 "sees": "The channel's balance actor as sender, 36, and the refund address.",
                 "src": RECOVERY},
                {"phase": "Each collects, whenever they choose", "from": "bob", "to": "bob",
                 "kind": "local", "label": "wallet pending list",
                 "what": "Bob's wallet reads the recovery note on the payout and lists it. Until "
                         "he collects, his balance shows 0.",
                 "sees": None},
                *_channel_collect("bob", "bobN", 64, "Bob's",
                          "Bob collects the payout."),
                {"from": "alice", "to": "alice", "kind": "local", "label": "wallet pending list",
                 "what": "Alice's wallet finds the refund at her blinded address the same way.",
                 "sees": None},
                *_channel_collect("alice", "aliceN", 36, "Alice's", "Alice collects the refund."),
            ]},
        ],
    },
]


# Voting and rate-limiting nullifiers

ORG = ("Organiser's wallet", "their machine")
DANA = ("Dana's wallet", "her machine")


def _open(public_ballot):
    rows = [
        {"phase": "Open", "from": "org", "to": "seq", "kind": "public",
         "label": "Open{voters, deadline}",
         "what": "The organiser signs a public transaction to the election actor with the voters' "
                 "addresses and the deadline."
                 + (" It declares Dana's ballot actor, because a public address has no mailbox "
                    "and the ballot must be delivered at once." if public_ballot else ""),
         "sees": "The organiser's account, the list of voter addresses and the deadline."},
        {"from": "seq", "to": "elec", "kind": "call", "label": "Open{voters, deadline}",
         "what": "The election's handler stores the deadline and sends one `Ballot` to each "
                 "address as an AsyncMessage.",
         "sees": "The election's new state, with its deadline."},
    ]
    return rows


VOTING = [
    {
        "id": "voting-anonymous",
        "title": "An election: private voter",
        "subtitle": "The tally trusts a vote because its own program sent it.",
        "actors": {
            "org": ORG,
            "elec": ("(election, voting)", "public tally"),
            "seq": SEQ,
            "mail": MAIL,
            "ballot": ("(Dana, voting)", "her ballot"),
            "dana": DANA,
        },
        "track": {"elec": {"start": 0, "fmt": "Yes: {}"},
                  "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
        "scenarios": [
            {"name": "Private voter", "actors": ["org", "elec", "seq", "mail", "ballot", "dana"],
             "public": ["elec"], "private": ["ballot"], "rows": [
                *_open(False),
                {"from": "elec", "to": "mail", "kind": "store", "label": "Ballot ×3, stored",
                 "fx": {"mail": 3},
                 "what": "The voters' addresses are private, so each `Ballot` becomes a clear "
                         "publication in the mailbox. A public sender's stored message needs a "
                         "recovery binding for its address already on chain; without one the "
                         "whole `Open` fails with `UnboundAsyncDestination`.",
                 "sees": "Each ballot and the address it is for: everyone can see who is eligible.",
                 "src": "lee/state_machine/src/validated_state_diff/mod.rs"},
                {"phase": "Dana collects her ballot", "from": "dana", "to": "dana",
                 "kind": "local", "label": "run Ballot handler, prove",
                 "what": "Dana's wallet finds the stored `Ballot` through its recovery note. The "
                         "ballot handler runs on her machine, checks `from_own_program()`, and "
                         "records the election with the ballot unused.",
                 "sees": None},
                {"from": "dana", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "The collection is Dana's own transaction. Its root is the stored message.",
                 "sees": "A proof, nullifiers, commitments and encrypted notes, padded to seven "
                         "private actions. Not which ballot was collected, or by whom."},
                {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the Ballot",
                 "fx": {"mail": -1},
                 "what": "The sequencer verifies the proof and records the message's nullifier, so "
                         "the ballot cannot be collected twice.",
                 "sees": "A nullifier, unlinkable to the publication it spends.",
                 "src": "lee/state_machine/core/src/nullifier.rs"},
                {"from": "seq", "to": "ballot", "kind": "private", "label": "new commitment",
                 "what": "Dana's ballot actor now holds the election and `used = false`. The chain "
                         "holds only a commitment and a note encrypted to her.",
                 "sees": "A commitment. Nothing about Dana."},
                {"phase": "Dana votes", "from": "dana", "to": "dana", "kind": "local",
                 "label": "CastVote{choice: Yes}, prove",
                 "what": "The ballot handler runs on Dana's machine. It checks that she authorized "
                         "it and that it is the root, that the ballot is unused, marks it used, "
                         "and sends `Vote` to the election. The wallet presents the ballot under "
                         "a fresh blinded address.",
                 "sees": None, "src": "lez/wallet/src/account_manager.rs"},
                {"from": "dana", "to": "seq", "kind": "private", "label": "private transaction",
                 "what": "There is no signature: the proof stands in for Dana's authorization. "
                         "`CastVote` targets a private actor, so it is not published.",
                 "sees": "`Vote{choice: Yes}` to the election from a blinded address of the "
                         "voting program, the voting program disclosed, and seven unlinkable "
                         "private actions."},
                {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
                 "what": "The sequencer checks the proof against the voting program. It never sees "
                         "the ballot.",
                 "sees": None},
                {"from": "seq", "to": "ballot", "kind": "private", "label": "nullifier + commitment",
                 "what": "The ballot's old version is spent and the used one is committed. A second "
                         "`CastVote` would start from this state and fail.",
                 "sees": "A nullifier and a commitment, unlinkable to Dana's earlier versions."},
                {"from": "ballot", "to": "elec", "kind": "call", "label": "Vote{choice: Yes}",
                 "fx": {"elec": 1},
                 "what": "The message crosses to the public side and the sequencer runs the "
                         "election's handler. `from_own_program()` holds because a blinded "
                         "address keeps the program id; the handler adds one to Yes, with a "
                         "timestamp window ending at the deadline. In a small election, timing "
                         "is the remaining hint.",
                 "sees": "That some ballot voted Yes at this time. Not which voter, or whether a "
                         "given voter has voted.",
                 "src": "lee/state_machine/core/src/execution_state.rs"},
            ]},
        ],
    },
    {
        "id": "voting-public-voter",
        "title": "An election: public voter",
        "subtitle": "The same program. A voter who uses a public account votes in the open.",
        "actors": {
            "org": ORG,
            "elec": ("(election, voting)", "public tally"),
            "seq": SEQ,
            "ballot": ("(Dana, voting)", "her ballot, public"),
            "dana": DANA,
        },
        "track": {"elec": {"start": 0, "fmt": "Yes: {}"}},
        "scenarios": [
            {"name": "Public voter", "actors": ["org", "elec", "seq", "ballot", "dana"],
             "public": ["elec", "ballot"], "rows": [
                *_open(True),
                {"from": "elec", "to": "ballot", "kind": "async", "label": "Ballot",
                 "what": "Dana's ballot actor is public and declared, so the `Ballot` is delivered "
                         "inside the same transaction. Undeclared, it would be published in the "
                         "clear to an address with no recovery binding, and the whole `Open` "
                         "fails with `UnboundAsyncDestination`.",
                 "sees": "A ballot delivered to Dana's account.",
                 "src": "lee/state_machine/src/validated_state_diff/mod.rs"},
                {"from": "ballot", "to": "ballot", "kind": "exec", "label": "record election",
                 "what": "The ballot handler checks `from_own_program()` and records the election "
                         "with the ballot unused.",
                 "sees": "Dana's ballot state, readable by anyone.",
                 "src": "lee/state_machine/core/src/program/mod.rs"},
                {"phase": "Dana votes", "from": "dana", "to": "dana", "kind": "local",
                 "label": "sign CastVote{choice: Yes}",
                 "what": "The wallet builds the message for Dana's ballot actor and signs it with "
                         "her key.",
                 "sees": None},
                {"from": "dana", "to": "seq", "kind": "public", "label": "signed transaction",
                 "what": "The signed transaction carries `CastVote` and Dana's nonce.",
                 "sees": "Dana's account, her nonce and her choice."},
                {"from": "seq", "to": "ballot", "kind": "call", "label": "CastVote{choice: Yes}",
                 "what": "`is_authorized()` holds because her signature marked the ballot actor, "
                         "and `from` is empty at the root. The handler checks the ballot is "
                         "unused and marks it used.",
                 "sees": "Dana's ballot marked used."},
                {"from": "ballot", "to": "elec", "kind": "call", "label": "Vote{choice: Yes}",
                 "fx": {"elec": 1},
                 "what": "The ballot sends `Vote` from Dana's own address. The election's handler "
                         "makes the same `from_own_program()` and deadline checks and adds one to "
                         "Yes.",
                 "sees": "Dana voted Yes."},
            ]},
        ],
    },
]


RLN_ACTORS = {
    "mem": ("Member's wallet", "their machine"),
    "seat": ("(member, rln)", "a seat, holds nothing"),
    "pay": ("(member, native)", "pays the fee"),
    "seq": SEQ,
    "reg": ("(registry, rln)", "members, Merkle root"),
    "tre": ("(treasury, native)", "receives fees"),
    "peers": ("Peers", "the network, off chain"),
    "any": ("Anyone", "knows the secret"),
}
RLN_TRACK = {"reg": {"start": 3, "fmt": "{} members"}}
SRC_GRANTS = "lee/state_machine/core/src/program/mod.rs"
SRC_NATIVE = "lee/state_machine/core/src/native_token.rs"


def _enroll_checks():
    return ("The registry checks `from_own_program()`, the rate limit's range, that the treasury "
            "is its own, that the fee is `price_per_unit × rate_limit`, and that the commitment "
            "is new. It never sees the money move. It adds the member and recomputes the root.")


def _off_chain(overspend):
    rows = [
        {"phase": "Off chain, every epoch", "from": "mem", "to": "mem", "kind": "local",
         "label": "send message + RLN proof",
         "what": "For each message the member picks a slot below their limit and sends one point "
                 "`y = a0 + a1·x` of their secret and the nullifier `H(a1)`, with a proof that "
                 "their leaf is under the registry's root. The proof does not say which member.",
         "sees": None},
        {"from": "peers", "to": "peers", "kind": "local", "label": "verify against the root",
         "what": "Peers check the proof against the root they read from the registry. Nothing "
                 "here touches the chain.",
         "sees": None},
    ]
    if overspend:
        rows += [
            {"phase": "Overspend", "from": "mem", "to": "mem", "kind": "local",
             "label": "two messages, one slot",
             "what": "Sending more than `rate_limit` messages in an epoch forces a slot to be "
                     "used twice, which gives two points on one line.",
             "sees": None},
            {"from": "peers", "to": "peers", "kind": "local", "label": "same nullifier, solve a0",
             "what": "Peers notice two messages with the same nullifier. Two points give `a0`, "
                     "the member's secret.",
             "sees": None},
        ]
    return rows


def _slash(public_seat):
    return [
        {"phase": "Slash", "from": "any", "to": "seq", "kind": "public",
         "label": "Slash{identity_secret}",
         "what": "Anyone who knows the secret sends it to the registry. It needs no evidence: "
                 "only a member who overspent leaks their secret.",
         "sees": "The slasher's account and the secret."},
        {"from": "seq", "to": "reg", "kind": "call", "label": "Slash{identity_secret}",
         "fx": {"reg": -1},
         "what": "The registry hashes the secret to the commitment, removes that member and "
                 "recomputes the root. The fee is not returned.",
         "sees": ("The commitment removed and a new root. The commitment leads to the account "
                  "that paid for it." if public_seat else
                  "The commitment removed and a new root. Nothing links it to who paid.")},
    ]


RLN = [
    {
        "id": "rln-lifecycle",
        "title": "RLN: registry on chain, rate limit off chain",
        "subtitle": "The chain only knows who is a member. Peers check the proofs.",
        "actors": RLN_ACTORS,
        "track": RLN_TRACK,
        "scenarios": [
            {"name": "Public seat", "actors": list(RLN_ACTORS),
             "public": ["seat", "pay", "reg", "tre"], "rows": [
                {"phase": "On the member's machine", "from": "mem", "to": "mem", "kind": "local",
                 "label": "secret a0, commitment H(a0)",
                 "what": "The member picks a secret `a0` and a rate limit. Their commitment is "
                         "`H(a0)`.",
                 "sees": None},
                {"phase": "Register, one transaction", "from": "mem", "to": "seq", "kind": "public",
                 "label": "signed transaction",
                 "what": "The member signs `Register` for their seat, marking the seat and their "
                         "native balance actor so the seat can pass on a grant over the balance. "
                         "Without the second mark the transfer fails with `UnheldGrant`.",
                 "sees": "The member's account, the commitment, the rate limit, the fee and the "
                         "treasury.",
                 "src": "lee/state_machine/core/src/execution_state.rs"},
                {"from": "seq", "to": "seat", "kind": "call", "label": "Register{commitment, ...}",
                 "what": "The seat checks `is_authorized()` and that `from` is empty: only the "
                         "owner registers.",
                 "sees": "The registration request in full."},
                {"from": "seat", "to": "pay", "kind": "call", "label": "Transfer{to: treasury, fee}",
                 "what": "The seat pays the fee from the account it sits on, attaching its grant "
                         "over that native balance. The native token debits it.",
                 "sees": "The member's balance falling by the fee.", "src": SRC_NATIVE},
                {"from": "pay", "to": "tre", "kind": "async", "label": "Credit(fee)",
                 "what": "The transfer sends `Credit` to the treasury. The treasury is public and "
                         "the transaction declares it, so it lands in this transaction.",
                 "sees": "The treasury receiving the fee from the member.", "src": SRC_NATIVE},
                {"from": "seat", "to": "reg", "kind": "call", "label": "Enroll{commitment, fee, ...}",
                 "fx": {"reg": 1},
                 "what": _enroll_checks() + " If it refuses, the payment is undone with it.",
                 "sees": "A commitment and rate limit added, and a new root.",
                 "src": SRC_GRANTS},
                *_off_chain(True),
                *_slash(True),
            ]},
        ],
    },
    {
        "id": "rln-private-registration",
        "title": "RLN: registering from a private account",
        "subtitle": "The same handler. Nobody learns who became a member.",
        "actors": RLN_ACTORS,
        "track": RLN_TRACK,
        "scenarios": [
            {"name": "Private seat", "actors": list(RLN_ACTORS),
             "private": ["seat", "pay"], "public": ["reg", "tre"], "rows": [
                {"phase": "On the member's machine", "from": "mem", "to": "mem", "kind": "local",
                 "label": "run Register, prove",
                 "what": "The seat and the payment run inside the member's proof: `Register`, the "
                         "`Transfer` debit, and the outgoing `Credit` and `Enroll`. The wallet "
                         "presents each private sender under a fresh blinded address.",
                 "sees": None, "src": "lez/wallet/src/account_manager.rs"},
                {"phase": "Register, one transaction", "from": "mem", "to": "seq",
                 "kind": "private", "label": "private transaction",
                 "what": "There is no signature: the proof stands in for the member's "
                         "authorization.",
                 "sees": "A proof, seven unlinkable private actions, and the two messages that "
                         "cross to the public side. Not who paid."},
                {"from": "seq", "to": "seq", "kind": "exec", "label": "verify proof",
                 "what": "The sequencer checks the proof. It never sees the member's balance.",
                 "sees": None},
                {"from": "seq", "to": "pay", "kind": "private", "label": "nullifier + commitment",
                 "what": "The member's account is spent and recommitted with the fee deducted.",
                 "sees": "A nullifier and a commitment, unlinkable to the member."},
                {"from": "pay", "to": "tre", "kind": "async", "label": "Credit(fee)",
                 "what": "The credit was emitted inside the proof. The treasury is public and "
                         "declared, so the sequencer runs its handler in this transaction.",
                 "sees": "The treasury receiving the fee from a blinded address.",
                 "src": SRC_NATIVE},
                {"from": "seat", "to": "reg", "kind": "call", "label": "Enroll{commitment, fee, ...}",
                 "fx": {"reg": 1},
                 "what": "`Enroll` crosses from a blinded address, which keeps the program id, so "
                         "`from_own_program()` holds: the fact is proven, not observed. "
                         + _enroll_checks(),
                 "sees": "A commitment and rate limit added, and a new root. Not the payer.",
                 "src": "lee/state_machine/core/src/execution_state.rs"},
                *_off_chain(False),
                *_slash(False),
            ]},
        ],
    },
]


# Escrow, sealed bids, Deep Space Radio, Battleship

SETTLE = "lee/state_machine/src/validated_state_diff/mod.rs"
CIRCUIT_IO = "lee/state_machine/core/src/circuit_io.rs"
ENGINE = "lee/state_machine/core/src/execution_state.rs"



# Escrow ---------------------------------------------------------------------------------------

ESCROW_ACTORS = {
    "alice": ("Alice's wallet", "her machine"),
    "aliceN": ("(Alice, native)", "her balance"),
    "aliceS": ("(Alice, escrow)", "her seat"),
    "mal": ("Mallory's wallet", "his machine"),
    "malS": ("(Mallory, escrow)", "his seat"),
    "seq": SEQ,
    "deal": ("(deal, escrow)", "the deal, public PDA"),
    "dealN": ("(deal, native)", "the payment, same account"),
    "mail": MAIL,
    "bobN": ("(Bob, native)", "his balance"),
    "bob": ("Bob's wallet", "his machine"),
}

ESCROW_TRACK = {"aliceN": {"start": 100}, "dealN": {"start": 0}, "bobN": {"start": 0}}


def _public_open():
    return [
        {"phase": "Open", "from": "alice", "to": "seq", "kind": "public",
         "label": "Open{Alice, Bob, arbiter, 50}",
         "what": "Alice signs a transaction whose root is `Open` to the deal actor, with the three "
                 "account ids, the amount and the seed. The deal account does not exist yet, so the "
                 "transaction carries the program and seed as admission evidence.",
         "sees": "Alice's account, the three account ids, the amount and the seed."},
        {"from": "seq", "to": "deal", "kind": "call", "label": "Open{..}",
         "what": "The handler checks that the seed derives this account and writes the settings "
                 "once. The arbiter is one more address: a person, or a multisig with hidden members.",
         "sees": "The deal's settings: buyer, seller, arbiter and amount."},
        {"phase": "Fund", "from": "alice", "to": "seq", "kind": "public",
         "label": "Transfer{to: deal, 50}",
         "what": "Alice signs a second transaction marking her balance actor. It declares the deal's "
                 "balance actor, so the credit is delivered now.",
         "sees": "Alice's account, the amount and the deal account."},
        {"from": "seq", "to": "aliceN", "kind": "call", "label": "Transfer{to: deal, 50}",
         "fx": {"aliceN": -50},
         "what": "The native token debits Alice, who authorized it by signing.",
         "sees": "Alice's balance going from 100 to 50.", "src": NATIVE},
        {"from": "aliceN", "to": "dealN", "kind": "async", "label": "Credit(50)",
         "fx": {"dealN": 50},
         "what": "The credit reaches the deal's balance actor in the same transaction. "
                 "`from_own_program()` holds because the native token sent it.",
         "sees": "The deal funded with 50.", "src": NATIVE},
    ]


ESCROW_ALL_PUBLIC = {
    "id": "escrow-all-public",
    "title": "Escrow: all public",
    "subtitle": "Alice buys from Bob. Both are ordinary public accounts.",
    "actors": {k: ESCROW_ACTORS[k] for k in
               ("alice", "aliceN", "aliceS", "mal", "malS", "seq", "deal", "dealN", "bobN")},
    "track": ESCROW_TRACK,
    "scenarios": [
        {"name": "Alice releases", "public": ["aliceN", "aliceS", "deal", "dealN", "bobN"],
         "actors": ["alice", "aliceN", "aliceS", "seq", "deal", "dealN", "bobN"], "rows": [
            *_public_open(),
            {"phase": "Release", "from": "alice", "to": "seq", "kind": "public",
             "label": "Release{deal}",
             "what": "Alice signs a transaction whose root is `Release` to her own seat, the escrow "
                     "program's actor on her account, which she marks.",
             "sees": "Alice's account and the release of this deal."},
            {"from": "seq", "to": "aliceS", "kind": "call", "label": "Release{deal}",
             "what": "With no sender, the program plays the seat. It checks `is_authorized()` and "
                     "passes the message on to the deal as a SyncMessage.",
             "sees": "The seat forwarding `Release` to the deal."},
            {"from": "aliceS", "to": "deal", "kind": "call", "label": "Release{deal}",
             "what": "The deal checks `from_own_program()`, so a seat is speaking, and that the "
                     "seat's account is the buyer. A buyer's release pays the seller.",
             "sees": "The deal accepting a release from the buyer's seat.", "src": PROGRAM},
            {"from": "deal", "to": "dealN", "kind": "call", "label": "Transfer{to: Bob, 50} + seed",
             "fx": {"dealN": -50},
             "what": "The deal sends `custody_transfer`: a Transfer to its own balance actor with the "
                     "PDA seed attached. The engine checks that the seed, hashed with the escrow "
                     "program's id, gives the deal account, so the debit is authorized. No key can "
                     "move these funds.",
             "sees": "The deal's balance going from 50 to 0.", "src": NATIVE},
            {"from": "dealN", "to": "bobN", "kind": "async", "label": "Credit(50)",
             "fx": {"bobN": 50},
             "what": "Payouts are AsyncMessages. Bob's balance actor is public and declared, so the "
                     "credit lands in this transaction.",
             "sees": "Bob's balance going from 0 to 50."},
        ]},
        {"name": "Mallory tries to release", "public": ["malS", "deal", "dealN"],
         "actors": ["mal", "malS", "seq", "deal", "dealN"], "rows": [
            {"from": "mal", "to": "seq", "kind": "public", "label": "Release{deal}",
             "what": "Mallory is not a party, but anyone can deliver a message to any program's "
                     "actor on any public account. He signs a release through his own seat.",
             "sees": "Mallory's account and a release of this deal."},
            {"from": "seq", "to": "malS", "kind": "call", "label": "Release{deal}",
             "what": "His seat checks `is_authorized()`, which holds: it is his own seat. It passes "
                     "the message on.",
             "sees": "The seat forwarding `Release`."},
            {"from": "malS", "to": "deal", "kind": "refused", "label": "not yours to decide",
             "what": "A seat of the escrow program is speaking, but its account is neither the "
                     "buyer nor the arbiter. The handler panics and the transaction fails: its state "
                     "changes are dropped, and Mallory still pays the fee.",
             "sees": "A failed transaction from Mallory. The deal still holds 50."},
        ]},
    ],
}


ESCROW_PRIVATE_PARTIES = {
    "id": "escrow-private-parties",
    "title": "Escrow: private buyer and seller",
    "subtitle": "The deal holds only addresses. Each party speaks through a seat.",
    "actors": {k: ESCROW_ACTORS[k] for k in
               ("alice", "aliceN", "aliceS", "seq", "deal", "dealN", "mail", "bobN", "bob")},
    "track": {**ESCROW_TRACK, "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
    "scenarios": [
        {"name": "Alice releases, Bob collects",
         "actors": ["alice", "aliceN", "aliceS", "seq", "deal", "dealN", "mail", "bobN", "bob"],
         "private": ["aliceN", "aliceS", "bobN"], "public": ["deal", "dealN"], "rows": [
            {"phase": "Before", "from": "bob", "to": "seq", "kind": "private",
             "label": "register address B'",
             "what": "Bob picks a fresh blinded address B' for this deal and gives it to Alice. The "
                     "payout will come from a public actor, so B' needs a recovery binding on chain, "
                     "which Bob publishes in a private transaction.",
             "sees": "A newly registered address and its encrypted note. Not whose it is.",
             "src": RECOVERY},
            {"phase": "Open", "from": "alice", "to": "seq", "kind": "private",
             "label": "Open{A', B', arbiter, 50}",
             "what": "Alice's private transaction has a public root: `Open` to the deal, naming her "
                     "own blinded address A', Bob's B' and the arbiter's address.",
             "sees": "The public root: three addresses, the amount and the seed. Not who is behind "
                     "any address."},
            {"from": "seq", "to": "deal", "kind": "call", "label": "Open{..}",
             "what": "The handler checks that the seed derives this account and writes the three "
                     "addresses once.",
             "sees": "A deal between three addresses."},
            {"phase": "Fund", "from": "alice", "to": "alice", "kind": "local",
             "label": "run Transfer, prove",
             "what": "Alice's wallet debits her private balance by 50 and proves it. The Credit to "
                     "the deal's balance actor crosses to the public side.",
             "sees": None},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "fx": {"aliceN": -50},
             "what": "The proof spends her old balance version and commits the new one.",
             "sees": "A proof, unlinkable private actions, and a credit of 50 to the deal from a "
                     "blinded sender address."},
            {"from": "aliceN", "to": "dealN", "kind": "async", "label": "Credit(50)",
             "fx": {"dealN": 50},
             "what": "The deal's balance actor is public and declared, so the sequencer runs its "
                     "handler in this transaction.",
             "sees": "The deal funded with 50."},
            {"phase": "Release", "from": "alice", "to": "alice", "kind": "local",
             "label": "run seat, prove",
             "what": "Alice's witness authorizes her seat. The seat checks `is_authorized()` and "
                     "sends `Release` to the deal, presenting A', the address `Open` recorded. "
                     "Her wallet must keep that factor until the deal ends, which the reference "
                     "wallet does not do: it picks a fresh one per message.",
             "sees": None, "src": PROGRAM},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The seat's run is inside the proof. Its message to the deal is a boundary "
                     "entry, in the clear.",
             "sees": "A proof, padded private actions, and `Release` from A' to the deal.",
             "src": CIRCUIT_IO},
            {"from": "aliceS", "to": "deal", "kind": "call", "label": "Release{deal}",
             "what": "The deal checks `from_own_program()` and that the sender's address is the "
                     "buyer's. It never learns that A' is Alice.",
             "sees": "The buyer's address released the deal."},
            {"from": "deal", "to": "dealN", "kind": "call", "label": "Transfer{to: B', 50} + seed",
             "fx": {"dealN": -50},
             "what": "`custody_transfer` again: the seed authorizes the debit of the deal's balance.",
             "sees": "The deal's balance going from 50 to 0.", "src": ENGINE},
            {"from": "dealN", "to": "mail", "kind": "store", "label": "Credit(50) to B', stored",
             "fx": {"mail": 50},
             "what": "B' is a private address, so the credit becomes a clear publication with the "
                     "recovery note from the binding for B'. With no binding on chain or in this "
                     "transaction, it fails with `UnboundAsyncDestination`.",
             "sees": "The deal's balance actor, the amount 50 and the address B'.", "src": SETTLE},
            {"phase": "Bob, whenever he chooses", "from": "bob", "to": "bob", "kind": "local",
             "label": "pending list, run Credit, prove",
             "what": "Bob's wallet finds the publication through the recovery note. The native "
                     "Credit handler runs with `from` set to the deal's balance actor, and the "
                     "wallet proves it.",
             "sees": None},
            {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The collection's root is the stored message.",
             "sees": "A proof, a nullifier for the message, a commitment and a note. Not which "
                     "account collected."},
            {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the message",
             "fx": {"mail": -50},
             "what": "The message's nullifier is recorded, so it cannot be collected twice.",
             "sees": "A nullifier, unlinkable to the publication."},
            {"from": "seq", "to": "bobN", "kind": "private", "label": "new commitment",
             "fx": {"bobN": 50},
             "what": "Bob's balance advances to 50 as a new commitment. The chain learned the "
                     "amount, the timing and which address ended the deal, never who is behind any "
                     "of them.",
             "sees": "A commitment."},
        ]},
    ],
}


# Sealed-bid auction ---------------------------------------------------------------------------

AUCTION_SEALED_BID = {
    "id": "auction-sealed-bid",
    "title": "A sealed-bid auction",
    "subtitle": "The bid stays in the bidder's private state until the reveal.",
    "actors": {
        "alice": ("Alice's wallet", "her machine"),
        "paddle": ("(Alice, auctions)", "her paddle"),
        "seq": SEQ,
        "auction": ("(auction, auctions)", "the auction, public PDA"),
        "carol": ("Carol's wallet", "anyone"),
    },
    "scenarios": [
        {"name": "Bid, reveal, settle", "actors": ["alice", "paddle", "seq", "auction", "carol"],
         "private": ["paddle"], "public": ["auction"], "rows": [
            {"phase": "Bid", "from": "alice", "to": "alice", "kind": "local",
             "label": "run Bid{auction, 70}, prove",
             "what": "The paddle checks `is_authorized()` and that `from` is none, so only Alice "
                     "commands it. It writes (auction, 70) once to its private state and sends "
                     "`Joined` to the auction under a blinded address P.",
             "sees": None, "src": PROGRAM},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The amount stays in the paddle's state. Only `Joined` crosses to the public "
                     "side.",
             "sees": "A proof, padded private actions, and `Joined` from P to the auction."},
            {"from": "paddle", "to": "auction", "kind": "call", "label": "Joined",
             "what": "The auction accepts `Joined` before the deadline, and only from its own "
                     "program.",
             "sees": "A paddle joined, at this time. Not who, not the amount."},
            {"from": "alice", "to": "paddle", "kind": "refused", "label": "Bid{auction, 90}",
             "what": "A later bid from the same paddle fails: `write_once` panics when the state "
                     "already holds something different. No proof of it exists.",
             "sees": None, "src": PROGRAM},
            {"phase": "Reveal, after the deadline", "from": "alice", "to": "alice",
             "kind": "local", "label": "run RevealBid, prove",
             "what": "The paddle reads (auction, 70) from its own state and sends `Reveal` with "
                     "that amount, again from P, which needs a client that reuses P's factor (the "
                     "reference wallet picks a fresh one per message). Alice cannot pick a different amount: the paddle's "
                     "code reads it inside the proof.",
             "sees": None},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "There is no commitment to open and no salt. The auction trusts the amount "
                     "because of who sent it.",
             "sees": "A proof and `Reveal{amount: 70}` from P."},
            {"from": "paddle", "to": "auction", "kind": "call", "label": "Reveal{amount: 70}",
             "what": "The auction accepts `Reveal` after the deadline, from its own program, and "
                     "records 70 under the pseudonym P, provided `Reveal` comes from the address that "
                     "sent `Joined`, which needs a client that reuses one blinding factor. A paddle "
                     "that never reveals is not counted.",
             "sees": "That paddle bid 70."},
            {"phase": "Settle", "from": "carol", "to": "seq", "kind": "public", "label": "Settle",
             "what": "Anyone pokes the auction with a signed transaction.",
             "sees": "Carol's account and the poke."},
            {"from": "seq", "to": "auction", "kind": "call", "label": "Settle",
             "what": "The highest revealed amount wins.",
             "sees": "Highest bid 70, won by the pseudonym P. Never who the bidders are."},
        ]},
    ],
}


# Deep Space Radio -----------------------------------------------------------------------------

RADIO_MESSAGES = {
    "id": "radio-messages",
    "title": "Deep Space Radio",
    "subtitle": "Ships are private. Radio is a sealed message. Docking is the only reveal.",
    "actors": {
        "alice": ("Alice's wallet", "her machine"),
        "shipA": ("(Alice, space)", "her ship"),
        "seq": SEQ,
        "mail": MAIL,
        "shipB": ("(Bob, space)", "his ship"),
        "bob": ("Bob's wallet", "his machine"),
        "station": ("(station, space)", "a station, public PDA"),
    },
    "track": {"shipA": {"start": 10, "fmt": "cargo {}"}, "shipB": {"start": 0, "fmt": "cargo {}"},
              "mail": {"start": 0, "fmt": "{} waiting", "zero": "empty"}},
    "scenarios": [
        {"name": "Move, radio, receive, dock",
         "actors": ["alice", "shipA", "seq", "mail", "shipB", "bob", "station"],
         "private": ["shipA", "shipB"], "public": ["station"], "rows": [
            {"phase": "Move", "from": "alice", "to": "alice", "kind": "local",
             "label": "run Move{to, now}, prove",
             "what": "The ship checks that the captain commands it, and that the distance since the "
                     "last move fits `elapsed * MAX_SPEED`. A move that breaks the speed limit cannot "
                     "be proven. The handler sets a validity window starting at `now`.",
             "sees": None},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The ship's old version is spent and its new position committed.",
             "sees": "A proof, unlinkable notes, and the validity window. Not from where, not to "
                     "where.", "src": CIRCUIT_IO},
            {"phase": "Radio", "from": "alice", "to": "alice", "kind": "local",
             "label": "run Radio{to: Bob, 3}, prove",
             "what": "The ship removes 3 from its cargo and sends `Signal` to Bob's ship as an "
                     "AsyncMessage. Alice's wallet seals it to Bob, which needs his public keys "
                     "(`seal_message`).",
             "sees": None, "src": SEALING},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "fx": {"shipA": -3},
             "what": "One proof covers the cargo change and the sealed message.",
             "sees": "A proof, unlinkable notes and a sealed message."},
            {"from": "shipA", "to": "mail", "kind": "sealed", "label": "sealed Signal{text, 3}",
             "fx": {"mail": 1},
             "what": "The message is stored as a commitment and a note only Bob can decrypt. It needs "
                     "no recovery binding. Uncollected cargo drifts in space.",
             "sees": "A commitment and an encrypted note. Not the sender, the receiver, the text or "
                     "the cargo."},
            {"phase": "Receive, when Bob chooses", "from": "bob", "to": "bob", "kind": "local",
             "label": "read Signal, run it, prove",
             "what": "Bob's wallet decrypts the message; listening is free. If he collects, the "
                     "`Signal` arm runs with `from` set to the address Alice's ship presented, checks "
                     "`from_own_program()`, and adds the cargo. `wallet pending receive` runs it with "
                     "the game program loaded from its deployment.",
             "sees": None, "src": PROGRAM},
            {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The collection's root is the stored message.",
             "sees": "A proof, a nullifier for the message and unlinkable notes."},
            {"from": "seq", "to": "mail", "kind": "private", "label": "nullify the message",
             "fx": {"mail": -1},
             "what": "The message cannot be collected twice.",
             "sees": "A nullifier, unlinkable to the publication."},
            {"from": "seq", "to": "shipB", "kind": "private", "label": "new commitment",
             "fx": {"shipB": 3},
             "what": "Bob's ship now carries 3 more.",
             "sees": "A commitment. Not the cargo taken aboard."},
            {"phase": "Dock", "from": "bob", "to": "bob", "kind": "local",
             "label": "run Dock{station}, prove",
             "what": "The ship reads its own position and sends `Docking{at}` to the station as a "
                     "SyncMessage, under call sign K7, a blinded address. It cannot lie: `at` is "
                     "read from its state inside the proof.",
             "sees": None},
            {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The docking message crosses to the public side as a boundary entry.",
             "sees": "A proof and `Docking{at}` from K7 to the station."},
            {"from": "shipB", "to": "station", "kind": "call", "label": "Docking{at}",
             "what": "The station checks `from_own_program()` and that `at` is its location, then "
                     "adds the call sign to its docked list.",
             "sees": "Call sign K7 docked at this station. Not which ship, where it came from, or "
                     "what it carries."},
        ]},
    ],
}


# Battleship -----------------------------------------------------------------------------------

def _place(wallet, board, who):
    return [
        {"from": wallet, "to": wallet, "kind": "local", "label": "run Place{game, fleet}, prove",
         "what": f"{who}'s board checks that the owner commands it and that the fleet is legal, "
                 "writes the match and the fleet once, and sends `Joined` to the match from a "
                 "blinded address. The wallet must keep that factor for the whole game, which the "
                 "reference wallet does not do: it picks a fresh one per message.",
         "sees": None, "src": PROGRAM},
        {"from": wallet, "to": "seq", "kind": "private", "label": "private transaction",
         "what": "The fleet stays in the board's private state.",
         "sees": "A proof, unlinkable notes, and `Joined` from a board address."},
        {"from": board, "to": "match", "kind": "call", "label": "Joined",
         "what": "The match checks `from_own_program()` and pins this address to a free seat. "
                 "From now on it accepts messages only from the two pinned addresses.",
         "sees": "A board address takes a seat. Never the fleet."},
    ]


BATTLESHIP_SHOT = {
    "id": "battleship-shot",
    "title": "Battleship: one shot",
    "subtitle": "The answer is computed from the hidden fleet, inside the proof.",
    "actors": {
        "alice": ("Alice's wallet", "her machine"),
        "boardA": ("(Alice, battleship)", "her board"),
        "seq": SEQ,
        "match": ("(match, battleship)", "the referee, public PDA"),
        "boardB": ("(Bob, battleship)", "his board"),
        "boardB2": ("(spare, battleship)", "Bob's other board"),
        "bob": ("Bob's wallet", "his machine"),
    },
    "scenarios": [
        {"name": "Place, fire, answer",
         "actors": ["alice", "boardA", "seq", "match", "boardB", "bob"],
         "private": ["boardA", "boardB"], "public": ["match"], "rows": [
            {**_place("alice", "boardA", "Alice")[0], "phase": "Place"},
            *_place("alice", "boardA", "Alice")[1:],
            *_place("bob", "boardB", "Bob"),
            {"phase": "Fire", "from": "alice", "to": "alice", "kind": "local",
             "label": "run Fire{at: C4}, prove",
             "what": "Alice's board checks the owner and sends `Shot{at: C4}` to the match, from "
                     "the address it joined with.",
             "sees": None},
            {"from": "alice", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The shooter's fleet is not involved.",
             "sees": "A proof and `Shot{at: C4}` from the shooter's board address."},
            {"from": "boardA", "to": "match", "kind": "call", "label": "Shot{at: C4}",
             "what": "The match checks that this is the shooter's pinned address and records C4 "
                     "as the pending shot.",
             "sees": "A shot at C4."},
            {"phase": "Answer, one transaction", "from": "bob", "to": "bob", "kind": "local",
             "label": "dry run, prove the board",
             "what": "The match cannot push a shot into a private board, so Bob's board asks. The "
                     "wallet dry-runs the whole conversation, then proves the board's two runs: "
                     "`Answer` and the `Incoming` reply. Bob does not choose `hit`.",
             "sees": None},
            {"from": "bob", "to": "seq", "kind": "private", "label": "private transaction",
             "what": "The boundary lists three crossings in order. The sequencer runs the match's "
                     "two runs and compares each crossing with the next boundary entry; a mismatch "
                     "fails the transaction.",
             "sees": "A proof and three boundary messages in the clear.", "src": CIRCUIT_IO},
            {"from": "boardB", "to": "match", "kind": "call", "label": "WhatWasFired",
             "what": "The match checks that this is the defender's pinned address.",
             "sees": "The defender's board address asking for the pending shot."},
            {"from": "match", "to": "boardB", "kind": "call", "label": "Incoming{at: C4}",
             "what": "The match replies in the same transaction. On the board's side this reply "
                     "was an assumption in the proof, which the sequencer now confirms. The board "
                     "checks that `from` is its match.",
             "sees": "`Incoming{at: C4}` to the defender's board address."},
            {"from": "boardB", "to": "match", "kind": "call", "label": "Result{C4, hit: true}",
             "what": "The board computed `hit` from its stored fleet. A proof of any other answer "
                     "does not exist.",
             "sees": "C4: hit."},
            {"from": "match", "to": "match", "kind": "exec", "label": "record, swap turns",
             "what": "The match records the result and makes Bob the shooter.",
             "sees": "The result recorded and the turn swapped. Never a fleet."},
        ]},
        {"name": "Answering from another board",
         "actors": ["match", "boardB2", "bob"],
         "private": ["boardB2"], "public": ["match"], "rows": [
            {"from": "bob", "to": "bob", "kind": "local", "label": "dry run from another board",
             "what": "Bob owns a second private account whose board holds a fleet with no ship on "
                     "C4. He tries to answer from it.",
             "sees": None},
            {"from": "boardB2", "to": "match", "kind": "refused", "label": "WhatWasFired",
             "what": "This board presents a different address. The match asserts that the sender is "
                     "the defender's pinned address and panics, so the conversation fails and no "
                     "answer exists. The seat is what makes the fleet the same fleet. The dry run "
                     "stops here, so the wallet submits nothing.",
             "sees": None},
        ]},
    ],
}


_ALL = {d['id']: d for d in [*TOKENS, *DONATIONS, *REQUESTS, *MULTISIG, *STREAMS, *CHANNELS, *VOTING, *CREDENTIALS, *RLN,
                              ESCROW_ALL_PUBLIC, ESCROW_PRIVATE_PARTIES, AUCTION_SEALED_BID, RADIO_MESSAGES, BATTLESHIP_SHOT]}
# Catalog order, so the data file reads in the order of the book.
DIAGRAMS = tuple(_ALL[i] for i in (
    "donations-mailbox",
    "requests-accept",
    "requests-public-requester",
    "multisig-all-public",
    "multisig-hidden-members",
    "multisig-hidden-vault-public-members",
    "multisig-hidden-vault",
    "tokens-four-transfers",
    "streams-all-public",
    "streams-private-recipient",
    "channels-all-public",
    "channels-one-way",
    "voting-anonymous",
    "voting-public-voter",
    "credentials-public-holder",
    "credentials-show",
    "rln-lifecycle",
    "rln-private-registration",
    "escrow-all-public",
    "escrow-private-parties",
    "auction-sealed-bid",
    "radio-messages",
    "battleship-shot",
))
