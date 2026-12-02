# Accounts and transfers

Moving native tokens between accounts, at every combination of public and private.

The transcripts below were captured on a local devnet at `d81e637aa`, except the public dry run, recaptured later on a standalone sequencer when the wallet began printing its fee lines. Your ids and block heights will differ, and the heights here jump where the session paused. Two things are elided and nothing else is changed: every send prints a third line, `Transaction data is <the whole transaction, Debug-formatted>`, which runs to tens of thousands of characters and can be suppressed with `SUPPRESS_VERBOSE_PRINTS`; and viewing keys, which are 1184 bytes, are cut short with `…`.

The flag table below is the surface of `lez/wallet/src/cli/programs/native_token_transfer.rs`.

## Making accounts

A wallet with no store sets one up on the first command, and starts synced at the chain tip rather than at genesis:

```
$ wallet account import public --secret 10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d
Persistent storage not found, need to execute setup
New wallet starts synced at block 22
Imported public account Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain
```

That secret is one of the two the `wallet-import-test-accounts` recipe in the `Justfile` imports, and it changes with the devnet's genesis, so take it from the recipe rather than from here, and on a local devnet it is where your first tokens come from: a fresh account cannot fund its own first transaction. Starting at the tip means nothing before block 22 is ever scanned, and [Reading the chain](reading-the-chain.md#scanning-from-genesis) covers the ways back.

```
$ wallet account new public --label alice
Generated new account with account_id Public/2wVCroZMktk9AiXnoum4zhZABxrGrFNfH2sMbQPigMUK at path /0
With initial key 000b801cd3c10935026199bfe4714b96c7835626a6c51ae166bcbff30af6ca37de

$ wallet account new private --label bob-private
Generated new account with account_id Private/YeJGB32itVaAGNBDWRCWsbYDgYkjuM8ck16SaRJDtKq at path /0
With npk 7972829f024b2d557461b1c9327af5df3cc1b722da26dc44749c5eca80e39690
With vpk 9cf468cf5c4cd2014226e804179…

$ wallet account list
Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain
/0 Public/2wVCroZMktk9AiXnoum4zhZABxrGrFNfH2sMbQPigMUK [alice]
/ Public/CQTkqXve5aZDXdS3SaLJeYXTWCvbtFTNmYw7Ube4eDjA
/ Private/93tFbzLqybuNUAsEE9TajiZ9F2pjnPVdizmiuWziyDCK
/0 Private/YeJGB32itVaAGNBDWRCWsbYDgYkjuM8ck16SaRJDtKq [bob-private]
```

The leading token is the derivation path the account came from, blank for an imported key. A label is unique across the wallet and usable anywhere an account id is, including `--to` and `--account-id`, though not in `--fee-payer`, which wants a prefixed id. A public account is created with an initial key, which is what admits it the first time it is used.

## Sending

```bash
wallet auth-transfer send --from <account> --amount <n> <recipient flags>
```

| Recipient | Flag | What it takes |
|---|---|---|
| Any public account, or a private one this wallet owns | `--to` | a base58 account id with its `Public/` or `Private/` prefix, or a label. A `Public/` id needs no ownership; a `Private/` one does, because the wallet has to witness it |
| Someone else's private account | `--to-npk` and `--to-vpk` | the nullifier public key as 32-byte hex, and the ML-KEM-768 viewing key as hex, 1184 bytes |
| Someone else's private account, from a file | `--to-keys` | a path to a keys file holding npk and vpk on separate lines. Replaces the two flags above |
| A public account that has never been used | `--to-initial-key` | the recipient's initial key, which is what admits an account the first time it is used |

`--from` and `--amount` are always required. `--to-keys` conflicts with `--to-npk` and `--to-vpk`, and `--to-initial-key` conflicts with all the others, both enforced by the argument parser. That `--to` and the key pair are different patterns is checked when the recipient is resolved instead: use `--to` for an account this wallet owns, and the keys for anyone else's.

`--to` also accepts a BIP-32 key path, but only written with a leading `m/`; anything else is read as a label, so copying a `/0` out of `account list` fails with `` No account found for label `/0` ``. A key path names a Keycard account, and every command that takes one fails with `Keycard accounts are not supported: a Keycard key cannot rotate`.

## Pricing it first

Any command takes `--dry-run`, which simulates and reports instead of sending. For a public transaction:

```
$ wallet --dry-run auth-transfer send --from Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain --to alice --amount 500000
Dry run: nothing sent
  fee payer:        7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain
  declared gas:     0
  metered cycles:   0
  wire bytes:       621
  base fees:        exec 8 / stor 8 (height 3)
  fee at head:      4968 (tip 0)
  reserve at head:  4968 (max fee 8073)
  signer authority: 7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain under 11111111111111111111111111111111
  action:           applies
```

`action` is the line to read: it says `applies`, or `REVERTS` with a reason, and a reverting transaction still pays. `--allow-revert` sends one anyway. `signer authority` names which actor the signature authorizes, under which program, which is the grant the transaction mints.

## Public to public

One transaction, no proof:

```
$ wallet auth-transfer send --from Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain --to alice --amount 500000
Transaction hash is f08765ec784e5ef6ff0794bdec54c7ba2d384c5e163e8be4fdb6e3a43852e62a
Transaction is included in block 23

$ wallet account get --scope balance --account-id alice
Label: alice
Balance 500000, nonce 0
```

Alice's nonce stays 0 because only the accounts that signed advance it, and she only received.

## Shielding into a private account you own

This is a privacy-preserving transaction, so it takes noticeably longer and costs more. Price it first, and name who pays:

```
$ wallet --dry-run auth-transfer send --from Public/7VDm7YRP... --to bob-private --amount 20000000 --fee-payer Public/7VDm7YRP...
Dry run: nothing sent
  fee payer:        7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain
  declared gas:     409764
  metered cycles:   0
  wire bytes:       235661
  base fees:        exec 8 / stor 8 (height 25)
  fee at head:      5163400 (tip 0)
  reserve at head:  5163400 (max fee 8390525)
  signer authority: 7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain under 11111111111111111111111111111111
  action:           applies
```

`--fee-payer` decides who pays, and it takes a prefixed id. Left out, the wallet chooses. An owned private account that holds the fee pays it, even one the transaction does not mention; only when none does is it the public signer, which is what happens here, on a wallet whose one private account is still empty. Name the payer when it matters which.

`Public/<id>` has the public signer declare and pay the fee. That is the easy case and usually what you want when shielding, because the private account you are paying into does not exist yet and so holds nothing.

`Private/<id>` has an owned private account pay from inside the proof. For a shield it must already hold the fee, because a shield's public part can fail, and the fee fallback that pays for that failure has to fit in what the account held before, so the wallet refuses up front: `Fee payer <id> holds 0, short of the fee of 5174824: fund it first, or have a public signer pay the fee`. Collecting a stored message is the exception, and the next section shows why.

`fee at head` is the fee now; `reserve at head` is what gets held, with the `max fee` it is capped at after headroom. `--fee-headroom` moves that, `--max-fee` caps it, and `--tip` adds to it.

```
$ wallet auth-transfer send --from Public/7VDm7YRP... --to bob-private --amount 20000000 --fee-payer Public/7VDm7YRP...
Transaction hash is e0e69ea0e1dfe01ad2bcba1b587b73783fc93592d69c1e91cc149ef9d7bea79a
Transaction is included in block 28

$ wallet account sync-private --yes
Latest block is 29
Syncing to block 29. Blocks to sync: 5
Synced to block 29 in 45.763916ms

$ wallet account get --scope balance --account-id bob-private
Label: bob-private
Balance 20000000, nonce 54714446476954508813235880172123505360
```

The full 20,000,000 arrives, because the public signer paid the fee out of its own balance rather than out of the credit. Had a private account paid, the balance would be the amount less its reserve.

The sync is not optional before reading a private account, and `--yes` is there because it asks first when the scan is long. A script never blocks on that prompt: the confirmation returns true when it is not attached to a terminal.

That nonce is not a counter. A private account's nonce is derived by hashing, so it is a large number that changes unpredictably with each update and says nothing about how often the account has been used.

## Paying a private account you do not own

The recipient exports their keys, in their own wallet:

```
$ wallet account show-keys --account-id Private/265rYQM792Z5G2Fzf7jRTgmCZTnT2CzCA5a3stjBRY1W
a8046f9bc12ee0d4f0ff91dcb09f65289e165edeb40cd9f283ee2a3cd73bfa72
f0107e0a183184fac624394d3bf826c0b70e9ce23e84410244079e27778bcb48…
```

Two lines, npk then vpk, 64 and 2368 hex characters. Redirect it to a file and send that file to whoever is paying you; it is what `--to-keys` takes. `show-keys` works only for private accounts.

A private account id is `SHA256(prefix ‖ npk ‖ vpk)`, so one key pair is exactly one regular private account. There is no identifier to choose; material written for the `v0.3.x` releases describes a 32-byte one that diversified them, and it was removed.

The sender pays as before, with the public signer covering the fee:

```
$ wallet auth-transfer send --from Public/7VDm7YRP... --to-keys dave.keys --amount 20000000 --fee-payer Public/7VDm7YRP...
Transaction hash is 52cad0d899c6df1dd4ebad96312dc3f48f318072427158f26b74dba28122f65d
Transaction is included in block 36
```

The credit cannot be applied, because only the account's owner can produce the proof that advances it. So it is stored on chain and waits. The recipient collects it:

```
$ wallet pending list
Latest block is 37
Syncing to block 37. Blocks to sync: 2
Synced to block 37 in 22.572667ms
Message 19: to 265rYQM792Z5G2Fzf7jRTgmCZTnT2CzCA5a3stjBRY1W at program 11111111111111111111111111111111, from 7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain at program 11111111111111111111111111111111, 17 bytes

$ wallet pending receive --position 19 --fee-payer Private/265rYQM792Z5G2Fzf7jRTgmCZTnT2CzCA5a3stjBRY1W
Latest block is 37
Transaction hash is 93a1598c3222ff4adca90c51b59651ea7f6ddf152cb24c8a7df17a94ba3c696c
Transaction is included in block 38

$ wallet account sync-private --yes
Latest block is 39
Syncing to block 39. Blocks to sync: 2
Synced to block 39 in 18.735208ms

$ wallet account get --scope balance --account-id Private/265rYQM792Z5G2Fzf7jRTgmCZTnT2CzCA5a3stjBRY1W
Label: dave
Balance 14829672, nonce 296197159399728484730127573470210145222
```

Note what happened there. Dave's account held nothing, and it still paid its own fee: 20,000,000 less 5,170,328 is the 14,829,672 shown. A shield into an empty account cannot do that, and this can. The fee runs after the transaction's root, and here the root is the collected message, so its credit is already in the account when the fee is assessed. A shield's credit is also there by then, but its public part can fail, so the wallet keeps the reserve within what the payer held before; a collection does nothing publicly except pay the fee, so the wallet lets the payer pay out of what it receives.

`--position` takes the number `pending list` prints, which is the message's leaf position in the commitment tree, which it shares with account commitments. It is not an index into your own list, so the first message you are shown is almost never at position 0, and one that is not yours fails with `No pending message at this position`.

So a payment to a stranger costs two fees in total, one on each side, and the recipient's comes out of what they were sent.

## Reading the result

```bash
wallet account get --scope balance --account-id Public/<id>
wallet account sync-private --yes
wallet account get --scope balance --account-id Private/<id>
```

The sync must come first for a private account. [Reading the chain](reading-the-chain.md) covers the rest.

## What is still missing here

What a failed transfer looks like, and the private-to-private combination, where the sender pays proving time on both sides.
