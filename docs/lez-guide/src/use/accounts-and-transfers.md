# Accounts and transfers

Moving native tokens between accounts, at every combination of public and private.

The transcripts below were captured on a local devnet at `e8ed73107`. Your ids and block heights will differ, and the heights here jump where the session paused. Two things are elided and nothing else is changed: every send prints a third line, `Transaction data is <the whole transaction, Debug-formatted>`, which runs to tens of thousands of characters and can be suppressed with `SUPPRESS_VERBOSE_PRINTS`; and viewing keys, which are 1184 bytes, are cut short with `…`.

The flag table below is the surface of `lez/wallet/src/cli/programs/native_token_transfer.rs`.

## Making accounts

A wallet with no store sets one up on the first command, and starts synced at the chain tip rather than at genesis:

```
$ wallet account import public --private-key 7f273098f25b71e6c005a9519f2678da8d1c7f01f6a27778e2d9948abdf901fb
Persistent storage not found, need to execute setup
New wallet starts synced at block 20
Imported public account Public/CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r
```

That key is one of the two the `wallet-import-test-accounts` recipe in the `Justfile` imports, and on a local devnet it is where your first tokens come from: a fresh account cannot fund its own first transaction. Starting at the tip means nothing before block 20 is ever scanned, and [Reading the chain](reading-the-chain.md) covers the ways back.

```
$ wallet account new public --label alice
Generated new account with account_id Public/2KJUHks1AikrxeZkRXRtQvzdJfoV3mnAp777Q4a4p5CY at path /0
With pk 9a5378d3028bb3e4c85e8dae8b06082b1652f907a7d1a11a70934b25a658cc95

$ wallet account new private --label bob-private
Generated new account with account_id Private/8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav at path /0
With npk 8399b06a49b387da275550622c4bee263b1fe62abb53e7eb811e5ec42d809945
With vpk 12c1730e041896596a4cd479c798a…

$ wallet account list
Public/CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r
/0 Public/2KJUHks1AikrxeZkRXRtQvzdJfoV3mnAp777Q4a4p5CY [alice]
/ Public/GCRPgm7UZXQ6A51hhuYs65L8CSKNvoDLjEabPmJ9Kg45
/ Private/AWRNnFANwA84AK7wpaM55ETrr6p8GLn8WEpiDLVgv3Zw
/0 Private/8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav [bob-private]
```

The leading token is the derivation path the account came from, blank for an imported key. A label is unique across the wallet and usable anywhere an account id is, including `--to` and `--account-id`, though not in `--fee-payer`.

## Sending

```bash
wallet auth-transfer send --from <account> --amount <n> <recipient flags>
```

| Recipient | Flag | What it takes |
|---|---|---|
| Any public account, or a private one this wallet owns | `--to` | a base58 account id with its `Public/` or `Private/` prefix, or a label. A `Public/` id needs no ownership; a `Private/` one does, because the wallet has to witness it |
| Someone else's private account | `--to-npk` and `--to-vpk` | the nullifier public key as 32-byte hex, and the ML-KEM-768 viewing key as hex, 1184 bytes |
| Someone else's private account, from a file | `--to-keys` | a path to a keys file holding npk and vpk on separate lines. Replaces the two flags above |
| A public account that has never been used | `--to-pk` | the recipient's public key |

`--from` and `--amount` are always required. `--to-keys` conflicts with `--to-npk` and `--to-vpk`, and `--to-pk` conflicts with all the others, both enforced by the argument parser. That `--to` and the key pair are different patterns is checked when the recipient is resolved instead: use `--to` for an account this wallet owns, and the keys for anyone else's.

`--to` also accepts a BIP-32 key path, but only written with a leading `m/`; anything else is read as a label, so copying a `/0` out of `account list` fails with `No account found for label '/0'`. A key path resolves through a connected Keycard, prompts for its PIN, and always names a public account.

## Pricing it first

Any command takes `--dry-run`, which simulates and reports instead of sending. For a public transaction:

```
$ wallet --dry-run auth-transfer send --from Public/CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r --to alice --amount 500000
Dry run: nothing sent
  fee payer:        CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r
  declared gas:     2000000
  metered cycles:   0
  wire bytes:       544
  base fees:        exec 8 / stor 8 (height 20)
  fee at head:      4352 (tip 0)
  action:           applies
```

`action` is the line to read: it says `applies`, or `REVERTS` with a reason, and a reverting transaction still pays.

## Public to public

One transaction, no proof:

```
$ wallet auth-transfer send --from Public/CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r --to alice --amount 500000
Transaction hash is 8a5de49dfa3029a26b6c8a1b47d88361e6424f49bf15305121aef8270e9a5ebf
Transaction is included in block 21

$ wallet account get --scope balance --account-id alice
Label: alice
Balance 500000, nonce 0
```

Alice's nonce stays 0 because only the accounts that signed advance it, and she only received.

## Shielding into a private account you own

This is a privacy-preserving transaction, so it takes noticeably longer and costs considerably more. Price it first:

```
$ wallet --dry-run auth-transfer send --from Public/CbgR6tj5... --to bob-private --amount 20000000 --fee-payer 8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
Dry run: nothing proven or sent
  public cycles:  0
  base fees:      exec 8 / stor 8 (height 22)
  fee at head:    5070616
  headroom:       5 blocks, up to exec 13 / stor 13 (8239751)
  reserve:        5070616 (surplus refunded)
  fee payer:      8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
  claims:         0 pending credit(s), 0 to the payer
  refund to:      the payer's alias
```

Three lines in that output decide whether the command works at all.

The fee is paid by a private account, not by `--from`. Shielding into a fresh private account makes the recipient the payer, paying out of what the transaction credits it, which is why `--fee-payer` is given here and why the amount has to exceed the fee. `--fee-payer` takes a bare base58 id: no prefix, no label.

`reserve` is what is actually held, and it is not always the fee at head. It is priced with headroom, five blocks of the steepest climb past the quote by default, so a payer can need closer to the `headroom` figure than the `fee at head` one. `--fee-headroom BLOCKS` changes it.

`claims` is the wallet sweeping your own pending credits into the transaction, which can be what makes a reserve affordable. See [Pending messages](pending-messages.md).

```
$ wallet auth-transfer send --from Public/CbgR6tj5... --to bob-private --amount 20000000 --fee-payer 8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
Transaction hash is aaf3a48e1225163b657329974945ab7fe3e7244fc68d3287e3d1c8a329525c36
Transaction is included in block 23

$ wallet account sync-private --yes
Latest block is 24
Syncing to block 24. Blocks to sync: 4
Synced to block 24 in 36.722667ms

$ wallet account get --scope balance --account-id bob-private
Label: bob-private
Balance 14929384, nonce 71407114388232677362369789800084358673
```

14,929,384 is 20,000,000 less the 5,070,616 reserve. A surplus comes back only when it is over 1,000,000; below that it is kept as a tip.

The sync is not optional before reading a private account, and `--yes` is there because it asks first when the scan is long. A script never blocks on that prompt: the confirmation returns true when it is not attached to a terminal.

That nonce is not a counter. A private account's nonce is derived by hashing, so it is a large number that changes unpredictably with each update and says nothing about how often the account has been used.

## Paying a private account you do not own

The recipient exports their keys, in their own wallet:

```
$ wallet account show-keys --account-id Private/GHCLMKFFdM2AXtFonkjtHfmeLdqyqnbv3UZUyMd2G89t
f0f7874cdae03bada93ff76a4b3a36ab2e4d4a66afb7bf890b0ea3342f
73ca0e362672dcd75ac59cc6ebc96849840c7365…
```

Two lines, npk then vpk, 64 and 2368 hex characters. Redirect it to a file and send that file to whoever is paying you; it is what `--to-keys` takes. `show-keys` works only for private accounts.

A private account id is `SHA256(prefix ‖ npk ‖ vpk)`, so one key pair is exactly one regular private account. There is no identifier to choose; material written for the `v0.3.x` releases describes a 32-byte one that diversified them, and it was removed.

This is the case with the most preconditions, because it is a privacy-preserving transaction on the sender's side too. The sender needs a private account that can cover the reserve, and automatic selection refuses a payer whose balance is under the headroom figure even when it clears the fee at head, failing with `Privacy-preserving transaction has no private account to pay its fee`. Naming the payer, and letting the sweep top it up, is what gets past that:

```
$ wallet --dry-run auth-transfer send --from Public/CbgR6tj5... --to-keys dave.keys --amount 20000000 --fee-payer 8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
Dry run: nothing proven or sent
  public cycles:  0
  base fees:      exec 8 / stor 8 (height 64)
  fee at head:    5070616
  headroom:       5 blocks, up to exec 13 / stor 13 (8239751)
  reserve:        8239751 (surplus refunded)
  fee payer:      8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
  claims:         1 pending credit(s), 3169135 to the payer

$ wallet auth-transfer send --from Public/CbgR6tj5... --to-keys dave.keys --amount 20000000 --fee-payer 8RrwxTFUPdAgwqwab8CMkWon7G5VA9S6rnxzxUp5yDav
Transaction hash is 8f5727f4524ce8dceb6ce11840f365f38eacc87eb43dcbf9bac335faa86a72cf
Transaction is included in block 66
```

Note the reserve there: 8,239,751 rather than the 5,070,616 fee at head, and a payer holding 6,689,633 was refused for exactly that gap until the swept credit covered it.

The credit itself cannot be applied, because only the account's owner can produce the proof that advances it. So it is stored on chain and waits. The recipient collects it:

```
$ wallet pending list
Latest block is 67
Syncing to block 67. Blocks to sync: 7
Synced to block 67 in 76.93175ms
Message 60: to GHCLMKFFdM2AXtFonkjtHfmeLdqyqnbv3UZUyMd2G89t at program 11111111111111111111111111111111, from CbgR6tj5kWx5oziiFptM7jMvrQeYY3Mzaao6ciuhSr2r at program 11111111111111111111111111111111, 17 bytes

$ wallet pending receive --position 60 --fee-payer GHCLMKFFdM2AXtFonkjtHfmeLdqyqnbv3UZUyMd2G89t
Latest block is 67
Transaction hash is cfa505eed61e8697acdfc734cdf6d9156e3efbac685d8176ec5840aa0f152c09
Transaction is included in block 68

$ wallet account sync-private --yes
Latest block is 69
Syncing to block 69. Blocks to sync: 2
Synced to block 69 in 16.222125ms

$ wallet account get --scope balance --account-id Private/GHCLMKFFdM2AXtFonkjtHfmeLdqyqnbv3UZUyMd2G89t
Label: dave
Balance 14929384, nonce 192367798905036334187483368487063746859
```

`--position` takes the number `pending list` prints, which is the message's position in the chain-wide mailbox. It is not an index into your own list, so the first message you are shown is almost never at position 0, and one that is not yours fails with `No pending message at this position`.

Collecting is itself a privacy-preserving transaction, so the recipient pays a reserve too, out of the credit being collected. Which is why paying a stranger has to clear the fee twice over to be worth doing.

## Reading the result

```bash
wallet account get --scope balance --account-id Public/<id>
wallet account sync-private --yes
wallet account get --scope balance --account-id Private/<id>
```

The sync must come first for a private account. [Reading the chain](reading-the-chain.md) covers the rest.

## What is still missing here

What a failed transfer looks like, and the private-to-private combination, where the sender pays proving time on both sides.
