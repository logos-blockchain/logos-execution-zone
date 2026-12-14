# Clock upgrade on testnet 0404 (PR 1181)

> [!NOTE]
> This is the procedure followed to deploy the clock upgrade on testnet 0404 on 2026-12-14. It's written as instructions, but it has already been carried out: the upgrade was scheduled to activate at block 18500, and the trace at the end records the commands that were run.
>
> | Step | Transaction hash | Block | Fee |
> |---|---|---|---|
> | Write seg-2 (`Ev1CRb…`) | `2a37f49ee5a6d8b70e4d8edfc2ee4f35b4cfda21145d90b12079cedcf66c669e` | 17526 | 327,816 |
> | Write seg-1 (`3w1N2k…`) | `eab6ef00ab8be8f9bbf618b4654064768e7d0275d37a4eb92d8182daed733d60` | 17532 | 1,114,288 |
> | Write seg-0 (`GRNuTn…`) | `1748209b0af9bd8e2fa666aa645bf07ca24c663baf301edd7c59672224195eec` | 17534 | 1,578,960 |
> | `Schedule`, built by the producer | `bf9b53f67f31613ce86e0449c52b63bc30b066a9e5fcc6d7017c0e03c7e1ee69` | 17559 | none (system transaction) |
> | `Apply`, built by the producer | `1fe1b8af34138dfa5edd0c46ebd4a989673897fd72fab210de6c384b54bfc7b9` | 18500 | none (system transaction) |
>
> Each one can be looked up by hash with the `lez_rpc` helper from step 0; `getTransaction` returns the transaction and its block, and `getTransactionReceipt` its outcome (`"success":true` for all five):
>
> ```bash
> lez_rpc getTransaction '{"tx_hash":"bf9b53f67f31613ce86e0449c52b63bc30b066a9e5fcc6d7017c0e03c7e1ee69"}'
> lez_rpc getTransactionReceipt '{"tx_hash":"bf9b53f67f31613ce86e0449c52b63bc30b066a9e5fcc6d7017c0e03c7e1ee69"}'
> ```

Switches the `clock` system program on channel 0404 to the build at commit `c41ce9a66` of `system-programs/v0.4` (the merge of PR 1181), where a clock read returns every grant the reader lent, not just the reader's own. Everything here uses stock v0.4.1 binaries, `curl`, `python3`, `openssl` (3.x) and `xxd`; the checks are one script written in step 0.

## Values

| What | Value |
|---|---|
| New clock image id | `f867a36a4a5fed88fc460ff86981aeaaa6cbcf5a266c0af66f3f58dd00b5e72d` |
| New `clock.bin` sha256 | `55d4059894814d42150ea670acc79cdf9a071c2c61563b0b1fdb3d99aff6d321` |
| Source | `artifacts/lez/programs/clock.bin` at commit `c41ce9a6607f2416cb1c71ea9da61b2ffeb1f461` (`system-programs/v0.4`, merge of PR 1181) |
| Current clock image (v0.4.1) | `64c58dde0d0da8e0a9b8d77e83ed52cb6c9b7e09e71e2313abac6c38278104e3` |
| Channel id | `0404…04` (32 bytes of `04`) |
| Genesis salt | `e692bc022d06ea463c3461a26203f0a1e2c869f37f33f280b5943dd76b6ab274` |
| Committee | `09f5c8bf…`, `431e4ff1…`, `491422db…`, `6704e6c2…`, `84691d3d…`; **4** approvals needed |
| Clock program account | `7timEoFDdtDAjQdKWNB5GFAHBAtZy6j1hfu6UKvjoki2` |
| Upgrader registry | `EEosDJ7e1YNDetdGiX4fUrwVRSo9F9UaqXPjKRpxnn6b` |
| Block time | 68–70 s (2026-12-14) |
| RPC | `https://testnet.lez.logos.co` |

## 0. Setup

Build the v0.4.1 wallet and signing tool from the tag:

```bash
REPO=$(git rev-parse --show-toplevel)            # run inside your logos-execution-zone checkout
git -C $REPO fetch origin --tags
git -C $REPO worktree add --detach ~/lez-v0.4.1 v0.4.1
cd ~/lez-v0.4.1
RISC0_SKIP_BUILD=1 cargo build --release -p wallet --bin wallet
RISC0_SKIP_BUILD=1 cargo build --release -p sequencer_service --features approve_system_change --bin approve_system_change
```

Shell helpers, for every terminal you use:

```bash
RPC=https://testnet.lez.logos.co
B=~/lez-v0.4.1/target/release
W=~/lez-0404-clock                                # working folder
lez_rpc() { curl -s "$RPC" -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}"; echo; }
lez_tip() { lez_rpc getLastBlockId | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["result"])'; }
lez_chk() { RPC=$RPC python3 -I $W/upgrade_checks.py "$@"; }
```

The check script only reads, over `$RPC`. Write it once:

```bash
mkdir -p $W && cat > $W/upgrade_checks.py <<'PY'
"""Read-only checks for the clock upgrade on LEZ testnet 0404; talks only to $RPC.

  split BIN DIR              cut the program ELF out of a RISC Zero .bin into 96 KiB segment files
  clock                      the clock's current header (image id, first segment)
  scheduled                  the clock upgrade pending in the system upgrader's registry, if any
  segments DIR BIN S0 S1 ..  the uploaded chain holds DIR's files, links in order, and rebuilds BIN's program
  pubkey KEYFILE ..          the public key of each raw 32-byte channel signing key
  approvals FILE ..          decode each approval and verify its signature for 0404
"""
import hashlib, json, os, struct, subprocess, sys, tempfile, urllib.request

RPC = os.environ.get("RPC", "https://testnet.lez.logos.co")
CHANNEL = bytes([4]) * 32
SALT = bytes.fromhex("e692bc022d06ea463c3461a26203f0a1e2c869f37f33f280b5943dd76b6ab274")
COMMITTEE = [
    "09f5c8bf61074ea79f2d298c8e963c007c2c9b44ee1729f72cde59508a1f5f7e",
    "431e4ff1430c3ceba013b00cf3e52e5b52d5bedb7b3f8576f0353cca7649fd3b",
    "491422db53e9b3a2c3015915b3e334a7d0eaf8a9108872842daa3c4aa4e29506",
    "6704e6c2a87c9eb1fc2a5af9af9df2850564d780a47e89141358f487e51c2489",
    "84691d3d59b7b19347761d5da20eea151b26879734fa7155b683e95d07541245",
]
THRESHOLD = 4
LOADER = "JAQ5MVHbCkSYRzXunsrNuM2m1LS859PGveHfoYPAmcvZ"
UPGRADER = "J6UnDBpacT9KHuHQMaXTcUFzmBDvQ5hTNEd1kALa2Hbr"  # [0xFD; 32]
CLOCK = "7timEoFDdtDAjQdKWNB5GFAHBAtZy6j1hfu6UKvjoki2"
SEGMENT_LEN = 96 * 1024
ABC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(raw):
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = ABC[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def unb58(s):
    n = 0
    for c in s:
        n = n * 58 + ABC.index(c)
    return n.to_bytes(32, "big")


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=30))["result"]


def state(account, program):
    return bytes(rpc("getAccount", {"account_id": account})["data"]["actor_states"].get(program, []))


def registry_id():
    seed = b"/LEZ/v0.3/SystemRegistry/0000000"
    return b58(hashlib.sha256(b"/LEE/v0.2/AccountId/PDA/" + bytes(8) + bytes([0xFD]) * 32 + seed).digest())


def program_elf(blob):
    # RISC Zero ProgramBinary: "R0BF", u32 version, u32 header length, header, u32 ELF length, ELF, kernel.
    assert blob[:4] == b"R0BF", "not a RISC Zero program binary"
    at = 12 + struct.unpack_from("<I", blob, 8)[0]
    return blob[at + 4:at + 4 + struct.unpack_from("<I", blob, at)[0]]


def split(bin_path, out_dir):
    blob = open(bin_path, "rb").read()
    elf = program_elf(blob)
    os.makedirs(out_dir, exist_ok=True)
    print(f"{bin_path}: sha256 {hashlib.sha256(blob).hexdigest()}, program ELF {len(elf)} bytes")
    for i in range(0, len(elf), SEGMENT_LEN):
        path = f"{out_dir}/seg-{i // SEGMENT_LEN}"
        open(path, "wb").write(elf[i:i + SEGMENT_LEN])
        print(f"{path} {len(elf[i:i + SEGMENT_LEN])} bytes")


def clock():
    st = state(CLOCK, LOADER)  # loader header: 00, image id, first segment, immutable
    assert st[:1] == b"\0", "the clock account holds no program header"
    print(f"tip {rpc('getLastBlockId', {})} | clock image {st[1:33].hex()} | "
          f"first segment {b58(st[33:65])} | immutable {bool(st[65])}")


def scheduled():
    st = state(registry_id(), UPGRADER)  # per program: name (32), then 00, or 01 + the upgrade
    at = st.find(b"clock".ljust(32, b"\0"))
    assert at >= 0, "the registry has no clock program"
    i = at + 32
    if st[i] == 0:
        print(f"tip {rpc('getLastBlockId', {})} | no clock upgrade scheduled")
        return
    first, image = st[i + 1:i + 33], st[i + 33:i + 65]
    print(f"tip {rpc('getLastBlockId', {})} | clock upgrade scheduled: image {image.hex()} | "
          f"first segment {b58(first)} | immutable {bool(st[i + 65])} | "
          f"activation {int.from_bytes(st[i + 66:i + 74], 'little')}")


def segments(seg_dir, bin_path, *ids):
    ok, chain = True, []
    for i, account in enumerate(ids):
        st = state(account, LOADER)  # loader segment: 01, u32 length, bytes, then 00 or 01 + next id
        if st[:1] != b"\1":
            print(f"seg-{i} {account}: NO SEGMENT")
            ok = False
            continue
        n = int.from_bytes(st[1:5], "little")
        body, rest = st[5:5 + n], st[5 + n:]
        chain.append(body)
        nxt = rest[1:33] if rest[:1] == b"\1" else None
        want_next = unb58(ids[i + 1]) if i + 1 < len(ids) else None
        same = body == open(f"{seg_dir}/seg-{i}", "rb").read()
        ok &= same and nxt == want_next
        print(f"seg-{i} {account}: {n} bytes, content {'matches' if same else 'DIFFERS'}, next "
              f"{'ok' if nxt == want_next else 'WRONG'} ({'end' if want_next is None else ids[i + 1][:8] + '…'})")
    rebuilt = b"".join(chain) == program_elf(open(bin_path, "rb").read())
    ok &= rebuilt
    print(f"chain rebuilds the program in {bin_path}: {'yes' if rebuilt else 'NO'}")
    print("ALL GOOD" if ok else "PROBLEM: do not sign")


def pubkey(*paths):
    for path in paths:
        seed = open(path, "rb").read()
        assert len(seed) == 32, f"{path}: {len(seed)} bytes, a key file holds exactly 32"
        der = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                             input=bytes.fromhex("302e020100300506032b657004220420") + seed,
                             capture_output=True, check=True).stdout
        key = der[-32:].hex()
        print(f"{path}: {key[:8]}… {'committee' if key in COMMITTEE else 'NOT IN THE COMMITTEE'}")


def approvals(*paths):
    hashes, signers = set(), set()
    for path in paths:
        b = bytes.fromhex(open(path).read().strip())
        kind, size = {0: ("schedule", 106), 1: ("cancel", 73)}.get(b[0], (None, 0))
        assert kind and len(b) == size + 108, f"{path}: not a Schedule or Cancel approval"
        proposal, signer, valid_until, sig = b[:size], b[size:size + 32], b[size + 32:size + 40], b[size + 44:]
        message = b"/LEZ/v0.3/SystemApproval/0000000" + CHANNEL + SALT + proposal + valid_until
        with tempfile.TemporaryDirectory() as d:
            open(f"{d}/pub", "wb").write(bytes.fromhex("302a300506032b6570032100") + signer)
            open(f"{d}/msg", "wb").write(message)
            open(f"{d}/sig", "wb").write(sig)
            valid = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                                    "-inkey", f"{d}/pub", "-rawin", "-in", f"{d}/msg", "-sigfile", f"{d}/sig"],
                                   capture_output=True).returncode == 0
        member = signer.hex() in COMMITTEE
        hashes.add(hashlib.sha256(proposal).hexdigest())
        if valid and member:
            signers.add(signer)
        name, first = proposal[1:33].rstrip(bytes(1)).decode(), b58(proposal[33:65])
        if kind == "schedule":
            what = (f"image {proposal[65:97].hex()[:8]}… immutable {bool(proposal[97])} "
                    f"activation {int.from_bytes(proposal[98:106], 'little')}")
        else:
            what = f"activation {int.from_bytes(proposal[65:73], 'little')}"
        print(f"{path}: {kind} {name} first segment {first} {what} "
              f"valid until {int.from_bytes(valid_until, 'little')} "
              f"| signer {signer.hex()[:8]}… {'committee' if member else 'NOT IN THE COMMITTEE'} "
              f"| signature {'valid for 0404' if valid else 'INVALID for 0404'}")
    print(f"proposal hash {' / '.join(sorted(hashes))}")
    good = len(hashes) == 1 and len(signers) >= THRESHOLD
    print(f"{len(signers)} distinct valid committee signers, threshold {THRESHOLD}: "
          f"{'READY' if good else 'NOT READY'}")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["help"]
    commands = {"split": split, "clock": clock, "scheduled": scheduled, "segments": segments,
                "pubkey": pubkey, "approvals": approvals}
    if cmd not in commands:
        sys.exit(__doc__)
    commands[cmd](*args)
PY
lez_chk   # prints its usage
```

## 1. Preflight

```bash
lez_chk clock                 # expect: clock image 64c58dde…
lez_chk scheduled             # expect: no clock upgrade scheduled
lez_rpc getSystemProposals    # expect: {"threshold":4,"proposals":[]}
```

Stop if the threshold isn't 4, an upgrade is already scheduled, or a proposal is pending.

## 2. Program binary and segments

Take the binary from commit `c41ce9a66`. Fetching the branch brings that commit; later commits on the branch don't change what it holds.

```bash
cd $W
C=c41ce9a6607f2416cb1c71ea9da61b2ffeb1f461
git -C $REPO fetch origin system-programs/v0.4
git -C $REPO log -1 --format='%h %s' $C      # c41ce9a66 Merge pull request #1181 from logos-blockchain/clock-forward-lent-grants
git -C $REPO show ${C}:artifacts/lez/programs/clock.bin > clock.bin
BIN=$W/clock.bin
lez_chk split $BIN clock-segments   # expect: sha256 55d40598…f6d321; seg-0 98304, seg-1 98304, seg-2 40252 bytes
```

- **Old clock:** sha256 `15bd3eb0…` is v0.4.1's clock. Stop.
- **Image id (optional):** CI's `artifacts` job checks that `clock.bin` rebuilds from its commit's source. To see its image id yourself, rebuild in a checkout of `$C` with docker: `RISC0_DOCKER_CONTAINER_TAG=r0.1.91.1 CARGO_TARGET_DIR=target/lez/programs cargo risczero build --no-default-features --features programs --manifest-path lez/programs/Cargo.toml` prints `ImageID: f867a36a… - …/clock.bin`, and that `clock.bin` is byte-identical. The chain checks it too: the `Schedule` reverts unless the segments rebuild to the signed image id.

## 3. Upgrade wallet

Use a dedicated wallet home:

```bash
export LEE_WALLET_HOME_DIR=$HOME/.lee/wallet-clock-upgrade
mkdir -p "$LEE_WALLET_HOME_DIR"
cat > "$LEE_WALLET_HOME_DIR/wallet_config.json" <<'JSON'
{"sequencer":{"sequencer_addr":"https://testnet.lez.logos.co"},"seq_poll_timeout":"60s","seq_tx_poll_max_blocks":15,"seq_poll_max_retries":10,"seq_block_poll_max_amount":100}
JSON
$B/wallet account new public --label payer       # first command: asks a new password, prints a recovery phrase
for l in clock-seg0 clock-seg1 clock-seg2; do $B/wallet account new public --label $l; done
$B/wallet account list
```

Each `account new` prints the account id and its initial key. Set the ids, without the `Public/` prefix, and the payer's initial key (66 hex digits, starts with `00`):

```bash
PAYER=...; S0=...; S1=...; S2=...
PAYER_KEY=...
```

The poll settings matter: with the defaults the wallet gives up after ~48 s, and 0404 can take minutes to land a transaction.

Fund the payer with 1 TestToken (1,000,000,000) from a funded public account in another v0.4.1 wallet:

```bash
LEE_WALLET_HOME_DIR=<funded wallet home> $B/wallet auth-transfer send \
  --from Public/<funded account> --to-initial-key $PAYER_KEY --amount 1000000000
lez_rpc getAccountBalance "{\"account_id\":\"$PAYER\"}"   # expect 1000000000 once it lands
```

- **`--to-initial-key`, not `--to`:** the payer has never been used and the sending wallet doesn't hold it, so it must be named by its initial key; `--to Public/$PAYER` is refused with "declared public but not admitted". `$B/wallet account get --account-id Public/$PAYER --keys` prints the key again.
- **Basecamp:** if the funded wallet is Basecamp's (`~/.lee/wallet-lez-v0.4.1`), quit Basecamp's LEZ wallet first, since it rewrites that wallet from memory, and check that its `sequencer_addr` points at a node in sync.

Price check (sends nothing):

```bash
$B/wallet program-loader write-segment --dry-run --target Public/$S2 --bytecode-file clock-segments/seg-2 --payer Public/$PAYER
# expect "action: applies"
```

On 2026-12-14 the three writes cost 327,816 + 1,114,288 + 1,578,960 = 3,021,064.

## 4. Upload, tail first

Each write needs the next segment to exist already, and a segment can't be rewritten. If a command reports a failure, run the check before retrying anything.

```bash
$B/wallet program-loader write-segment --target Public/$S2 --bytecode-file clock-segments/seg-2 --payer Public/$PAYER
$B/wallet program-loader write-segment --target Public/$S1 --bytecode-file clock-segments/seg-1 --next-segment $S2 --payer Public/$PAYER
$B/wallet program-loader write-segment --target Public/$S0 --bytecode-file clock-segments/seg-0 --next-segment $S1 --payer Public/$PAYER
lez_chk segments clock-segments $BIN $S0 $S1 $S2     # must end with ALL GOOD
```

Up to here nothing refers to the segments, so nothing has changed for anyone. Don't sign before `ALL GOOD`.

## 5. Pick the activation height

Choose one block number `A` and give that same number to every signer:

```bash
T=$(lez_tip); echo "tip $T"
A=...                                             # e.g. T + 930 for ~18 h
echo "A in about $(( (A - $(lez_tip)) * 69 / 3600 )) h"
```

- **Blocks for a delay:** hours × 3600 / 69. 930 blocks ≈ 18 h.
- **Lead:** the signing tool refuses less than 100 blocks; there is no upper limit.
- **Deadline:** the approvals are valid until `A-1`, and the `Schedule` must land before `A`. If it misses, everyone signs again at a new height.

## 6. Signatures (4 of the 5 committee keys)

The signing tool runs offline: it reads a config and a key file, and prints a signed approval. Nothing reaches the chain until step 7.

**Key file.** The tool reads `<home>/channel_signing_key`: the node's channel signing key (not a stake owner key) as exactly 32 raw bytes. A committee member signs on the machine holding its node's home. If you hold a key as hex, write it into a RAM-only folder (`/run/user`, Linux only), keeping the hex off the screen and out of shell history:

```bash
umask 077; K=/run/user/$(id -u)/clock-keys; mkdir -p $K/k1
read -s HEX; printf %s "$HEX" | xxd -r -p > $K/k1/channel_signing_key; unset HEX
lez_chk pubkey $K/k1/channel_signing_key              # expect: one of the five committee keys
```

**Config.** Any sequencer config whose `bedrock_config.channel_id` is `0404…`; the tool reads only the channel id and the home from it. Without one, patch the repo's devnet config:

```bash
git -C $REPO show v0.4.1:lez/configs/docker-all-in-one/devnet/sequencer_config.json \
  | python3 -I -c "import json,sys; c=json.load(sys.stdin); c['bedrock_config']['channel_id']='04'*32; json.dump(c, open('sign-0404.json','w'))"
CFG=$W/sign-0404.json
```

**Sign**, once per key, with the same `A` and `S0`:

```bash
$B/approve_system_change $CFG --home <key folder> --tip $(lez_tip) \
  --salt e692bc022d06ea463c3461a26203f0a1e2c869f37f33f280b5943dd76b6ab274 \
  schedule --name clock --first-segment $S0 \
  --image-id f867a36a4a5fed88fc460ff86981aeaaa6cbcf5a266c0af66f3f58dd00b5e72d \
  --activation-height $A > approval-<signer>.hex
```

- **Don't add `--immutable` or `--valid-until`:** either changes what is signed.
- **`--tip`** only feeds the lead check; it doesn't change the approval.
- **`proposal <hash>`** on stderr must be the same for all four signers. It covers the proposal only, not the channel or salt, so also run the check below.

**Check them together:**

```bash
lez_chk approvals approval-*.hex
# expect: each "valid for 0404", four different committee signers, one proposal hash, "READY"
```

## 7. Submit

This is the step that changes the chain. Once four approvals reach a producer, the next block carries the `Schedule`, and the switch happens by itself at `A` unless four keys sign a cancel first.

```bash
for f in approval-*.hex; do lez_rpc submitSystemApproval "[\"$(tr -d '\n ' < $f)\"]"; done   # each: "result":null
lez_rpc getSystemProposals    # expect: your proposal hash with 4 approvals
```

The node checks each approval (expiry, committee membership, signature for 0404), keeps it in its pool and gossips it to the other nodes. No fee, no payer.

## 8. Confirm it's scheduled

A block or two later:

```bash
lez_chk scheduled     # expect: clock upgrade scheduled: image f867a36a… | first segment $S0 | immutable False | activation $A
```

- **`getSystemProposals` empty afterwards:** expected. It is each node's pool of approvals, not chain state, and a node drops a proposal once it builds a block after it lands.
- **Harmless ERROR:** nodes may log `an upgrade is already scheduled at this height`: a node retrying the same `Schedule` and dropping it.
- **Explorer:** it shows the upgrader transaction (program `J6UnDBpacT9KHuHQMaXTcUFzmBDvQ5hTNEd1kALa2Hbr`) with its message as a byte count only. `lez_chk scheduled` shows the values.

## 9. After block `A`

```bash
lez_chk clock         # expect: clock image f867a36a… | first segment $S0
lez_chk scheduled     # expect: no clock upgrade scheduled
```

Then delete the key copies (`rm -r $K`). The upgrade wallet only holds the payer's leftover balance.

## Cancelling (before `A` only)

Four committee keys sign a cancel with the same `S0` and `A`, then it is checked and submitted as in steps 6 and 7:

```bash
$B/approve_system_change $CFG --home <key folder> --tip $(lez_tip) \
  --salt e692bc022d06ea463c3461a26203f0a1e2c869f37f33f280b5943dd76b6ab274 \
  cancel --name clock --first-segment $S0 --activation-height $A > cancel-<signer>.hex
lez_chk approvals cancel-*.hex
```

## Trace: 0404, 2026-12-14

`$B` held the v0.4.1 `wallet` and `approve_system_change` builds.

```bash
# preflight: tip 17491, clock image 64c58dde… (v0.4.1), threshold 4, no proposals
lez_chk clock
lez_rpc getSystemProposals

# binary from commit c41ce9a66: sha256 55d40598…f6d321; segments 98304 / 98304 / 40252 bytes
C=c41ce9a6607f2416cb1c71ea9da61b2ffeb1f461
git -C $REPO fetch origin system-programs/v0.4
git -C $REPO show ${C}:artifacts/lez/programs/clock.bin > clock.bin
lez_chk split clock.bin clock-segments

# upgrade wallet ~/.lee/wallet-clock-upgrade
$B/wallet account new public --label payer
for l in clock-seg0 clock-seg1 clock-seg2; do $B/wallet account new public --label $l; done
PAYER=5CZzzXiuKgaGCwc5Q2kiCMGjuMaC8ivR1SeWkk7mFcea
S0=GRNuTnj9fkVuGYN45QGozw8TF1iNdaM6hC6m5cnmu8uA
S1=3w1N2kBB6HZGCsQvbj9zNnCPWutzEjpW8wh983aBtp9B
S2=Ev1CRbWDm8DoF5cqx1N2FXKhv82fneronyi1mairByvT

# fund the payer: balance 1,000,000,000
# (before this, the same send with --to Public/$PAYER was refused in simulation, "declared public but not admitted"; nothing sent)
LEE_WALLET_HOME_DIR=<funded wallet home> $B/wallet auth-transfer send \
  --from Public/<funded account> \
  --to-initial-key 008ac4d6aecca1da4dd25349c42b18c471f3efb75f2804a2706c3d860de879ba81 --amount 1000000000

# price check: "action: applies", fee 327,816
$B/wallet program-loader write-segment --dry-run --target Public/$S2 --bytecode-file clock-segments/seg-2 --payer Public/$PAYER

# upload, tail first: fees 327,816 / 1,114,288 / 1,578,960 (3,021,064 in total)
$B/wallet program-loader write-segment --target Public/$S2 --bytecode-file clock-segments/seg-2 --payer Public/$PAYER
$B/wallet program-loader write-segment --target Public/$S1 --bytecode-file clock-segments/seg-1 --next-segment $S2 --payer Public/$PAYER
$B/wallet program-loader write-segment --target Public/$S0 --bytecode-file clock-segments/seg-0 --next-segment $S1 --payer Public/$PAYER

# segment check: ALL GOOD; the chain rebuilds the program in clock.bin
lez_chk segments clock-segments clock.bin $S0 $S1 $S2

# activation height fixed at 18500 (tip 17539, ~18 h ahead)
A=18500

# approvals signed as in step 6 by committee keys 09f5c8bf…, 84691d3d…, 491422db…, 6704e6c2…
#         every one: schedule clock, first segment $S0, image f867a36a…, not immutable, activation 18500,
#         valid until 18499, signature valid for 0404, proposal 9a3d7d9f38c3476e31b114a6e18b3f54d9d857632caffde99f90f74f8576b114

# submit: each "result":null; the pool showed 9a3d7d9f… with 4 approvals
for f in approval-*.hex; do lez_rpc submitSystemApproval "[\"$(tr -d '\n ' < $f)\"]"; done
lez_rpc getSystemProposals

# the Schedule landed in block 17559
# registry: clock upgrade scheduled, image f867a36a…, first segment $S0, activation 18500
#         (getSystemProposals was empty again: the node pruned it after building a block)
lez_chk scheduled
```
