# WOTS+ tree specification

The WOTS+ tree (`tree.rs`) signs 32-byte messages with a tree of 4 WOTS+
one-time keys. Its WOTS+ keys, tree and hash functions are FIPS 205's, at the
parameters of SLH-DSA-SHA2-128f, with a tree of height 2. What FIPS 205 does not define (how
the tree is derived from a seed, how a message becomes the value WOTS+ signs, and the byte
layout) is specified here.

The scheme as a whole is not SLH-DSA and is not NIST-approved; only its
components are standardized.

## Parameters

| Name | Value | Meaning |
| --- | --- | --- |
| `n` | 16 | Hash length, bytes |
| `w` | 16 (`lg_w = 4`) | Winternitz parameter |
| `len` | 35 | WOTS+ chains: 32 message chains, 3 checksum chains |
| `h` | 2 | Tree height: 4 leaves |
| Hash functions | SHA2, Security Category 1 | FIPS 205 §11.2.1 (`F`, `H`, `T_l`, `PRF`, `PRF_msg`, `H_msg`) |

`n`, `lg_w` and the hash functions are SLH-DSA-SHA2-128f's. The tree height is not: SLH-DSA-SHA2-128f's XMSS
layer has `h' = 3`. Algorithms 9 to 11 are defined for any height; the tree here is the same
construction at height 2.

## From FIPS 205, unchanged

- The chain function, WOTS+ key generation, signing and public-key recovery
  (Algorithms 5 to 8).
- XMSS tree nodes, signing and root recovery (Algorithms 9 to 11), at height `h`.
- The hash functions of §11.2.1, including `PRF_msg` and `H_msg`.
- The address layout (§4.2) and its compressed form (§11.2).

The implementation is `slh-dsa`'s own code, reached through its `hazmat` feature, which takes
the tree height as an argument.

## Specified here

### Key derivation

A tree is derived from a 32-byte `seed`:

```
SK.seed = SHA-256(DS_SK_SEED || seed)[0..16]
SK.prf  = SHA-256(DS_SK_PRF  || seed)[0..16]
PK.seed = SHA-256(DS_PK_SEED || seed)[0..16]
root    = xmss_node(SK.seed, 0, h, PK.seed, ADRS)    // Algorithm 9
```

The separators are 32 ASCII bytes, padded with zero bytes:

| Name | Value |
| --- | --- |
| `DS_SK_SEED` | `/LEE/v0.3/KeyGen/Wots/SK.seed/` + 2 zero bytes |
| `DS_SK_PRF` | `/LEE/v0.3/KeyGen/Wots/SK.prf/` + 3 zero bytes |
| `DS_PK_SEED` | `/LEE/v0.3/KeyGen/Wots/PK.seed/` + 2 zero bytes |

`ADRS` has layer address 0 and tree address 0 throughout. There is only one tree, so the 4
leaves are key-pair addresses 0 to 3 of that tree. Distinct trees are told apart by their
`PK.seed`.

`SK.seed` and `SK.prf` are secret. Publishing `PK.seed` reveals nothing about
them, since each comes from a different domain-separated hash.

The public key is `PK.seed || root` (32 bytes).

A seed is used at one tree height only. A shorter tree is the leftmost subtree of a taller one
with the same seeds and addresses, so their leaves are the same WOTS+ key pairs.

### Signing

To sign a 32-byte message `M` with leaf `i` (0 to 3):

```
R      = PRF_msg(SK.prf, PK.seed, M)                        // 16 bytes
digest = H_msg(R, PK.seed, root, M)[0..16]
sig    = xmss_sign(digest, SK.seed, i, PK.seed, ADRS, h)    // Algorithm 10
```

- **Deterministic `R`.** `PK.seed` is passed as `opt_rand`, as in FIPS 205's
  deterministic variant. Signing must be deterministic: in SLH-DSA, WOTS+ only
  signs tree roots and FORS keys, which are the same each time, but here it
  signs a message digest directly. A fresh `R` on a re-send would make one
  leaf sign two different digests, which breaks the one-time key.
- **Digest.** `H_msg` for SHA2 at Category 1 is MGF1-SHA-256, which produces
  its output in 32-byte blocks. The first 16 bytes of its `m`-byte output are
  therefore the same for any `m >= 16`.
- **Leaf choice** is the signer's. Each leaf must sign at most one message;
  signing the same message again with the same leaf repeats the signature
  exactly.

### Signature layout (609 bytes)

| Bytes | Field |
| --- | --- |
| 0 | Leaf index `i`, 0 to 3 |
| 1 to 16 | `R` |
| 17 to 576 | WOTS+ signature: 35 chain values of 16 bytes, chain 0 first |
| 577 to 608 | Authentication path: 2 nodes of 16 bytes, from the leaf's sibling up |

### Verification

1. **Precheck** (no hashing): the signature is exactly 609 bytes and its leaf
   index is below 4. Otherwise it is malformed.
2. Recompute `digest = H_msg(R, PK.seed, root, M)[0..16]` from the signature's `R`.
3. Recover a root with `xmss_pk_from_sig(i, sig, digest, PK.seed, ADRS, h)` (Algorithm 11).
4. Accept if and only if it equals `root`.

`R` is part of the signature because the verifier cannot compute it without
`SK.prf`. It makes the digest unpredictable before signing, so forging requires
a second preimage (about 2^128 work) rather than a collision (about 2^64).

## Secret handling

`SK.seed` and `SK.prf` are cleared when a tree is dropped, and so are the
intermediate copies `tree.rs` and `hazmat` make. The WOTS+ chain secrets
computed inside `slh-dsa` are not cleared; neither is SLH-DSA's own signing
path.

## Test vectors

The `tree` tests fix, for `seed = 00 01 .. 1f`, `M = ab × 32` and leaf 3, the
public key, the first 48 bytes of the signature and its SHA-256
(`fixed_seed_vectors`), and re-derive each step above directly from `hazmat`
and SHA-256 (`spec_derivation_matches`).
