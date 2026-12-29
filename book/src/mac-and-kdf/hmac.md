# HMAC & Constant-Time Verification

`libhash` implements RFC 2104 **HMAC** over all 14 `HashAlg` variants (SHA-2 incl. SHA-512/224, SHA-3, Keccak-256, BLAKE3, SHA-1, and MD5), with automatic key normalization, zero-copy streaming inside `hmac_bytes`, cached inner/outer padded states for fast resets, transient key-buffer zeroization, and constant-time tag verification.

## One-Shot HMAC

Use the typed one-shot functions for fixed-size stack digests, or `hmac_bytes` for dynamic algorithm selection:

| Routine | Return Type |
|---|---|
| `hmac_sha256(key[bor], msg[bor])` | `Digest32` |
| `hmac_sha384(key[bor], msg[bor])` | `Digest48` |
| `hmac_sha512(key[bor], msg[bor])` | `Digest64` |
| `hmac_sha3_256(key[bor], msg[bor])` | `Digest32` |
| `hmac_sha1(key[bor], msg[bor])` | `Digest20` |
| `hmac_md5(key[bor], msg[bor])` | `Digest16` |
| `hmac_bytes(alg, key[bor], msg[bor])` | `vec[u8]` |

```fol
use hash: pkg = {"libhash"};

fun sign_and_check(key[bor]: vec[u8], msg[bor]: vec[u8]): bol = {
    var tag: hash::Digest32 = hash::hmac_sha256(key, msg);
    return hash::hmac_verify_sha256(key, msg, [bor]tag);
};
```

`hmac_bytes` streams `msg` directly into the `ipad`-initialized hasher without allocating an `O(N)` message copy buffer, and wipes `kbuf`, `ipad`, `opad`, and `inner_dig` before returning.

## Constant-Time Verification

Every verification helper delegates to `ct_eq_*`, which encodes bytes through branchless `bits::hex_nibble_lower_ct`, compares them via the FOL runtime intrinsic `.bytes_equal_ct`, and wipes all scratch hex buffers before returning:

- `hmac_verify_bytes(alg, key[bor], msg[bor], expected[bor]: vec[u8]): bol`
- `hmac_verify_sha256(key[bor], msg[bor], tag[bor]: Digest32): bol`
- `hmac_verify_sha384(key[bor], msg[bor], tag[bor]: Digest48): bol`
- `hmac_verify_sha512(key[bor], msg[bor], tag[bor]: Digest64): bol`
- `hmac_verify_sha3_256(key[bor], msg[bor], tag[bor]: Digest32): bol`
- `hmac_verify_sha1(key[bor], msg[bor], tag[bor]: Digest20): bol`
- `hmac_verify_md5(key[bor], msg[bor], tag[bor]: Digest16): bol`
- `hmac_verify(m[bor]: Hmac, expected[bor]: vec[u8]): bol`

> **Security Rule:** Never compare MACs, HMAC tags, or authentication tokens with `==` or a custom `while` loop. Always use `hmac_verify*` or `ct_eq_*` (`ct_eq_bytes`, `ct_eq_16`, `ct_eq_20`, `ct_eq_28`, `ct_eq_32`, `ct_eq_48`, `ct_eq_64`, `ct_eq_hex`).

`ct_eq_hex(a, b)` scans every byte of both strings using branchless `bits::hex_nibble_value_ct` with zero early exits on uppercase/lowercase or invalid hex characters.

## Streaming `Hmac`

`hmac_new(alg, key)` pre-computes both the `ipad`-absorbed inner state (`inner_init`) and the `opad`-absorbed outer state (`outer_init`), wiping the temporary padded key buffers before returning.

```fol
use hash: pkg = {"libhash"};

pro authenticate_frames(
    key[bor]: vec[u8],
    header[bor]: vec[u8],
    body[bor]: vec[u8],
    expected_tag[bor]: vec[u8],
): bol = {
    var[mut] mac: hash::Hmac = hash::hmac_new(hash::HashAlg::Sha256, key);
    hash::hmac_update([mut, bor]mac, header);
    hash::hmac_update([mut, bor]mac, body);

    // Non-destructive verification; mac can be reset or wiped when finished.
    var ok: bol = hash::hmac_verify([bor]mac, expected_tag);
    hash::hmac_zeroize([mut, bor]mac);
    return ok;
};
```

### Streaming Lifecycle

| Routine | Kind | Behavior |
|---|---|---|
| `hmac_new(alg, key[bor])` | `fun` | Normalize key (hash if `> block_size`, zero-pad to `block_size`), pre-absorb `ipad`/`opad`, wipe scratch key blocks |
| `hmac_update(m[mut, bor], data[bor])` | `pro` | Feed message bytes into the inner hash |
| `hmac_update_slice(m[mut, bor], data[bor], start, len)` | `pro` | Feed an overflow-safe sub-slice without copying |
| `hmac_update_str(m[mut, bor], text)` | `pro` | Feed UTF-8 bytes of `text` |
| `hmac_finalize(m[bor])` | `fun` | Non-destructive finalization returning `vec[u8]` |
| `hmac_finalize_hex(m[bor])` | `fun` | Non-destructive lowercase hex tag |
| `hmac_verify(m[bor], expected[bor])` | `fun` | Constant-time tag comparison |
| `hmac_reset(m[mut, bor])` | `pro` | Reset inner state to cached `inner_init` (no re-keying cost) |
| `hmac_zeroize(m[mut, bor])` | `pro` | Wipe internal `inner`, `inner_init`, and `outer_init` states |
| `hmac_clone(m[bor])` | `fun` | Deep-copy HMAC state |

## Secret Hygiene

Call `zeroize_bytes([mut, bor]secret_buf)`, `zeroize_digest16..64([mut, bor]dig)`, or `hmac_zeroize([mut, bor]mac)` when finished with transient secret material.
