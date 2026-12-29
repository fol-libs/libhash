# BLAKE3, Keyed Mode, Key Derivation & Seekable XOF

`libhash` provides a complete pure-FOL implementation of [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) supporting all three domain-separated modes (standard hashing, keyed MAC, key derivation) and an overflow-safe seekable extendable-output reader (`XofReader`).

All outputs are verified bit-for-bit against the official `BLAKE3-team/BLAKE3` test vectors from `0` to `102,400` bytes (spanning empty inputs, sub-block, multi-block, single-chunk, and deep multi-chunk Merkle trees).

## Three Modes

| Mode | Constructor | One-Shot | Use Case |
|---|---|---|---|
| Standard hash | `blake3_new()` | `blake3`, `blake3_str`, `blake3_hex`, `blake3_bytes_hex` | Content addressing, file digests, NodeIds |
| Keyed MAC | `blake3_new_keyed(key[bor]: arr[u8, 32])` | `blake3_keyed(key, data)` | High-speed 256-bit message authentication |
| Key derivation | `blake3_new_derive_key(context: str)` | `blake3_derive_key(context, material)` | Domain-separated KDF from key material |

All three modes produce completely domain-separated outputs via BLAKE3's flags (`KEYED_HASH`, `DERIVE_KEY_CONTEXT`, `DERIVE_KEY_MATERIAL`).

## Standard Hashing & Streaming

`Blake3` conforms to `Hasher` (`output_size() == 32`, `block_size() == 64`) and stores its entire Merkle chaining-value stack inline (`arr[arr[int, 8], 54]`, formally bounded by `thm blake3_cv_stack_bound` against `BLAKE3_MAX_CV_STACK` for inputs up to `2^64 - 1` bytes):

```fol
use hash: pkg = {"libhash"};

pro hash_manifest(parts[bor]: vec[vec[u8]]): hash::Digest32 = {
    var[mut] h: hash::Blake3 = hash::blake3_new();
    var[mut] i: int = 0;
    while (i < .len(parts)) {
        hash::blake3_update([mut, bor]h, [bor]parts[i]);
        i = i + 1;
    };
    return hash::blake3_finalize([bor]h);
};
```

For files, use `hash::blake3_file(path): Digest32 / HashError` (streams directly on concrete `Blake3` in 64 KiB chunks).

## Keyed MAC Mode

BLAKE3's keyed mode takes a fixed 32-byte key (`arr[u8, 32]`) and acts as a full-strength PRF/MAC without the two-pass overhead of HMAC:

```fol
use hash: pkg = {"libhash"};

fun verify_b3_mac(key[bor]: arr[u8, 32], msg[bor]: vec[u8], expected[bor]: hash::Digest32): bol = {
    var tag: hash::Digest32 = hash::blake3_keyed(key, msg);
    return hash::ct_eq_32([bor]tag, expected);
};
```

Always compare tags with `ct_eq_32`, never `==`. When done with a keyed or key-derivation `Blake3` instance, call `blake3_zeroize([mut, bor]h)` to wipe key words, flags, chunk state, and CV stack slots in place.

## Key Derivation Mode (`derive_key`)

Use a globally unique, application-specific, hardcoded context string (per the BLAKE3 specification, e.g. `"my-app 2026-01-01 session key"`):

```fol
use hash: pkg = {"libhash"};

fun derive_session_key(master_secret[bor]: vec[u8]): hash::Digest32 = {
    return hash::blake3_derive_key("example-app 2026-01-01 session key", master_secret);
};
```

When streaming `blake3_new_derive_key(context)`, calling `blake3_reset([mut, bor]h)` preserves the derived context key words and flags so the hasher can be reused cleanly for the same context.

## Seekable XOF Output (`XofReader`)

Calling `blake3_finalize_xof([bor]h)` returns a seekable `XofReader` (non-destructively; `h` can still be updated afterward). `XofReader` supports random-access seeking via `xof_seek` and incremental reads via `xof_read` or `xof_fill`, all guarded against negative offsets/counts and signed 64-bit overflow via `HashError::LimitExceeded`:

```fol
use hash: pkg = {"libhash"};

pro read_xof_slices(seed[bor]: vec[u8]): vec[u8] / hash::HashError = {
    var[mut] h: hash::Blake3 = hash::blake3_new();
    hash::blake3_update([mut, bor]h, seed);

    var[mut] reader: hash::XofReader = hash::blake3_finalize_xof([bor]h);
    // Jump directly to byte offset 1024 without computing blocks 0..15.
    hash::xof_seek([mut, bor]reader, 1024) || report;
    var[mut] out: vec[u8] = hash::xof_read([mut, bor]reader, 64) || report;

    // Append another 64 bytes into an existing buffer without allocating a new vec.
    hash::xof_fill([mut, bor]reader, [mut, bor]out, 64) || report;
    return out;
};
```

- `xof_seek(r, position)` reports `HashError::LimitExceeded` when `position < 0`.
- `xof_fill(r, out, count)` and `xof_read(r, count)` report `HashError::LimitExceeded` when `count < 0` or `r.pos + count` / `.len(out) + count` would overflow signed 64-bit `int`.
- `XofReader` caches the current 64-byte root output block (`cached_block`, `cached_counter`) so small consecutive reads within the same 64-byte block avoid redundant compressions.
