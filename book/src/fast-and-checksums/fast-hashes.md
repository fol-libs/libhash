# xxHash, SipHash, FNV-1a & MurmurHash3

`libhash` provides a complete suite of non-cryptographic and keyed-PRF fast hashes for hash tables, Bloom filters, sharding, LZ4/zstd framing, and DoS-resistant map indexing.

> **Not for Cryptographic Integrity:** `XXH32`, `XXH64`, `XXH3`, `FNV-1a`, and `MurmurHash3` are **non-cryptographic** hashes. Do not use them for signatures, password hashing, or untrusted integrity verification. For untrusted hash-table keys, use **SipHash-2-4** or **SipHash-1-3** with a random 128-bit key (`k0`, `k1`).

## Summary Table

| Algorithm | Output | Streaming Struct | Keyed / Seeded | Primary Use Case |
|---|---|---|---|---|
| **XXH32** | 32-bit `int` (`0..2^32-1`) | `Xxh32` | Seed (`int`) | LZ4 frame checksums, 32-bit hashes |
| **XXH64** | 64-bit `int` | `Xxh64` | Seed (`int`) | zstd content checksums, 64-bit hashes |
| **XXH3-64** | 64-bit `int` | `Xxh3_64` | Seed or custom secret (`>= 136` B) | Fast general-purpose 64-bit hashing |
| **XXH3-128** | `Hash128` (`{ lo, hi }`) | `Xxh3_128` | Seed or custom secret (`>= 136` B) | High-speed 128-bit fingerprinting, Bloom filters |
| **SipHash-2-4** | 64-bit `int` | `SipHash` | 128-bit key `(k0, k1)` | Hash-flooding-resistant hash tables |
| **SipHash-1-3** | 64-bit `int` | `SipHash` | 128-bit key `(k0, k1)` | Faster keyed hash tables |
| **FNV-1a (32/64)** | 32-bit / 64-bit `int` | — (one-shot) | — | Tiny-code symbol hashing, `std::hash::fnv1a` parity |
| **MurmurHash3 (32/128)** | 32-bit `int` / `Hash128` | — (one-shot) | Seed (`int`) | Legacy Bloom filter & partition compatibility |

## xxHash Family (`XXH32`, `XXH64`, `XXH3-64`, `XXH3-128`)

Matches `Cyan4973/xxHash v0.8.3` bit-for-bit across all length buckets (`0`, `1..3`, `4..8`, `9..16`, `17..128`, `129..240`, `241+`) and streaming stripe boundaries. One-shot `xxh3_64`, `xxh3_64_seeded`, `xxh3_128`, and `xxh3_128_seeded` operate directly on a stack-allocated `arr[u8, 192]` secret with **zero heap allocations**.

### One-Shot

```fol
use hash: pkg = {"libhash"};

fun fast_fingerprints(data[bor]: vec[u8]): str = {
    var h32: int = hash::xxh32(data, 0);
    var h64: int = hash::xxh64(data, 0);
    var h3_64: int = hash::xxh3_64(data);
    var h3_128: hash::Hash128 = hash::xxh3_128(data);
    return hash::bits::u32_to_hex(h32) + ":" + hash::bits::u64_to_hex(h64)
        + ":" + hash::bits::u64_to_hex(h3_64) + ":" + h3_128.to_hex();
};
```

String convenience, seeded, and custom-secret XXH3 helpers:

- `xxh32_str(text, seed): int`, `xxh64_str(text, seed): int`, `xxh3_64_str(text): int`, `xxh3_128_str(text): Hash128`
- `xxh3_64_seeded(data[bor], seed): int`, `xxh3_128_seeded(data[bor], seed): Hash128`
- `xxh3_64_with_secret(data[bor], secret[bor]): int / HashError` (rejects `len(secret) < 136` with `HashError::InvalidKeyLength`)
- `xxh3_128_with_secret(data[bor], secret[bor]): Hash128 / HashError`

### Streaming (Incl. Custom-Secret Constructors)

All four xxHash variants (`Xxh32`, `Xxh64`, `Xxh3_64`, `Xxh3_128`) support `*_new`, `*_update`, `*_update_slice`, `*_update_str`, non-destructive `*_finalize`, `*_reset`, and `*_clone`. XXH3 additionally provides:

- `xxh3_64_new_seeded(seed): Xxh3_64`, `xxh3_128_new_seeded(seed): Xxh3_128`
- `xxh3_64_new_with_secret(secret[bor]: vec[u8]): Xxh3_64 / HashError`
- `xxh3_128_new_with_secret(secret[bor]: vec[u8]): Xxh3_128 / HashError`

```fol
use hash: pkg = {"libhash"};

pro stream_xxh3(secret[bor]: vec[u8], a[bor]: vec[u8], b[bor]: vec[u8]): hash::Hash128 / hash::HashError = {
    var[mut] h: hash::Xxh3_128 = hash::xxh3_128_new_with_secret(secret) || report;
    hash::xxh3_128_update([mut, bor]h, a);
    hash::xxh3_128_update([mut, bor]h, b);
    return hash::xxh3_128_finalize([bor]h);
};
```

## SipHash-2-4 & SipHash-1-3

Keyed 64-bit PRF designed by Aumasson & Bernstein (verified against all 64 official SipHash-2-4 and all 64 official SipHash-1-3 vectors):

- One-shot: `siphash24(k0, k1, data[bor])`, `siphash24_str(k0, k1, text)`, `siphash13(k0, k1, data[bor])`, `siphash13_str(k0, k1, text)`
- Streaming: `siphash24_new(k0, k1)` / `siphash13_new(k0, k1)` with `siphash_update`, `siphash_update_slice`, `siphash_update_str`, `siphash_finalize`, `siphash_reset`, and `siphash_clone`.

## FNV-1a (32-bit & 64-bit)

- `fnv1a_32(data[bor]: vec[u8]): int` / `fnv1a_32_str(text: str): int` (exact parity with `std::hash::fnv1a`)
- `fnv1a_64(data[bor]: vec[u8]): int` / `fnv1a_64_str(text: str): int`

## MurmurHash3 (`x86_32` & `x64_128`)

- `murmur3_32(data[bor]: vec[u8], seed: int): int` / `murmur3_32_str(text: str, seed: int): int`
- `murmur3_128(data[bor]: vec[u8], seed: int): Hash128` / `murmur3_128_str(text: str, seed: int): Hash128`

## `Hash128` Conversion & Equality Helpers

`Hash128` (`{ lo: int, hi: int }`) exposes:

- `(Hash128)to_hex(): str` — 32-char lowercase hex (`hi || lo`)
- `(Hash128)to_be_bytes(): arr[u8, 16]` — big-endian (`hi` BE || `lo` BE)
- `(Hash128)to_le_bytes(): arr[u8, 16]` — little-endian (`lo` LE || `hi` LE)
- `(Hash128)to_digest16(): Digest16` — big-endian `Digest16` matching `.to_hex()`
- `hash128_eq(a[bor]: Hash128, b[bor]: Hash128): bol`
