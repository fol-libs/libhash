# SHA-2 Family (SHA-224 / 256 / 384 / 512 / 512-224 / 512-256)

`libhash` implements all six standard NIST FIPS 180-4 SHA-2 hash functions with zero-allocation inline block buffers and fixed-size stack digests.

## Variants

| Algorithm | Struct | Digest Type | Output | Block Size | `HashAlg` Variant |
|---|---|---|---:|---:|---|
| SHA-224 | `Sha224` | `Digest28` | 28 B | 64 B | `HashAlg::Sha224` |
| SHA-256 | `Sha256` | `Digest32` | 32 B | 64 B | `HashAlg::Sha256` |
| SHA-384 | `Sha384` | `Digest48` | 48 B | 128 B | `HashAlg::Sha384` |
| SHA-512 | `Sha512` | `Digest64` | 64 B | 128 B | `HashAlg::Sha512` |
| SHA-512/224 | `Sha512_224` | `Digest28` | 28 B | 128 B | `HashAlg::Sha512_224` |
| SHA-512/256 | `Sha512_256` | `Digest32` | 32 B | 128 B | `HashAlg::Sha512_256` |

Every SHA-2 hasher conforms to the `Hasher` protocol (`output_size`, `block_size`, `finalize_vec`, `finalize_hex`).

## One-Shot API

Each variant `<alg>` in `{sha224, sha256, sha384, sha512, sha512_224, sha512_256}` provides four pure `fun` entry points:

- `<alg>(data[bor]: vec[u8]): DigestN`
- `<alg>_str(text: str): DigestN`
- `<alg>_hex(text: str): str`
- `<alg>_bytes_hex(data[bor]: vec[u8]): str`

```fol
use hash: pkg = {"libhash"};

fun hash_examples(payload[bor]: vec[u8]): str = {
    var d256: hash::Digest32 = hash::sha256(payload);
    var d512: hash::Digest64 = hash::sha512_str("abc");
    var d512_224: hash::Digest28 = hash::sha512_224(payload);
    var d512_256: hash::Digest32 = hash::sha512_256(payload);
    return d256.to_hex() + ":" + d512.to_hex() + ":" + d512_224.to_hex() + ":" + d512_256.to_hex();
};
```

## Streaming API

Every variant provides an identical streaming lifecycle:

| Routine | Kind | Behavior |
|---|---|---|
| `<alg>_new()` | `fun` | Initialize fresh state with standard IV |
| `<alg>_update(h[mut, bor], data[bor])` | `pro` | Feed an entire `vec[u8]` |
| `<alg>_update_slice(h[mut, bor], data[bor], start, len)` | `pro` | Feed an overflow-safe clamped sub-slice (`start < 0` or `len <= 0` is a no-op) |
| `<alg>_update_str(h[mut, bor], text)` | `pro` | Feed UTF-8 bytes of `text` |
| `<alg>_finalize(h[bor])` | `fun` | Non-destructive finalization; `h` remains usable |
| `<alg>_reset(h[mut, bor])` | `pro` | Reset state back to initial IV |
| `<alg>_clone(h[bor])` | `fun` | Snapshot state to fork independent hash streams |

```fol
use hash: pkg = {"libhash"};

pro stream_sha256(chunks[bor]: vec[vec[u8]]): hash::Digest32 = {
    var[mut] h: hash::Sha256 = hash::sha256_new();
    var[mut] i: int = 0;
    while (i < .len(chunks)) {
        hash::sha256_update([mut, bor]h, [bor]chunks[i]);
        i = i + 1;
    };
    // Non-destructive finalize: calling sha256_update afterward continues the stream.
    return hash::sha256_finalize([bor]h);
};
```

## File Streaming

For large files, use the 64 KiB buffered streaming helpers in `src/stream.fol`:

```fol
pro digest_file(path: str): str / hash::HashError = {
    var d: hash::Digest32 = hash::sha256_file(path) || report;
    return d.to_hex();
};
```

`sha256_file(path)` and `sha512_file(path)` stream directly on concrete `Sha256`/`Sha512` state with zero union copies; `hash_file(alg, path)` and `hash_file_hex(alg, path)` support all 14 `HashAlg` variants.

## Implementation Notes

- **SHA-224 and SHA-256** share the 64-round 32-bit compression engine with an inline `arr[u8, 64]` block buffer and 64-bit byte length tracking.
- **SHA-384, SHA-512, SHA-512/224, and SHA-512/256** share the 80-round 64-bit compression engine with an inline `arr[u8, 128]` block buffer and 128-bit (`total_lo`, `total_hi`) byte length tracking.
- **Length-extension caveat:** SHA-256 and SHA-512 are Merkle-Damgård hashes. For message authentication, always use [`HMAC`](../mac-and-kdf/hmac.md) rather than `sha256(key || msg)`. SHA-512/224, SHA-512/256, SHA-3, and BLAKE3 are immune to length-extension attacks.
