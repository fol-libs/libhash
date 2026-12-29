# SHA-3, Keccak-256 & SHAKE XOFs

`libhash` implements the NIST FIPS 202 sponge family (SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256) and pre-NIST Ethereum-compatible Keccak-256 over a shared 24-round `Keccak-f[1600]` permutation.

## Sponge Parameters

| Algorithm | Struct | Digest / Output | Rate (`r`) | Domain Pad Byte | `HashAlg` Variant |
|---|---|---|---:|---:|---|
| SHA3-224 | `Sha3_224` | `Digest28` (28 B) | 144 B | `0x06` | `HashAlg::Sha3_224` |
| SHA3-256 | `Sha3_256` | `Digest32` (32 B) | 136 B | `0x06` | `HashAlg::Sha3_256` |
| SHA3-384 | `Sha3_384` | `Digest48` (48 B) | 104 B | `0x06` | `HashAlg::Sha3_384` |
| SHA3-512 | `Sha3_512` | `Digest64` (64 B) | 72 B | `0x06` | `HashAlg::Sha3_512` |
| Keccak-256 | `Keccak256` | `Digest32` (32 B) | 136 B | `0x01` | `HashAlg::Keccak256` |
| SHAKE128 | `Shake128` | Arbitrary `vec[u8]` | 168 B | `0x1F` | — (XOF) |
| SHAKE256 | `Shake256` | Arbitrary `vec[u8]` | 136 B | `0x1F` | — (XOF) |

All five fixed-output hashers (`Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Keccak256`) conform to the `Hasher` protocol.

## Fixed-Output SHA-3 and Keccak-256

Each fixed-output variant exposes one-shot (`<alg>`, `<alg>_str`, `<alg>_hex`, `<alg>_bytes_hex`) and streaming (`<alg>_new`, `<alg>_update`, `<alg>_update_slice`, `<alg>_update_str`, `<alg>_finalize`, `<alg>_reset`, `<alg>_clone`) APIs.

```fol
use hash: pkg = {"libhash"};

fun compare_sha3_and_keccak(): str = {
    // NIST SHA3-256 (pad 0x06) vs Ethereum Keccak-256 (pad 0x01)
    var nist: str = hash::sha3_256_hex("");
    var eth: str = hash::keccak256_hex("");
    return nist + " != " + eth;
};
```

> **Note on SHA3-256 vs Keccak-256:** They use the exact same `Keccak-f[1600]` permutation and 136-byte rate, differing only in the domain separation padding byte (`0x06` for FIPS 202 SHA-3 vs `0x01` for original Keccak / Ethereum).

## SHAKE128 & SHAKE256 Extendable-Output Functions (XOF)

SHAKE128 (128-bit security, rate 168 B) and SHAKE256 (256-bit security, rate 136 B) produce arbitrary-length output streams.

### One-Shot XOF

```fol
use hash: pkg = {"libhash"};

fun derive_mask(seed[bor]: vec[u8], out_len: int): vec[u8] = {
    return hash::shake256(seed, out_len);
};
```

Convenience hex helpers `shake128_hex(text, out_len)` and `shake256_hex(text, out_len)` are also exported.

### Streaming Absorb & Incremental Squeeze

```fol
use hash: pkg = {"libhash"};

pro stream_shake256(prefix[bor]: vec[u8], suffix[bor]: vec[u8]): vec[u8] = {
    var[mut] xof: hash::Shake256 = hash::shake256_new();
    hash::shake256_update([mut, bor]xof, prefix);
    hash::shake256_update([mut, bor]xof, suffix);

    // First squeeze pads and enters squeezing mode; subsequent squeezes continue the stream.
    var[mut] out: vec[u8] = {};
    hash::shake256_squeeze([mut, bor]xof, [mut, bor]out, 32);
    hash::shake256_squeeze([mut, bor]xof, [mut, bor]out, 64);
    return out;
};
```

- Once `shake128_squeeze` or `shake256_squeeze` is called, further `update` calls are ignored until `shake*_reset` is called.
- Use `shake128_clone` / `shake256_clone` to snapshot the sponge before or during squeezing.
- Multi-chunk squeezing produces the exact same byte sequence as a single squeeze of the combined length.
