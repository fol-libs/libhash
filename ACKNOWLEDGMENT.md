# Acknowledgments

`libhash` is a pure-FOL cryptographic hashing, MAC, KDF, XOF, fast
non-cryptographic hashing, and checksum library. All algorithms are implemented
from scratch in pure FOL against the following primary specifications, papers,
and reference repositories.

## Cryptographic Standards & Specifications

- **NIST FIPS 180-4** (*Secure Hash Standard*, Public Domain) and **IETF RFC
  3174** — specifications, initial hash values, round constants, padding rules,
  and CAVP test vectors for SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256,
  and SHA-1.
- **NIST FIPS 202** (*SHA-3 Standard: Permutation-Based Hash and
  Extendable-Output Functions*, Public Domain) and the **Keccak Team**
  ([`XKCP/XKCP`](https://github.com/XKCP/XKCP), CC0 / Public Domain) —
  Keccak-f[1600] sponge permutation, domain separation bytes, SHA3-224/256/384/512,
  SHAKE128, SHAKE256, and pre-NIST Keccak-256.
- **IETF RFC 1321** (Ronald L. Rivest, 1992) — MD5 message-digest algorithm
  and Section A.5 test vectors, included strictly for legacy protocol
  compatibility.
- **IETF RFC 2104**, **RFC 4231**, and **RFC 2202** — keyed-hashing for message
  authentication (HMAC) construction and official test vectors for SHA-2, SHA-1,
  and MD5.
- **IETF RFC 5869** (Hugo Krawczyk & Pasi Eronen, 2010) — HMAC-based
  Extract-and-Expand Key Derivation Function (HKDF) and official test cases.
- **IETF RFC 8446 §7.1** (TLS 1.3 `HKDF-Expand-Label`) and **IETF RFC 9001**
  (QUIC v1 Initial key-schedule test vectors).

## Reference Implementations & API Inspiration

- **[`BLAKE3-team/BLAKE3`](https://github.com/BLAKE3-team/BLAKE3)**
  (CC0-1.0 / Apache-2.0 — Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves,
  and Zooko Wilcox-O'Hearn) — `blake3.pdf` specification, `reference_impl.rs`
  Merkle CV stack & seekable XOF design, and official `test_vectors.json`.
- **[`RustCrypto/hashes`](https://github.com/RustCrypto/hashes)**
  (MIT / Apache-2.0 — RustCrypto contributors) — inspiration for streaming
  `new`/`update`/`finalize`/`reset` ergonomics and fixed-size digest types.
- **[`Cyan4973/xxHash`](https://github.com/Cyan4973/xxHash)**
  (BSD-2-Clause — Yann Collet) — XXH32, XXH64, XXH3-64, and XXH3-128 algorithm
  specifications, 192-byte default secret, length buckets, and sanity vectors.
- **Jean-Philippe Aumasson & Daniel J. Bernstein**
  (*SipHash: a fast short-input PRF*, 2012, CC0-1.0) — SipHash-2-4 and
  SipHash-1-3 round functions and official 64-entry test vector table.
- **Glenn Fowler, Landon Curt Noll & Kiem-Phong Vo**
  (IETF `draft-eastlake-fnv`, Public Domain) — FNV-1a 32-bit and 64-bit offset
  bases, primes, and test vectors.
- **Austin Appleby** ([`aappleby/smhasher`](https://github.com/aappleby/smhasher),
  Public Domain) — MurmurHash3 (`x86_32` and `x64_128`) algorithms and
  verification hashes (`0xB0F57EE3` and `0x6384BA69`).

## Checksums & Optimization Algorithms

- **Michael E. Kounavis & Frank L. Berry** (*A Systematic Approach to Building
  High Performance Software-Based CRC Generators*, 2005) — slicing-by-8 lookup
  table CRC-32 and CRC-64 evaluation.
- **IEEE 802.3**, **Guy Castagnoli** (CRC-32C, RFC 3720), **Philip Koopman**
  (CRC-32K `0xEB31D82E`), **ECMA-182**, and **ISO 3309** — reflected CRC
  polynomials and standard `"123456789"` check values.
- **Mark Adler** ([`madler/zlib`](https://github.com/madler/zlib), zlib
  license) & **IETF RFC 1950** — Adler-32 (`NMAX = 5552` deferred modulo),
  `adler32_combine`, and `O(log n)` GF(2) matrix-squaring `crc32_combine`.
