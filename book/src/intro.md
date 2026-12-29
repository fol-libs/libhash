# Introduction

`libhash` is a **Layer 0** pure-FOL (`fol 0.8.x`, `fol_model = "memo"`)
library with zero external dependencies beyond FOL's bundled `std`. It provides
bit-exact, streaming, allocation-conscious implementations of the cryptographic
hashes, MACs, KDFs, XOFs, fast non-cryptographic hashes, and error-detecting
checksums used across the FOL ecosystem.

## What `libhash` Provides

- **Cryptographic Hashes:** SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256;
  SHA3-224, SHA3-256, SHA3-384, SHA3-512, Keccak-256; BLAKE3 (standard, keyed
  MAC, key derivation, and seekable XOF); legacy-compatibility SHA-1 and MD5.
- **Extendable-Output Functions (XOFs):** SHAKE128, SHAKE256, and random-access
  BLAKE3 `XofReader`.
- **Message Authentication & Key Derivation:** Generic RFC 2104 `Hmac` over any
  `HashAlg` (plus typed fixed-size `hmac_*` and constant-time `hmac_verify_*`),
  RFC 5869 HKDF (`hkdf_extract`, `hkdf_expand`, `hkdf_expand_into`,
  `hkdf_derive`), and RFC 8446 §7.1 TLS 1.3 `hkdf_expand_label`.
- **Fast Non-Cryptographic Hashes:** XXH32, XXH64, XXH3-64, XXH3-128,
  SipHash-2-4, SipHash-1-3, FNV-1a (32/64), and MurmurHash3 (x86-32 / x64-128).
- **Checksums:** Slicing-by-8 CRC-32 (IEEE, Castagnoli-C, Koopman-K) with
  `O(log n)` GF(2) `crc32_combine`, slicing-by-8 CRC-64 (ECMA-182, ISO), and
  deferred-modulo RFC 1950 Adler-32 with `adler32_combine`.
- **Dynamic Dispatch & File Streaming:** Tagged `AnyHasher` sum type across all
  13 `HashAlg` variants and 64 KiB buffered `hash_file`, `sha256_file`,
  `sha512_file`, `blake3_file`, and `crc32_file`.
- **Constant-Time Primitives & Hygiene:** `ct_eq_bytes`, `ct_eq_16/20/28/32/48/64`,
  `ct_eq_hex` backed directly by the compiler's `.bytes_equal_ct` intrinsic via
  branchless hex encoding, plus `zeroize_bytes`.

## Design Guarantees

1. **Zero `ali[exp]` wrappers:** All canonical public types (`Digest16`..`Digest64`,
   `Hash128`, `HashAlg`, `ChecksumAlg`, `HashError`, `AnyHasher`, and every
   hasher record) live directly in the `libhash::*` root package namespace so
   downstream libraries share nominal type identity.
2. **Inline stack buffers:** Cryptographic hashers store their pending block
   buffers (`arr[u8, 64]`, `arr[u8, 128]`, `arr[u8, 168]`) and state inline,
   avoiding heap allocations during `update` and `finalize`.
3. **Compile-time verified invariants:** Seven formal `thm` proofs check
   32-bit masking bounds, hex nibble ASCII ranges, digest/block size metadata,
   HKDF maximum output bounds, and BLAKE3 CV stack depth with zero `admit`.
