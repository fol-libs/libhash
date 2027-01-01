# Introduction

`libhash` is a **Layer 0** pure-FOL (`fol` 0.11.1 or newer, `fol_model = "memo"`)
library with zero external dependencies beyond FOL's bundled `std`. It provides
bit-exact, streaming, allocation-conscious implementations of the cryptographic
hashes, MACs, KDFs, XOFs, fast non-cryptographic hashes, and error-detecting
checksums used across the FOL ecosystem.

## What `libhash` Provides

- **Cryptographic Hashes:** SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224,
  SHA-512/256; SHA3-224, SHA3-256, SHA3-384, SHA3-512, Keccak-256; BLAKE3
  (standard, keyed MAC, key derivation, and seekable XOF); legacy-compatibility
  SHA-1 and MD5.
- **Extendable-Output Functions (XOFs):** SHAKE128, SHAKE256, and overflow-safe
  random-access BLAKE3 `XofReader`.
- **Message Authentication & Key Derivation:** Zero-copy RFC 2104 `Hmac` over
  all 14 `HashAlg` variants (plus typed fixed-size `hmac_*` and constant-time
  `hmac_verify_*`), RFC 5869 HKDF (`hkdf_extract`, `hkdf_expand`, zero-intermediate
  `hkdf_expand_into`, `hkdf_derive`), and RFC 8446 §7.1 TLS 1.3 `hkdf_expand_label`.
- **Fast Non-Cryptographic Hashes:** XXH32, XXH64, zero-alloc one-shot and
  custom-secret streaming XXH3-64 / XXH3-128, SipHash-2-4, SipHash-1-3,
  FNV-1a (32/64), and MurmurHash3 (x86-32 / x64-128).
- **Checksums:** Slicing-by-8 and zero-alloc short-input CRC-32 (IEEE,
  Castagnoli-C, Koopman-K) with `O(log n)` GF(2) `crc32_combine`, CRC-64
  (ECMA-182, ISO) with `O(log n)` GF(2) `crc64_combine`, and deferred-modulo
  RFC 1950 Adler-32 with `adler32_combine`.
- **Dynamic Dispatch & File Streaming:** Tagged `AnyHasher` sum type across all
  14 `HashAlg` variants, 64 KiB buffered `hash_file`, concrete direct
  `sha256_file` / `sha512_file` / `blake3_file`, and `crc32_file` / `crc32_file_alg`.
- **Constant-Time Primitives & Hygiene:** `ct_eq_bytes`, `ct_eq_16/20/28/32/48/64`,
  branchless `ct_eq_hex` backed directly by the compiler's `.bytes_equal_ct`
  intrinsic, plus explicit zeroization (`zeroize_bytes`, `zeroize_digest16..64`,
  `hmac_zeroize`, `blake3_zeroize`, `any_hasher_zeroize`).

## Design Guarantees

1. **Zero `ali[exp]` wrappers:** All canonical public types (`Digest16`..`Digest64`,
   `Hash128`, `HashAlg`, `ChecksumAlg`, `HashError`, `AnyHasher`, and every
   hasher record) live directly in the `libhash::*` root package namespace so
   downstream libraries share nominal type identity.
2. **Inline stack buffers & zero-alloc one-shots:** Cryptographic hashers store
   their pending block buffers (`arr[u8, 64]`, `arr[u8, 128]`, `arr[u8, 168]`)
   and state inline; short one-shot CRCs use stack `arr[int, 256]` tables and
   one-shot XXH3 operates on stack `arr[u8, 192]` secrets.
3. **Compile-time verified invariants:** Eight formal `thm` proofs check 32-bit
   masking bounds, hex nibble ASCII ranges, branchless CT hex nibble equivalence,
   digest/block size metadata across all 14 `HashAlg` variants, HKDF maximum
   output bounds, and BLAKE3 CV stack depth with zero `admit`.
