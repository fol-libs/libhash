# API Index & Ecosystem Migration

## Public Module & Symbol Index

All root exports are accessed via `use hash: pkg = {"libhash"};` (`hash::<symbol>`). Leaf helpers are exposed under `hash::bits::*` and `hash::tables::*`.

### Core Types, Metadata & Errors (`src/types.fol`, `src/digest.fol`, `src/ct.fol`)

- **Constants:** `VERSION` (`"0.1.0"`), `BLAKE3_CHUNK_LEN` (`1024`), `BLAKE3_MAX_CV_STACK` (`54`)
- **Types:** `Digest16`, `Digest20`, `Digest28`, `Digest32`, `Digest48`, `Digest64`, `Hash128`, `HashAlg` (14 variants), `ChecksumAlg`, `HashError`, `Hasher` (`std pro`), `AnyHasher`
- **Metadata & parsing:** `alg_output_size`, `alg_block_size`, `alg_hex_len`, `hkdf_max_len`, `alg_name`, `alg_from_name`, `hash_error_message`, `umul128`, `blake3_tree_max_depth`, `blake3_cv_stack_limit`
- **Digest & `Hash128` helpers:** `(DigestN)to_hex`, `(DigestN)to_hex_upper`, `(DigestN)to_vec`, `(Hash128)to_hex`, `(Hash128)to_le_bytes`, `(Hash128)to_be_bytes`, `(Hash128)to_digest16`, `hash128_eq`, `digestN_zero`, `digestN_from_bytes`, `digestN_from_hex`, `write_digestN_hex`, `write_hex_bytes`, `hex_encode_bytes`, `hex_encode_bytes_upper`, `hex_decode_bytes`
- **Constant-time & zeroization:** `ct_eq_bytes`, `ct_eq_16`, `ct_eq_20`, `ct_eq_28`, `ct_eq_32`, `ct_eq_48`, `ct_eq_64`, `ct_eq_hex`, `zeroize_bytes`, `zeroize_digest16`, `zeroize_digest20`, `zeroize_digest28`, `zeroize_digest32`, `zeroize_digest48`, `zeroize_digest64`
- **Leaf helpers (`bits::*` / `tables::*`):** `bits::hex_nibble_lower_ct`, `bits::hex_nibble_lower_ct_int`, `bits::hex_nibble_value_ct`, `bits::encode_hex_ct`, `tables::build_crc32_byte_lut`, `tables::build_crc64_byte_lut`, `tables::build_crc32_s8_lut`, `tables::build_crc64_s8_lut`

### Cryptographic Hashers & XOFs

- **SHA-2 (`src/sha2.fol`):** `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256` (`*_new`, `*_update`, `*_update_slice`, `*_update_str`, `*_finalize`, `*_reset`, `*_clone`, one-shot `<alg>`, `<alg>_str`, `<alg>_hex`, `<alg>_bytes_hex`)
- **SHA-3 & SHAKE (`src/sha3.fol`):** `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`, `Keccak256` (full streaming + one-shot); `Shake128`, `Shake256` (`*_new`, `*_update*`, `*_squeeze`, `*_reset`, `*_clone`, `shake128`, `shake128_hex`, `shake256`, `shake256_hex`)
- **BLAKE3 (`src/blake3.fol`):** `Blake3ChunkState`, `Blake3`, `XofReader`, `blake3_new`, `blake3_new_keyed`, `blake3_new_derive_key`, `blake3_update*`, `blake3_finalize`, `blake3_finalize_xof`, `blake3_reset`, `blake3_zeroize`, `blake3_clone`, `xof_seek` (`/ HashError`), `xof_fill` (`/ HashError`), `xof_read` (`/ HashError`), `blake3`, `blake3_str`, `blake3_hex`, `blake3_bytes_hex`, `blake3_keyed`, `blake3_derive_key`
- **Legacy (`src/legacy.fol`):** `Sha1`, `Md5` (full streaming + one-shot)
- **Dynamic & File Streaming (`src/stream.fol`):** `any_hasher_new`, `any_hasher_alg`, `any_hasher_update*`, `any_hasher_finalize`, `any_hasher_finalize_hex`, `any_hasher_reset`, `any_hasher_clone`, `any_hasher_zeroize`, `hash_bytes`, `hash_hex`, `hash_file`, `hash_file_hex`, `sha256_file`, `sha512_file`, `blake3_file`

### Authentication & Key Derivation

- **HMAC (`src/hmac.fol`):** `Hmac`, `hmac_new`, `hmac_update*`, `hmac_finalize`, `hmac_finalize_hex`, `hmac_verify`, `hmac_reset`, `hmac_zeroize`, `hmac_clone`, `hmac_bytes`, `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `hmac_sha3_256`, `hmac_sha1`, `hmac_md5`, `hmac_verify_bytes`, `hmac_verify_sha256`, `hmac_verify_sha384`, `hmac_verify_sha512`, `hmac_verify_sha3_256`, `hmac_verify_sha1`, `hmac_verify_md5`
- **HKDF (`src/hkdf.fol`):** `hkdf_extract`, `hkdf_expand`, `hkdf_expand_into`, `hkdf_derive`, `hkdf_expand_label`

### Fast Hashes & Checksums

- **xxHash (`src/xxhash.fol`):** `Xxh32`, `Xxh64`, `Xxh3_64`, `Xxh3_128` (full streaming + `xxh32`, `xxh32_str`, `xxh64`, `xxh64_str`, `xxh3_64`, `xxh3_64_str`, `xxh3_64_seeded`, `xxh3_64_with_secret`, `xxh3_128`, `xxh3_128_str`, `xxh3_128_seeded`, `xxh3_128_with_secret`, `xxh3_64_new_seeded`, `xxh3_64_new_with_secret`, `xxh3_128_new_seeded`, `xxh3_128_new_with_secret`)
- **SipHash (`src/siphash.fol`):** `SipHash`, `siphash24_new`, `siphash13_new`, `siphash_update*`, `siphash_finalize`, `siphash_reset`, `siphash_clone`, `siphash24`, `siphash24_str`, `siphash13`, `siphash13_str`
- **FNV-1a & MurmurHash3 (`src/fast.fol`):** `fnv1a_32`, `fnv1a_32_str`, `fnv1a_64`, `fnv1a_64_str`, `murmur3_32`, `murmur3_32_str`, `murmur3_128`, `murmur3_128_str`
- **CRC (`src/crc.fol`):** `Crc32`, `Crc64`, `crc32_new` (`/ HashError`), `crc32_ieee_new`, `crc32_castagnoli_new`, `crc32_koopman_new`, `crc32_update*`, `crc32_finalize`, `crc32_reset`, `crc32_clone`, `crc32_ieee*`, `crc32_castagnoli*`, `crc32_koopman*`, `crc32_combine` (`/ HashError`), `crc32_file`, `crc32_file_alg`, `crc64_new` (`/ HashError`), `crc64_ecma_new`, `crc64_iso_new`, `crc64_update*`, `crc64_finalize`, `crc64_reset`, `crc64_clone`, `crc64_ecma*`, `crc64_iso*`, `crc64_combine` (`/ HashError`)
- **Adler-32 (`src/adler32.fol`):** `Adler32`, `adler32_new`, `adler32_update*`, `adler32_finalize`, `adler32_reset`, `adler32_clone`, `adler32`, `adler32_str`, `adler32_combine`

## Migrating from Bundled `std::hash` and `std::codec`

| Bundled `std` Call | `libhash` Replacement | Improvement |
|---|---|---|
| `std::hash::sha256_hex(s)` | `hash::sha256_hex(s)` | Identical output; zero per-call constant allocation |
| `std::hash::sha256_bytes_hex([bor]b)` | `hash::sha256_bytes_hex([bor]b)` | Inline 64B stack buffer; typed `Digest32` also available |
| `std::hash::sha256_start/update/digest` | `hash::sha256_new/update/finalize` | In-place `[mut, bor]` updates with zero heap copies |
| `std::hash::fnv1a(s)` | `hash::fnv1a_32_str(s)` | Exact 32-bit parity plus `fnv1a_64` and `vec[u8]` inputs |
| `std::codec::crc32(s)` | `hash::crc32_ieee_str(s)` | Zero-alloc stack byte LUT (`<256B`) & slicing-by-8 (`>=256B`), streaming, `vec[u8]`, Castagnoli/Koopman |

## FOL Ecosystem Consumer Map

| Downstream Library | Recommended `libhash` Primitives |
|---|---|
| **`libluna`** | `sha256_bytes_hex`, `sha256_hex`, `sha256_file` (and optional `blake3` for content-addressed caches) |
| **`libsafe`** | `HashAlg`, `Sha256`/`Sha384`/`Sha512`, `hmac_sha256/384/512`, `hmac_verify_bytes`, `hkdf_extract`, `hkdf_expand`, `hkdf_expand_into`, `hkdf_expand_label`, `ct_eq_32/48/64`, `zeroize_bytes`, `zeroize_digest*`, `hmac_zeroize`, `blake3_zeroize` |
| **`libself`** | `blake3` → `Digest32` for deterministic `NodeId` derivation |
| **`libdice`** | `hmac_sha1`, `hmac_verify_sha1`, `hmac_verify_md5`, `md5_str`, `crc32_ieee` (STUN/TURN RFC 5389/8489 credentials, `MESSAGE-INTEGRITY`, `FINGERPRINT`) |
| **`libpack`** | `crc32_ieee`, `crc32_combine`, `crc64_ecma`, `crc64_combine`, `adler32`, `adler32_combine`, `xxh32` (LZ4), `xxh64` (zstd) |
| **`librepo`** | Streaming `Sha1` / `Sha256` for Git object IDs + `crc32_ieee` for packfile `.idx` v2 |
| **`libmake`** | `blake3_file` + streaming `Blake3` for hermetic build DAG artifact caching |
| **`libkval`** | `crc32_castagnoli` (WAL/SSTable integrity), `xxh3_64` / `xxh3_128` (Bloom filters & sharding), `siphash24` (memtable indexing) |
