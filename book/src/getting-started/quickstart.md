# Quickstart & Algorithm Selection

## Choosing the Right Algorithm

| Use Case | Recommended Algorithm | Why |
|---|---|---|
| General content addressing & build caching | `blake3` or `sha256` | BLAKE3 is fast and supports keyed/KDF/XOF modes; SHA-256 is ubiquitous. |
| TLS 1.3 / SSH / standard protocols | `sha256`, `sha384`, `sha512`, `hmac_*`, `hkdf_*` | Exact FIPS 180-4, RFC 2104, RFC 5869, and RFC 8446 compliance. |
| Ethereum / Keccak-based signatures | `keccak256` | Pre-NIST `0x01` domain separator matching Ethereum tooling. |
| Sponge-based digests & variable output | `sha3_256`, `shake128`, `shake256` | NIST FIPS 202 compliant. |
| Message authentication (MAC) | `hmac_sha256` or `blake3_keyed` | Always verify tags with `hmac_verify_*` or `ct_eq_*`. |
| Key derivation from high-entropy secrets | `hkdf_derive` / `hkdf_expand_label` or `blake3_derive_key` | Structured domain separation and length bounds. |
| Hash tables, Bloom filters, sharding | `xxh3_64` / `xxh3_128` | High throughput and strong avalanche across all input sizes. |
| DoS-resistant keyed hash tables | `siphash24` / `siphash13` | 128-bit keyed PRF resisting hash-flooding attacks. |
| Storage / WAL / archive integrity | `crc32_castagnoli`, `crc32_ieee`, `adler32`, `crc64_ecma` | Fast slicing-by-8 LUTs and `O(log n)` `crc32_combine` / `crc64_combine`. |
| Legacy Git v1 / STUN / TURN compat only | `sha1`, `md5` | Do not use for new collision-resistant security designs. |

## End-to-End Example

```fol
use std: pkg = {"std"};
use hash: pkg = {"libhash"};

pro[] demo(): non = {
    // One-shot SHA-256
    var d: hash::Digest32 = hash::sha256_str("hello world");
    var hex: str = d.to_hex();

    // Non-destructive streaming SHA-256 with clone and reset
    var[mut] h: hash::Sha256 = hash::sha256_new();
    hash::sha256_update_str([mut, bor]h, "hello");
    var prefix_dig: hash::Digest32 = hash::sha256_finalize([bor]h);
    var[mut] forked: hash::Sha256 = hash::sha256_clone([bor]h);
    hash::sha256_update_str([mut, bor]h, " world");
    hash::sha256_update_str([mut, bor]forked, " fol");
    var same: bol = hash::ct_eq_32([bor]d, [bor]hash::sha256_finalize([bor]h));

    // Dynamic algorithm dispatch via AnyHasher
    var[mut] dyn: hash::AnyHasher = hash::any_hasher_new(hash::HashAlg::Blake3);
    hash::any_hasher_update_str([mut, bor]dyn, "hello world");
    var b3_hex: str = hash::any_hasher_finalize_hex([bor]dyn);

    // 64 KiB buffered file hashing
    var file_hex: str = hash::hash_file_hex(hash::HashAlg::Sha256, "README.md") || on(e) {
        hash::hash_error_message([bor]e)
    };
    std::io::echo_str(hex + " " + b3_hex + " " + file_hex);
    return;
};
```
