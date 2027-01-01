# libhash

Pure-FOL (`fol` 0.11.1 or newer, `fol_model = "memo"`) cryptographic hashing, MAC, KDF,
XOF, fast non-cryptographic hashing, and checksum library. Zero external
dependencies beyond FOL's bundled `std`.

## Algorithms

| Family | Algorithms | Output |
|---|---|---|
| **SHA-2** | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 | 28, 32, 48, 64, 28, 32 B |
| **SHA-3 & Keccak** | SHA3-224, SHA3-256, SHA3-384, SHA3-512, Keccak-256 | 28, 32, 48, 64, 32 B |
| **XOFs** | SHAKE128, SHAKE256, BLAKE3 seekable `XofReader` | Arbitrary |
| **BLAKE3** | Standard hash, keyed MAC, `derive_key` KDF, seekable XOF | 32 B / Arbitrary |
| **Legacy Compat** | SHA-1 (FIPS 180-4 / Git v1 / STUN), MD5 (RFC 1321 / STUN) | 20 B, 16 B |
| **MAC** | Generic RFC 2104 `Hmac` over any `HashAlg`, typed `hmac_*` & `hmac_verify_*` | Alg output size |
| **KDF** | RFC 5869 HKDF (`Extract`, `Expand`, `Derive`), RFC 8446 §7.1 `hkdf_expand_label` | Up to `255 * HashLen` |
| **Fast Non-Crypto** | XXH32, XXH64, XXH3-64, XXH3-128 (incl. streaming custom-secret), SipHash-2-4, SipHash-1-3, FNV-1a (32/64), MurmurHash3 (32/128) | 32 / 64 / 128 bit |
| **Checksums** | CRC-32 (IEEE, Castagnoli-C, Koopman-K) + `crc32_combine`, CRC-64 (ECMA, ISO) + `crc64_combine`, Adler-32 + `adler32_combine` | 32 / 64 bit |
| **Constant-Time** | `ct_eq_bytes`, `ct_eq_16/20/28/32/48/64`, branchless `ct_eq_hex` (backed by `.bytes_equal_ct`), `zeroize_bytes`, `zeroize_digest*`, `hmac_zeroize`, `blake3_zeroize` | `bol` / `non` |

> **Legacy Notice:** `SHA-1` and `MD5` are cryptographically broken for
> collision resistance and digital signatures. Use them only for legacy wire or
> format compatibility (such as Git v1 objects or RFC 5389 STUN/TURN).

## Installation

Add `libhash` to `build.fol`:

```fol
build.add_dep({
    alias = "libhash",
    source = "git",
    target = "git+https://github.com/fol-libs/libhash.git",
    version = "tag:v0.2.1",
});
```

Import in your FOL source:

```fol
use hash: pkg = {"libhash"};
```

## Quickstart

```fol
use hash: pkg = {"libhash"};

pro[] example(): non / hash::HashError = {
    // One-shot and streaming SHA-256
    var hex: str = hash::sha256_hex("abc");
    var[mut] h: hash::Sha256 = hash::sha256_new();
    hash::sha256_update_str([mut, bor]h, "ab");
    hash::sha256_update_str([mut, bor]h, "c");
    var dig: hash::Digest32 = hash::sha256_finalize([bor]h);

    // BLAKE3 with seekable XOF
    var[mut] b3: hash::Blake3 = hash::blake3_new();
    hash::blake3_update_str([mut, bor]b3, "hello");
    var[mut] xof: hash::XofReader = hash::blake3_finalize_xof([bor]b3);
    hash::xof_seek([mut, bor]xof, 64) || report;
    var extra: vec[u8] = hash::xof_read([mut, bor]xof, 32) || report;

    // Constant-time HMAC-SHA256 verification
    var key: vec[u8] = .str_bytes("secret-key");
    var msg: vec[u8] = .str_bytes("payload");
    var tag: hash::Digest32 = hash::hmac_sha256([bor]key, [bor]msg);
    var ok: bol = hash::hmac_verify_sha256([bor]key, [bor]msg, [bor]tag);

    // Fast hashing and checksums
    var xh: int = hash::xxh3_64([bor]msg);
    var crc: int = hash::crc32_ieee([bor]msg);
    var adl: int = hash::adler32([bor]msg);
    return;
};
```

## From C

The release build also installs a shared library and the header `hash.h`. See
[Using libhash from C](book/src/reference/c-library.md).

## Commands

Build recipes live in `.make.lua` for [oslo](https://github.com/termworks/oslo):

```sh
oslo make fmt       # format all FOL sources
oslo make check     # typecheck and verify all 8 formal thm proofs
oslo make test      # run all 9 reference test suites
oslo make verify    # fmt-check + check + test
oslo make build     # build release static library (.fol/install/lib/liblibhash.a)
```

## Documentation

Full guides, algorithm details, architecture notes, and API index live in
[`book/`](book/src/SUMMARY.md) (built with `mdbook build book`).

## Acknowledgments & License

See [ACKNOWLEDGMENT.md](ACKNOWLEDGMENT.md) for upstream specifications and
reference project credits. Licensed under the MIT License — see
[LICENSE](LICENSE).
