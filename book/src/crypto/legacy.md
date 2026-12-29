# Legacy Compatibility (SHA-1 & MD5)

> **Security Warning:** **MD5** and **SHA-1** are cryptographically broken for collision resistance and digital signatures. **Never** use them for new security protocols, password storage, file integrity against adversaries, or signature schemes. Use [SHA-256 / SHA-512](sha2.md), [SHA3-256](sha3.md), or [BLAKE3](blake3.md) instead.

`libhash` includes `Sha1` (FIPS 180-4 / RFC 3174) and `Md5` (RFC 1321) **solely** for interoperability with existing wire protocols and repository formats:

- **Git v1 object IDs** (`librepo`): SHA-1 over `"blob <len>\0<body>"`
- **STUN / TURN RFC 5389 long-term credentials & `MESSAGE-INTEGRITY`** (`libdice`): MD5 credential hashing (`username:realm:password`) and HMAC-SHA1 message integrity
- **Legacy checksum verification** against historical manifests

## Variants

| Algorithm | Struct | Digest Type | Output | Block Size | `HashAlg` Variant |
|---|---|---|---:|---:|---|
| SHA-1 | `Sha1` | `Digest20` | 20 B | 64 B | `HashAlg::Sha1` |
| MD5 | `Md5` | `Digest16` | 16 B | 64 B | `HashAlg::Md5` |

Both `Sha1` and `Md5` conform to the `Hasher` protocol (`output_size`, `block_size`, `finalize_vec`, `finalize_hex`) and work with `AnyHasher` and `Hmac`.

## SHA-1 Example (Git Object Hashing)

Streaming avoids concatenating the Git object header and body in memory:

```fol
use std: pkg = {"std"};
use hash: pkg = {"libhash"};

pro git_blob_oid(body[bor]: vec[u8]): str = {
    var[mut] h: hash::Sha1 = hash::sha1_new();
    hash::sha1_update_str([mut, bor]h, "blob " + std::fmt::int_to_str(.len(body)));
    var nul: vec[u8] = { 0 };
    hash::sha1_update([mut, bor]h, [bor]nul);
    hash::sha1_update([mut, bor]h, body);
    return hash::sha1_finalize([bor]h).to_hex();
};
```

## MD5 Example (RFC 5389 STUN Long-Term Credential)

```fol
use hash: pkg = {"libhash"};

fun stun_ha1(user: str, realm: str, password: str): hash::Digest16 = {
    return hash::md5_str(user + ":" + realm + ":" + password);
};
```

## Available Routines

Both `sha1` and `md5` provide the full standard surface:

- One-shot: `sha1`, `sha1_str`, `sha1_hex`, `sha1_bytes_hex`, `md5`, `md5_str`, `md5_hex`, `md5_bytes_hex`
- Streaming: `*_new`, `*_update`, `*_update_slice`, `*_update_str`, `*_finalize`, `*_reset`, `*_clone`
- HMAC: `hmac_sha1`, `hmac_verify_sha1`, `hmac_md5`, or `hmac_new(HashAlg::Sha1, key)`
