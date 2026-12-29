# HKDF (RFC 5869) & TLS 1.3 Labels (RFC 8446)

`libhash` implements **HKDF** (RFC 5869) over all 14 `HashAlg` variants, along with **TLS 1.3 `HKDF-Expand-Label`** (RFC 8446 §7.1, also used by QUIC v1 RFC 9001).

## Core HKDF Routines

| Routine | Kind | Output | Description |
|---|---|---|---|
| `hkdf_extract(alg, salt[bor], ikm[bor])` | `fun` | `vec[u8]` | Compute `PRK = HMAC(salt, ikm)` (uses `HashLen` zero bytes when `salt` is empty) |
| `hkdf_expand(alg, prk[bor], info[bor], out_len)` | `fun` | `vec[u8] / HashError` | Expand `PRK` with `info` into `out_len` bytes (`0 <= out_len <= 255 * HashLen`) |
| `hkdf_expand_into(alg, prk[bor], info[bor], out[mut, bor], out_len)` | `pro` | `non / HashError` | Append `out_len` derived bytes directly into `out` (zero intermediate `okm` allocation) |
| `hkdf_derive(alg, salt[bor], ikm[bor], info[bor], out_len)` | `fun` | `vec[u8] / HashError` | Combined Extract + Expand (zeroizes intermediate `PRK` on both `Ok` and `Err` paths) |
| `hkdf_expand_label(alg, secret[bor], label, context[bor], out_len)` | `fun` | `vec[u8] / HashError` | TLS 1.3 / QUIC `HkdfLabel` framing (`"tls13 " + label`) |

## Error Bounds

The maximum output length for `hkdf_expand` and `hkdf_expand_into` is `hkdf_max_len(alg) == 255 * alg_output_size(alg)` (formally proven `<= 16320` bytes by `thm hkdf_max_output_bound`):

- `out_len < 0` reports `HashError::InvalidLength(out_len)`.
- `out_len > hkdf_max_len(alg)` reports `HashError::OutputTooLong(out_len)`.
- `hkdf_expand_label` additionally validates `out_len <= 65535`, `len("tls13 " + label) <= 255`, and `len(context) <= 255`.

## RFC 5869 Example

```fol
use hash: pkg = {"libhash"};

fun derive_subkeys(
    salt[bor]: vec[u8],
    ikm[bor]: vec[u8],
): vec[u8] / hash::HashError = {
    var prk: vec[u8] = hash::hkdf_extract(hash::HashAlg::Sha256, salt, ikm);
    var info: vec[u8] = .str_bytes("app-v1-aead-key");
    var okm: vec[u8] = hash::hkdf_expand(hash::HashAlg::Sha256, [bor]prk, [bor]info, 32) || report;
    return okm;
};
```

For single-step derivation when the PRK is not reused across multiple `info` labels:

```fol
var okm: vec[u8] = hash::hkdf_derive(
    hash::HashAlg::Sha256,
    [bor]salt,
    [bor]ikm,
    [bor]info,
    42,
) || report;
```

## TLS 1.3 & QUIC v1 `HKDF-Expand-Label`

`hkdf_expand_label` encodes the RFC 8446 §7.1 `HkdfLabel` struct:

```text
uint16 length = out_len;
opaque label<7..255> = "tls13 " + label;
opaque context<0..255> = context;
```

```fol
use hash: pkg = {"libhash"};

fun quic_initial_key(client_initial_secret[bor]: vec[u8]): vec[u8] / hash::HashError = {
    var empty_ctx: vec[u8] = {};
    return hash::hkdf_expand_label(
        hash::HashAlg::Sha256,
        client_initial_secret,
        "quic key",
        [bor]empty_ctx,
        16,
    ) || report;
};
```

`hkdf_expand_label` is verified against the RFC 9001 Appendix A.1 QUIC v1 Initial secret, `quic key`, `quic iv`, and `quic hp` vectors, and HMAC-SHA256 is verified against the `libsafe` SSH/QUIC exporter secret vector.

## Transient Secret Cleanup

Both `hkdf_expand_into` and `hkdf_expand` precompute `inner_init` and `outer_init` once, stream `prev || info || ctr` without concatenating into a temporary message buffer, and wipe `kbuf`, `ipad`, `opad`, `inner_dig`, and chained `T(i)` blocks before returning (`hkdf_expand_into` also wipes `inner_init`, `outer_init`, and per-block hasher states). `hkdf_derive` wipes the intermediate `PRK` on both success and error paths.
