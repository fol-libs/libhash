# CRC-32, CRC-64 & Adler-32

`libhash` implements slicing-by-8 CRC-32 and CRC-64 checksums (with zero-allocation stack 256-entry tables for short one-shots `< 256` bytes), deferred-modulo Adler-32, `O(log n)` GF(2) parallel chunk combining (`crc32_combine`, `crc64_combine`, `adler32_combine`), and buffered file checksum helpers.

## Checksum Variants

| Variant | `ChecksumAlg` | Reflected Polynomial | `"123456789"` Check | Standard Uses |
|---|---|---|---|---|
| CRC-32 IEEE | `Crc32Ieee` | `0xEDB88320` | `0xCBF43926` | gzip, ZIP, PNG, Ethernet, STUN `FINGERPRINT`, Git `.idx` |
| CRC-32C (Castagnoli) | `Crc32Castagnoli` | `0x82F63B78` | `0xE3069283` | iSCSI, SCTP, RocksDB/LevelDB WAL & SSTables, ext4 |
| CRC-32K (Koopman) | `Crc32Koopman` | `0xEB31D82E` | `0x2D3DD0AE` | Storage/embedded framing with higher Hamming distance |
| CRC-64 ECMA-182 | `Crc64Ecma` | `0xC96C5795D7870F42` | `0x995DC9BBDF1939FA` | XZ/LZMA2 streams, cloud object checksums |
| CRC-64 ISO | `Crc64Iso` | `0xD800000000000000` | `0xB90956C775A41001` | ISO 3309 / HDLC framing |
| Adler-32 | `Adler32` | Mod `65521` (`NMAX = 5552`) | `0x091E01DE` | zlib / RFC 1950 stream trailers |

## Checked `ChecksumAlg` Validation

Dynamic constructors and combiners validate the `ChecksumAlg` variant and report `HashError::UnsupportedAlgorithm(...)` on mismatches rather than silently falling back:

- `crc32_new(alg): Crc32 / HashError` (accepts `Crc32Ieee`, `Crc32Castagnoli`, `Crc32Koopman`)
- `crc32_combine(alg, crc1, crc2, len2): int / HashError`
- `crc32_file_alg(alg, path): int / HashError`
- `crc64_new(alg): Crc64 / HashError` (accepts `Crc64Ecma`, `Crc64Iso`)
- `crc64_combine(alg, crc1, crc2, len2): int / HashError`

The algorithm-specific constructors (`crc32_ieee_new`, `crc32_castagnoli_new`, `crc32_koopman_new`, `crc64_ecma_new`, `crc64_iso_new`) are infallible.

## CRC-32

### One-Shot

- `crc32_ieee(data[bor])` / `crc32_ieee_str(text)`
- `crc32_castagnoli(data[bor])` / `crc32_castagnoli_str(text)`
- `crc32_koopman(data[bor])` / `crc32_koopman_str(text)`

Short inputs (`< 256` B) use a stack-allocated `arr[int, 256]` lookup table (zero heap allocation); inputs `>= 256` B use slicing-by-8. All CRC-32 routines return an unsigned 32-bit value in `0..4294967295`.

### Streaming & Table Reuse

Because `crc32_*_new` builds the 2048-entry slicing-by-8 lookup table once and stores it in the `Crc32` record, reuse a single `Crc32` instance via `crc32_reset` when checksumming many blocks:

```fol
use hash: pkg = {"libhash"};

pro checksum_blocks(blocks[bor]: vec[vec[u8]]): vec[int] = {
    var[mut] c: hash::Crc32 = hash::crc32_castagnoli_new();
    var[mut] out: vec[int] = {};
    var[mut] i: int = 0;
    while (i < .len(blocks)) {
        hash::crc32_reset([mut, bor]c);
        hash::crc32_update([mut, bor]c, [bor]blocks[i]);
        out.push(hash::crc32_finalize([bor]c));
        i = i + 1;
    };
    return out;
};
```

Also supports `crc32_update_slice`, `crc32_update_str`, and `crc32_clone`.

### Combining Independent Chunk CRCs

`crc32_combine(alg, crc1, crc2, len2)` computes `CRC(A || B)` from `CRC(A)`, `CRC(B)`, and `len(B)` in `O(log len2)` GF(2) 32×32 matrix operations:

```fol
var c1: int = hash::crc32_ieee_str("1234");
var c2: int = hash::crc32_ieee_str("56789");
var combined: int = hash::crc32_combine(hash::ChecksumAlg::Crc32Ieee, c1, c2, 5) || report;
// combined == 0xCBF43926
```

### File Streaming

- `crc32_file(path: str): int / HashError` — 64 KiB streaming IEEE CRC-32
- `crc32_file_alg(alg: ChecksumAlg, path: str): int / HashError` — streaming CRC-32 for IEEE, Castagnoli, or Koopman

## CRC-64

- One-shot: `crc64_ecma`, `crc64_ecma_str`, `crc64_iso`, `crc64_iso_str`
- Streaming: `crc64_new(alg)` (checked), `crc64_ecma_new()`, `crc64_iso_new()`, `crc64_update`, `crc64_update_slice`, `crc64_update_str`, `crc64_finalize`, `crc64_reset`, `crc64_clone`
- Combine: `crc64_combine(alg, crc1, crc2, len2): int / HashError` — `O(log len2)` GF(2) 64×64 matrix squaring for both ECMA-182 and ISO 3309.

```fol
var c1: int = hash::crc64_ecma_str("1234");
var c2: int = hash::crc64_ecma_str("56789");
var sum: int = hash::crc64_combine(hash::ChecksumAlg::Crc64Ecma, c1, c2, 5) || report;
var hex: str = hash::bits::u64_to_hex(sum);
```

## Adler-32

RFC 1950 Adler-32 defers modulo `65521` reduction for up to `NMAX = 5552` bytes per batch to minimize division instructions:

- One-shot: `adler32(data[bor])`, `adler32_str(text)`
- Streaming: `adler32_new()`, `adler32_update`, `adler32_update_slice`, `adler32_update_str`, `adler32_finalize`, `adler32_reset`, `adler32_clone`
- Combine: `adler32_combine(a1, a2, len2): int`

```fol
var a1: int = hash::adler32_str("1234");
var a2: int = hash::adler32_str("56789");
var full: int = hash::adler32_combine(a1, a2, 5);
// full == 0x091E01DE
```
