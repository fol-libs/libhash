# Architecture, Zero-Alloc Digests & Formal Proofs

`libhash` is designed specifically for FOL `0.8.x` (`fol_model = "memo"`), keeping type identity nominal-clean across package boundaries, eliminating heap churn in hot compression loops, guarding every slice/XOF boundary against signed 64-bit overflow, and proving core invariants at compile time.

## Package Layout & Zero `ali[exp]` Policy

In FOL `0.8.x`, `ali[exp]` creates a nominal type distinct from its underlying target across packages. To guarantee that `libsafe`, `libself`, `libdice`, `libluna`, and user code all share identical `libhash::Digest32`, `libhash::HashAlg`, and `libhash::HashError` types without conversion shims:

- **All canonical public types and routines live directly in `src/`** (the root `libhash` package namespace), with **zero `ali[exp]` wrappers**.
- **Only two zero-dependency leaf helper subfolders exist** and are re-exported via `use[exp]` in `src/lib.fol`:
  - `src/bits/` (`bits::*`) — unsigned 32/64-bit arithmetic (`U32_MASK`, `mask32`, `add32`, `sub32`, `mul32`, `not32`, `rotl32/64`, `rotr32/64`, `u64_pair`, `bswap32/64`, `umul128`), endian readers/writers, and hex nibble helpers (incl. branchless `hex_nibble_lower_ct` & `hex_nibble_value_ct`).
  - `src/tables/` (`tables::*`) — static round constants (`sha256_k`, `sha512_k`, `keccak_rc`, `keccak_rho`, `keccak_pi`, `xxh3_default_secret`), stack `arr[int, 256]` CRC byte LUT builders, and slicing-by-8 CRC LUT builders.

## Zero-Allocation Inline State, One-Shots & Digests

Unlike `std::hash::Sha256` (which stores a heap `vec[u8]` tail and allocates a fresh `round_constants(): vec[int]` on every compression), `libhash` keeps hot-path state and digests on the stack:

- **Fixed-size stack digests:** `Digest16`, `Digest20`, `Digest28`, `Digest32`, `Digest48`, `Digest64` wrap `arr[u8, N]`.
- **Inline block buffers:** Every cryptographic hasher embeds `arr[u8, 64]` (SHA-224/256, SHA-1, MD5, BLAKE3), `arr[u8, 128]` (SHA-384/512/512-224/512-256), or `arr[u8, 168]` (SHA-3, Keccak, SHAKE) directly inside its record.
- **Zero-alloc one-shots:** Short one-shot CRCs (`< 256` B) use stack `arr[int, 256]` LUTs; one-shot `xxh3_64` / `xxh3_64_seeded` / `xxh3_128` / `xxh3_128_seeded` use stack `arr[u8, 192]` secrets; `hmac_bytes` streams `msg` directly without copying; `hkdf_expand_into` writes directly into the caller's `out` buffer.
- **Zero-alloc hex writers:** `write_digest16_hex` .. `write_digest64_hex` and `write_hex_bytes` append ASCII hex directly into a caller-supplied `vec[u8]` buffer without intermediate string allocations.
- **Non-destructive `finalize`:** Calling `*_finalize([bor]h)` copies only the small fixed-size state to pad and compress, leaving the streaming hasher intact for continued updates.

## Pure `fun[exp]` vs Effectful `pro[exp]`

| Category | Declaration | Examples |
|---|---|---|
| Constructors, one-shots, finalizers, clones, metadata, comparisons | `fun[exp]` | `sha256_new`, `sha256`, `sha256_finalize`, `sha256_clone`, `ct_eq_32`, `ct_eq_hex`, `hkdf_expand` |
| In-place streaming mutators, buffer writers, zeroization, file I/O | `pro[exp]` | `sha256_update`, `sha256_reset`, `xof_read`, `xof_fill`, `xof_seek`, `hkdf_expand_into`, `zeroize_bytes`, `zeroize_digest*`, `hmac_zeroize`, `blake3_zeroize`, `hash_file`, `crc32_file` |

## Constant-Time Comparison & Zeroization Architecture

FOL `0.8.x` exposes `.bytes_equal_ct(str, str)` as a runtime intrinsic. Because raw binary digests contain arbitrary bytes `0x00..0xFF` (not necessarily valid UTF-8), `src/ct.fol` converts bytes into pure ASCII lowercase hex using branchless `bits::hex_nibble_lower_ct`:

```fol
fun[exp] hex_nibble_lower_ct_int(n: int): int = {
    var d: int = .bit_and(n, 15);
    var mask: int = .shr(9 - d, 63);
    return 48 + d + .bit_and(mask, 39);
};
```

- `ct_eq_bytes` and `ct_eq_16/20/28/32/48/64` convert through `hex_nibble_lower_ct` (a branchless bijection over all 256 byte values), compare via `.bytes_equal_ct`, and zeroize all temporary byte buffers before returning.
- `ct_eq_hex` scans every byte of both input strings using branchless `bits::hex_nibble_value_ct` with zero early exits on invalid characters or mixed case, normalizes both strings to lowercase hex, runs `.bytes_equal_ct`, wipes all scratch buffers, and combines equality with the accumulated validity mask.

## `Hasher` Protocol & `AnyHasher` Dispatch

- **Static conformance (`std[exp] Hasher: pro`):** Every concrete fixed-output cryptographic hasher implements `output_size()`, `block_size()`, `finalize_vec()`, and `finalize_hex()` (statically verified across all 14 concrete hashers inside `src/types.fol`).
- **Cross-package dynamic polymorphism (`AnyHasher`):** `AnyHasher` wraps all 14 `HashAlg` hashers into a single tagged entity for runtime algorithm selection (`any_hasher_new`, `any_hasher_update*`, `any_hasher_finalize*`, `any_hasher_reset`, `any_hasher_clone`, `any_hasher_zeroize`, `hash_bytes`, `hash_hex`, `hash_file`, `hash_file_hex`). Concrete `sha256_file`, `sha512_file`, and `blake3_file` bypass `AnyHasher` to avoid per-chunk union copies.

## Formal `thm` Proofs (8 Verified, 0 `admit`)

`libhash` includes **8 compile-time verified `thm` proofs** checked automatically on every `oslo make check` / `oslo make verify` with zero runtime overhead:

| Proof | Location | Invariant Proven | Tactics |
|---|---|---|---|
| `bits::mask32_in_range` | `src/bits/lib.fol` | `0 <= mask32(x) <= 4294967295` for all `x: int` | `unf`, `bv` |
| `bits::hex_nibble_valid` | `src/bits/hex.fol` | `0 <= n <= 15` maps strictly to ASCII `'0'..'9'`, `'a'..'f'`, `'A'..'F'` | `fix`, `unf`, `lia` |
| `bits::hex_nibble_lower_ct_equiv` | `src/bits/hex.fol` | Branchless `hex_nibble_lower_ct_int(n) == hex_nibble_lower(n)` for all `n` in `0..15` | `evl` |
| `alg_output_size_positive` | `src/types.fol` | Every `HashAlg` (14 variants) output size is in `{16, 20, 28, 32, 48, 64}` | `cas`, `evl` |
| `alg_block_size_bounds` | `src/types.fol` | Every `HashAlg` (14 variants) block/rate size satisfies `64 <= B <= 168` | `cas`, `evl` |
| `alg_hex_len_double` | `src/types.fol` | `alg_hex_len(a) == 2 * alg_output_size(a)` for all 14 `HashAlg` variants | `cas`, `evl` |
| `hkdf_max_output_bound` | `src/types.fol` | `hkdf_max_len(a) == 255 * alg_output_size(a)` and `<= 16320` for all 14 variants | `cas`, `evl` |
| `blake3_cv_stack_bound` | `src/types.fol` | Merkle tree depth for `10 <= bits_in <= 64` never exceeds `BLAKE3_MAX_CV_STACK` (`blake3_cv_stack_limit()`) | `fix`, `unf`, `lia` |
