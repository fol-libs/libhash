# Using libhash from C

The release build also makes a C library. It installs a shared library named
`hash` and its header `hash.h`:

```sh
fol code --profile release build
```

```c
#include <hash.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *text = "abc";
    fol_slice_u8_t data = { (const uint8_t *)text, strlen(text) };
    fol_digest32_t digest;
    fol_owned_str_t hex;

    if (hash_sha256(data, &digest) != FOL_STATUS_OK) return 1;
    if (hash_hex((fol_slice_u8_t){ digest.bytes, 32 }, &hex) != FOL_STATUS_OK) return 1;
    puts((const char *)hex.ptr);
    return hash_free_str(hex) != FOL_STATUS_OK;
}
```

## Functions

Every function returns a status, `FOL_STATUS_OK` when it worked. Results come
back through the pointers at the end.

| Function | What it does |
|---|---|
| `hash_sha256`, `hash_sha512`, `hash_blake3` | Digest of a whole message, as a struct. |
| `hash_bytes` | Digest with the algorithm of your choice, in new memory. |
| `hash_bytes_into` | The same, written into your own buffer. |
| `hash_hex` | Bytes as hexadecimal text. |
| `hash_equal` | Compares in a time that does not depend on where the bytes differ. |
| `hash_new`, `hash_update`, `hash_finish`, `hash_reset`, `hash_free` | A hasher that takes a message in parts. |
| `hash_free_u8`, `hash_free_str` | Free the bytes or text that a function gave you. |

`hash_new`, `hash_bytes` and `hash_bytes_into` take the algorithm as a number:

| Number | Algorithm |
|---|---|
| 0 | SHA-256 |
| 1 | SHA-512 |
| 2 | SHA3-256 |
| 3 | SHA3-512 |
| 4 | BLAKE3 |
| 5 | SHA-1 |
| 6 | MD5 |

With any other number they return `FOL_STATUS_REPORT` and a reason as text,
which you free with `hash_free_str`.

If the buffer is too small, `hash_bytes_into` returns
`FOL_STATUS_BUFFER_TOO_SMALL` and sets the length that it needs.

The functions are declared in `abi/lib.fol`, and `test/c/main.c` uses them all.
