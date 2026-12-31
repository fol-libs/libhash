/* The C library against the published test vectors. */
#include <hash.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                       \
    if (!(condition)) {                                                        \
        printf("failed at line %d: %s\n", __LINE__, #condition);               \
        return 1;                                                              \
    }

static fol_slice_u8_t of(const char *text) {
    fol_slice_u8_t made = { (const uint8_t *)text, strlen(text) };
    return made;
}

static int is_hex(fol_slice_u8_t bytes, const char *expected) {
    fol_owned_str_t hex;
    if (hash_hex(bytes, &hex) != FOL_STATUS_OK) return 0;
    int same = strcmp((const char *)hex.ptr, expected) == 0;
    return hash_free_str(hex) == FOL_STATUS_OK && same;
}

int main(void) {
    const char *abc256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    fol_digest32_t short_digest;
    CHECK(hash_sha256(of("abc"), &short_digest) == FOL_STATUS_OK);
    CHECK(is_hex((fol_slice_u8_t){ short_digest.bytes, 32 }, abc256));
    CHECK(hash_blake3(of(""), &short_digest) == FOL_STATUS_OK);
    CHECK(is_hex((fol_slice_u8_t){ short_digest.bytes, 32 },
                 "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"));

    fol_owned_str_t reason;
    fol_owned_u8_t digest;
    CHECK(hash_bytes(6, of("abc"), &digest, &reason) == FOL_STATUS_OK);
    CHECK(digest.len == 16);
    CHECK(is_hex((fol_slice_u8_t){ digest.ptr, digest.len }, "900150983cd24fb0d6963f7d28e17f72"));
    CHECK(hash_free_u8(digest) == FOL_STATUS_OK);
    CHECK(hash_bytes(99, of("abc"), &digest, &reason) == FOL_STATUS_REPORT);
    CHECK(strcmp((const char *)reason.ptr, "unknown hash algorithm") == 0);
    CHECK(hash_free_str(reason) == FOL_STATUS_OK);

    uint8_t room[64];
    size_t length = 0;
    CHECK(hash_bytes_into(1, of("abc"), room, 32, &length, &reason) == FOL_STATUS_BUFFER_TOO_SMALL);
    CHECK(length == 64);
    CHECK(hash_bytes_into(0, of("abc"), room, sizeof room, &length, &reason) == FOL_STATUS_OK);
    CHECK(length == 32 && is_hex((fol_slice_u8_t){ room, length }, abc256));

    fol_hasher_t *hasher = NULL;
    fol_bool_t same = 0;
    CHECK(hash_new(0, &hasher, &reason) == FOL_STATUS_OK);
    CHECK(hash_update(hasher, of("a")) == FOL_STATUS_OK);
    CHECK(hash_update(hasher, of("bc")) == FOL_STATUS_OK);
    CHECK(hash_finish(hasher, &digest) == FOL_STATUS_OK);
    CHECK(hash_equal((fol_slice_u8_t){ digest.ptr, digest.len }, (fol_slice_u8_t){ room, 32 }, &same) == FOL_STATUS_OK && same);
    CHECK(hash_free_u8(digest) == FOL_STATUS_OK);
    CHECK(hash_reset(hasher) == FOL_STATUS_OK);
    CHECK(hash_free(hasher) == FOL_STATUS_OK);
    CHECK(hash_free(hasher) == FOL_STATUS_INVALID_ARGUMENT);
    puts("libhash works from C");
    return 0;
}
