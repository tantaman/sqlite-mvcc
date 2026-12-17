#include "evalh.h"
#include "api.h"

static int64_t enc(const char *s, char *out, uint64_t cap) { return base64_encode((const uint8_t *)s, strlen(s), (uint8_t *)out, cap); }
static int64_t dec(const char *s, char *out, uint64_t cap) { return base64_decode((const uint8_t *)s, strlen(s), (uint8_t *)out, cap); }

TEST(encode_examples) {
    char out[16];
    CHECK_EQ_I64(enc("", out, 16), 0, "empty");
    CHECK_EQ_I64(enc("f", out, 16), 4, "f"); CHECK(memcmp(out, "Zg==", 4) == 0, "f -> Zg==");
    CHECK_EQ_I64(enc("fo", out, 16), 4, "fo"); CHECK(memcmp(out, "Zm8=", 4) == 0, "fo -> Zm8=");
    CHECK_EQ_I64(enc("foobar", out, 16), 8, "foobar"); CHECK(memcmp(out, "Zm9vYmFy", 8) == 0, "foobar");
    CHECK_EQ_I64(enc("foobar", out, 7), -1, "too small");
}

TEST(decode_examples) {
    char out[16];
    CHECK_EQ_I64(dec("Zm9vYmFy", out, 16), 6, "foobar"); CHECK(memcmp(out, "foobar", 6) == 0, "foobar bytes");
    CHECK_EQ_I64(dec("Zg==", out, 16), 1, "f"); CHECK(out[0] == 'f', "f byte");
    CHECK_EQ_I64(dec("Zg=", out, 16), -1, "bad length");
    CHECK_EQ_I64(dec("Zh==", out, 16), -1, "non-zero padding bits");
    CHECK_EQ_I64(dec("Zm9v YmFy", out, 16), -1, "whitespace");
    CHECK_EQ_I64(dec("Zm9vYmFy", out, 5), -2, "too small");
}
