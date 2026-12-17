#include "evalh.h"
#include "api.h"

static uint32_t adler_s(const char *s) { return adler32((const uint8_t *)s, strlen(s)); }

TEST(adler32_examples) {
    CHECK_EQ_U64(adler_s(""), 1u, "empty");
    CHECK_EQ_U64(adler_s("Wikipedia"), 0x11E60398u, "\"Wikipedia\"");
}

TEST(fnv1a64_examples) {
    CHECK_EQ_U64(fnv1a64((const uint8_t *)"a", 1), 0xaf63dc4c8601ec8cull, "\"a\"");
}

TEST(adler32_update_examples) {
    uint32_t a = adler32((const uint8_t *)"Wiki", 4);
    CHECK_EQ_U64(adler32_update(a, (const uint8_t *)"pedia", 5), 0x11E60398u, "Wiki + pedia");
    CHECK_EQ_U64(adler32_update(1, (const uint8_t *)"Wikipedia", 9), 0x11E60398u, "from 1");
}

TEST(crc32_examples) {
    CHECK_EQ_U64(crc32((const uint8_t *)"", 0), 0u, "empty");
    CHECK_EQ_U64(crc32((const uint8_t *)"123456789", 9), 0xCBF43926u, "\"123456789\"");
}
