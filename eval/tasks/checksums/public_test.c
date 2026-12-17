#include "evalh.h"
#include "api.h"

static uint32_t adler_s(const char *s) { return adler32((const uint8_t *)s, strlen(s)); }
static uint64_t fnv_s(const char *s) { return fnv1a64((const uint8_t *)s, strlen(s)); }

TEST(adler32_examples) {
    CHECK_EQ_U64(adler_s(""), 1u, "empty");
    CHECK_EQ_U64(adler_s("a"), 0x00620062u, "\"a\"");
    CHECK_EQ_U64(adler_s("Wikipedia"), 0x11E60398u, "\"Wikipedia\"");
}

TEST(fnv1a64_examples) {
    CHECK_EQ_U64(fnv_s(""), 0xcbf29ce484222325ull, "empty");
    CHECK_EQ_U64(fnv_s("a"), 0xaf63dc4c8601ec8cull, "\"a\"");
    CHECK_EQ_U64(fnv_s("foobar"), 0x85944171f73967e8ull, "\"foobar\"");
}
