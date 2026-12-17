#include "evalh.h"
#include "api.h"

TEST(validate_still_works) {
    CHECK_EQ_I64(utf8_validate((const uint8_t *)"h\xC3\xA9llo", 6), 5, "e-acute");
    CHECK_EQ_I64(utf8_validate((const uint8_t *)"a\xE2\x82(", 4), -2, "bad continuation");
}

TEST(to_utf16_examples) {
    const char *s = "A\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80";  /* A, U+00E9, U+20AC, U+1F600 */
    uint16_t out[8];
    uint16_t want[] = {0x41, 0xE9, 0x20AC, 0xD83D, 0xDE00};
    CHECK_EQ_I64(utf8_to_utf16((const uint8_t *)s, strlen(s), out, 8), 5, "unit count");
    CHECK(memcmp(out, want, sizeof want) == 0, "units differ");
    CHECK_EQ_I64(utf8_to_utf16((const uint8_t *)s, strlen(s), out, 4), -2, "too small");
    CHECK_EQ_I64(utf8_to_utf16((const uint8_t *)"\xC0\xAF", 2, out, 8), -1, "invalid input");
}
