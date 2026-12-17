#include "evalh.h"
#include "api.h"

static int64_t V(const char *s) { return utf8_validate((const uint8_t *)s, strlen(s)); }

TEST(valid_examples) {
    CHECK_EQ_I64(V(""), 0, "empty");
    CHECK_EQ_I64(V("hello"), 5, "ascii");
    CHECK_EQ_I64(V("h\xC3\xA9llo"), 5, "e-acute");
    CHECK_EQ_I64(V("\xE2\x82\xAC"), 1, "euro sign");
    CHECK_EQ_I64(V("\xF0\x9F\x98\x80!"), 2, "emoji then !");
}

TEST(invalid_examples) {
    CHECK_EQ_I64(V("a\xE2\x82("), -2, "bad continuation");
    CHECK_EQ_I64(V("\xC0\xAF"), -1, "overlong");
    CHECK_EQ_I64(V("ab\xED\xA0\x80"), -3, "surrogate");
    CHECK_EQ_I64(V("abc\xE2\x82"), -4, "truncated at the end");
    CHECK_EQ_I64(V("\x80"), -1, "stray continuation");
}
