#include "evalh.h"
#include "api.h"

TEST(standard_still_works) {
    uint8_t out[8];
    CHECK_EQ_I64(base64_encode((const uint8_t *)"fo", 2, out, 8), 4, "fo");
    CHECK(memcmp(out, "Zm8=", 4) == 0, "Zm8=");
}

TEST(url_examples) {
    uint8_t out[16];
    CHECK_EQ_I64(base64url_encode((const uint8_t *)"fo", 2, out, 16), 3, "fo");
    CHECK(memcmp(out, "Zm8", 3) == 0, "Zm8");
    uint8_t bin[] = {0xfb, 0xff};
    CHECK_EQ_I64(base64url_encode(bin, 2, out, 16), 3, "fb ff");
    CHECK(memcmp(out, "-_8", 3) == 0, "-_8");
    CHECK_EQ_I64(base64url_decode((const uint8_t *)"-_8", 3, out, 16), 2, "decode -_8");
    CHECK(out[0] == 0xfb && out[1] == 0xff, "decoded bytes");
    CHECK_EQ_I64(base64url_decode((const uint8_t *)"Zm8=", 4, out, 16), -1, "padding is invalid here");
    CHECK_EQ_I64(base64url_decode((const uint8_t *)"Zm9vY", 5, out, 16), -1, "length 1 mod 4");
}
