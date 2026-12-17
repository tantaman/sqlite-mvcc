#include "evalh.h"
#include "api.h"

TEST(varint_still_works) {
    uint64_t vals[] = {300};
    uint8_t out[4];
    CHECK_EQ_I64(varint_encode(vals, 1, out, 4), 2, "300 is two bytes");
    CHECK(out[0] == 0xac && out[1] == 0x02, "300 bytes");
}

TEST(zigzag_examples) {
    int64_t vals[] = {0, -1, 1, -2, 63, -64, 64};
    uint8_t out[16];
    uint8_t want[] = {0x00, 0x01, 0x02, 0x03, 0x7e, 0x7f, 0x80, 0x01};
    CHECK_EQ_I64(zigzag_encode(vals, 7, out, sizeof out), 8, "byte count");
    CHECK(memcmp(out, want, sizeof want) == 0, "encoded bytes differ");
    int64_t back[7];
    CHECK_EQ_I64(zigzag_decode(out, 8, back, 7), 7, "decode count");
    CHECK(memcmp(back, vals, sizeof vals) == 0, "round trip");
    CHECK_EQ_I64(zigzag_decode(out, 8, back, 6), -3, "too many values");
}
