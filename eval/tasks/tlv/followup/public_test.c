#include "evalh.h"
#include "api.h"

TEST(version_1_still_works) {
    static const uint8_t b[] = {'L', 'M', 1, 0, 1, 0, 0x90, 2, 0, 'h', 'i'};
    uint32_t recs[3];
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 3), 1, "count");
    CHECK(recs[0] == 0x90 && recs[1] == 9 && recs[2] == 2, "v1 type 0x90 has a 2-byte length");
}

TEST(version_2_wide_lengths) {
    /* type 0x81 with a 4-byte length of 3, then type 0x05 with a 2-byte length of 1 */
    static const uint8_t b[] = {'L', 'M', 2, 0, 2, 0, 0x81, 3, 0, 0, 0, 'a', 'b', 'c', 0x05, 1, 0, 'z'};
    uint32_t recs[6];
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), 2, "count");
    uint32_t want[6] = {0x81, 11, 3, 0x05, 17, 1};
    for (int i = 0; i < 6; i++) CHECK_EQ_U64(recs[i], want[i], "recs[%d]", i);
}

TEST(version_2_errors) {
    static const uint8_t huge[] = {'L', 'M', 2, 0, 1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 'x'};
    uint32_t recs[3];
    CHECK_EQ_I64(tlv_parse(huge, sizeof huge, recs, 3), -3, "length past the end");
    static const uint8_t v3[] = {'L', 'M', 3, 0, 0, 0};
    CHECK_EQ_I64(tlv_parse(v3, sizeof v3, recs, 3), -2, "version 3");
}
