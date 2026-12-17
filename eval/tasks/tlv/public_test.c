#include "evalh.h"
#include "api.h"

/* "LM" v1, no flags, 2 records: type 7 "abc", type 9 empty. */
static const uint8_t SIMPLE[] = {'L', 'M', 1, 0, 2, 0, 7, 3, 0, 'a', 'b', 'c', 9, 0, 0};

TEST(simple_container) {
    uint32_t recs[6];
    CHECK_EQ_I64(tlv_parse(SIMPLE, sizeof SIMPLE, recs, 6), 2, "count");
    uint32_t want[6] = {7, 9, 3, 9, 15, 0};
    for (int i = 0; i < 6; i++) CHECK_EQ_U64(recs[i], want[i], "recs[%d]", i);
}

TEST(checksum_trailer) {
    uint8_t b[sizeof SIMPLE + 4];
    memcpy(b, SIMPLE, sizeof SIMPLE);
    b[3] = 1;
    uint32_t sum = 0;
    for (size_t i = 0; i < sizeof SIMPLE; i++) sum += b[i];
    memcpy(b + sizeof SIMPLE, &sum, 4);  /* little-endian host */
    uint32_t recs[6];
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), 2, "valid checksum");
    b[sizeof b - 1] ^= 1;
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), -4, "bad checksum");
}

TEST(errors) {
    uint8_t b[sizeof SIMPLE];
    uint32_t recs[6];
    memcpy(b, SIMPLE, sizeof b); b[1] = 'X';
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), -1, "bad magic");
    CHECK_EQ_I64(tlv_parse(SIMPLE, 5, recs, 6), -1, "short header");
    memcpy(b, SIMPLE, sizeof b); b[2] = 3;
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), -2, "version 3");
    memcpy(b, SIMPLE, sizeof b); b[3] = 4;
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), -2, "unknown flag");
    CHECK_EQ_I64(tlv_parse(SIMPLE, sizeof SIMPLE, recs, 5), -6, "recs too small");
    CHECK_EQ_I64(tlv_parse(SIMPLE, sizeof SIMPLE - 1, recs, 6), -3, "truncated record");
    memcpy(b, SIMPLE, sizeof b); b[4] = 1;
    CHECK_EQ_I64(tlv_parse(b, sizeof b, recs, 6), -5, "trailing bytes");
}
