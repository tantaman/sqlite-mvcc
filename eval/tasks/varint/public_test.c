#include "evalh.h"
#include "api.h"

TEST(encode_examples) {
    uint64_t vals[] = {0, 127, 128, 300, 0xFFFFFFFFFFFFFFFFull};
    uint8_t out[32];
    uint8_t want[] = {0x00, 0x7f, 0x80, 0x01, 0xac, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01};
    CHECK_EQ_I64(varint_encode(vals, 5, out, sizeof out), (int64_t)sizeof want, "byte count");
    CHECK(memcmp(out, want, sizeof want) == 0, "encoded bytes differ");
    CHECK_EQ_I64(varint_encode(vals, 5, out, sizeof want - 1), -1, "one byte too small");
}

TEST(decode_examples) {
    uint8_t in[] = {0xac, 0x02, 0x00, 0x80, 0x01};
    uint64_t out[4];
    CHECK_EQ_I64(varint_decode(in, sizeof in, out, 4), 3, "count");
    CHECK_EQ_U64(out[0], 300u, "first"); CHECK_EQ_U64(out[1], 0u, "second"); CHECK_EQ_U64(out[2], 128u, "third");
    uint8_t trunc[] = {0xac};
    CHECK_EQ_I64(varint_decode(trunc, 1, out, 4), -1, "truncated");
    uint8_t big[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02};
    CHECK_EQ_I64(varint_decode(big, sizeof big, out, 4), -2, "too big for 64 bits");
    CHECK_EQ_I64(varint_decode(in, sizeof in, out, 2), -3, "too many values");
}
