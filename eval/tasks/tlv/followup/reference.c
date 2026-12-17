static int64_t ref_tlv_parse_v2(const uint8_t *b, uint64_t len, uint32_t *recs, uint64_t cap) {
    return ref_tlv_parse_impl(2, b, len, recs, cap);
}
