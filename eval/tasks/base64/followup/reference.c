static const char ref_b64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static int64_t ref_base64url_encode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return ref_b64_encode(ref_b64_url, 0, in, len, out, cap); }
static int64_t ref_base64url_decode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return ref_b64_decode(ref_b64_url, 0, in, len, out, cap); }
