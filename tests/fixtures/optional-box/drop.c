#include <stdint.h>
extern uint64_t check_optional(uint64_t *, uint64_t);

int main(void) {
    for (uint64_t n = 0; n <= 1024; n = n ? n * 2 : 1) {
        uint64_t dropped = 0;
        uint64_t expected = n ? 7 + n * (n - 1) / 2 : 0;
        if (check_optional(&dropped, n) != expected) return 1;
        if (dropped != n) return 2;
    }
    return 0;
}
