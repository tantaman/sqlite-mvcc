#include <stdint.h>
extern uint64_t check_boxed_slices(uint64_t *, uint64_t);

int main(void) {
    for (uint64_t n = 0; n <= 32; ++n) {
        uint64_t dropped = 0;
        uint64_t expected = n * (n - 1) / 2;
        if (check_boxed_slices(&dropped, n) != expected) return 1;
        if (dropped != expected) return 2;
    }
    return 0;
}
