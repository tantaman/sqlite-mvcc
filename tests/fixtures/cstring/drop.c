#include <stdint.h>
#include <string.h>

typedef struct { uint8_t *ptr; } CString;
extern void copy_string(CString *, const uint8_t *, uint64_t);
extern void clone_string(CString *, const CString *);
extern void clear_string(CString *);
extern uint64_t string_size(const CString *);
extern uint64_t string_copies(const CString *, uint64_t);

int main(void) {
    CString a = {0}, b = {0};
    uint8_t src[] = {'a', 'b', 0, 'c'};
    clone_string(&b, &a);
    if (a.ptr || b.ptr || string_size(&a) != UINT64_MAX || string_copies(&a, 4)) return 1;
    copy_string(&a, src, 0);
    if (!a.ptr || a.ptr[0] || string_size(&a)) return 2;
    clone_string(&b, &a);
    if (!b.ptr || b.ptr == a.ptr || string_size(&b)) return 3;
    copy_string(&a, src, sizeof src);
    src[0] = 'z';
    if (string_size(&a) != 2 || memcmp(a.ptr, "ab", 3)) return 4;
    clone_string(&b, &a);
    if (!b.ptr || b.ptr == a.ptr || memcmp(b.ptr, "ab", 3)) return 5;
    for (int i = 1; i <= 128; ++i) {
        copy_string(&a, src, 2);
        if (memcmp(a.ptr, "zb", 3)) return 6;
        if (string_copies(&a, i) != 2 * (uint64_t)i) return 7;
    }
    clear_string(&a);
    if (a.ptr || string_size(&b) != 2 || memcmp(b.ptr, "ab", 3)) return 8;
    clear_string(&a);
    clear_string(&b);
    return b.ptr != 0;
}
