static uint64_t ref_mode_u64(const uint64_t *v, uint64_t n) {
    if (n == 0) return 0;
    uint64_t *c = ref_sorted_copy(v, n), best = c[0], best_run = 0;
    for (uint64_t i = 0; i < n;) {
        uint64_t j = i;
        while (j < n && c[j] == c[i]) j++;
        if (j - i > best_run) { best_run = j - i; best = c[i]; }  /* sorted: first wins ties */
        i = j;
    }
    free(c);
    return best;
}
