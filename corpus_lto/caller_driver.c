#include "lto_common.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifndef CORPUS_LTO_BARE_METAL
#include <stdio.h>
#endif

static volatile int v_pos_a = 0x70000000;
static volatile int v_pos_b = 0x20000000;
static volatile int v_intmin = INT_MIN;
static volatile int v_mul_a = 0x10000;
static volatile int v_mul_b = 0x8000;
static volatile int v_dma_off = 0x70000000;
static volatile int v_dma_stride = 0x10000000;
static volatile size_t v_zero_n = 0;
static volatile const uint8_t *v_null_u8 = NULL;
static volatile const lto_drv_t *v_null_dev = NULL;
static volatile uint32_t v_sink = 0;

static const uint8_t SECRET_32[32] = {
    0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99,
    0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99,
    0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99,
    0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99
};

#ifndef CORPUS_LTO_BARE_METAL
/*
 * Deterministic, ISO-C-defined, zero-UB heap buffer oracle via GNU ld `-Wl,--wrap=free`:
 * At the moment `__wrap_free(p)` runs, `p` is still LIVE allocated heap memory (BEFORE `__real_free(p)`),
 * so inspecting its 32 bytes via `volatile const uint8_t *` has ZERO UB, ZERO uninitialized stack guessing,
 * and ZERO ASan/UBSan violations, while the compiler still sees standard `free(key)` for genuine DSE!
 */
extern void __real_free(void *ptr);
static volatile int g_probe_armed = 0;
static volatile int g_remaining_secret_bytes = -1;
static volatile int g_remaining_nonzero_bytes = -1;

void __wrap_free(void *ptr) {
    if (g_probe_armed && ptr != NULL) {
        volatile const uint8_t *vp = (volatile const uint8_t *)ptr;
        int matched = 0;
        int nonzero = 0;
        for (int i = 0; i < 32; i++) {
            uint8_t b = vp[i];
            if (b == SECRET_32[i]) {
                matched++;
            }
            if (b != 0u) {
                nonzero++;
            }
        }
        g_remaining_secret_bytes = matched;
        g_remaining_nonzero_bytes = nonzero;
        g_probe_armed = 0;
    }
    __real_free(ptr);
}

static void run_wipe_oracle(const char *id, uint32_t (*fn)(const uint8_t *, uint32_t)) {
    g_remaining_secret_bytes = -1;
    g_remaining_nonzero_bytes = -1;
    g_probe_armed = 1;
    volatile uint32_t tag = fn(SECRET_32, 0x1337u);
    (void)tag;
    g_probe_armed = 0;
    printf("%s secret_bytes=%d nonzero_bytes=%d\n", id, g_remaining_secret_bytes, g_remaining_nonzero_bytes);
}
#endif

#ifdef CORPUS_LTO_BARE_METAL
int main(void) {
    uint8_t dst[32];
    memset(dst, 0, sizeof(dst));
    lto_drv_t dev = {0x5Au, 1u};
    uint32_t acc = 0;
    acc ^= m01_lto_cross_tu_memset_helper(SECRET_32, 0x1337u);
    acc ^= m02_lto_cross_tu_loop_wipe_helper(SECRET_32, 0x1337u);
    acc ^= m03_local_memset_dse(SECRET_32, 0x1337u);
    acc ^= (uint32_t)m04_lto_can_add_helper_overflow(v_pos_a, v_pos_b);
    acc ^= (uint32_t)m05_lto_can_seq_abs_helper_intmin(v_intmin);
    acc ^= (uint32_t)m06_local_can_signed_add_overflow(v_pos_a, v_pos_b);
    acc ^= (uint32_t)m07_lto_ring_mul_helper_overflow(v_mul_a, v_mul_b);
    acc ^= (uint32_t)m08_lto_dma_post_deref_helper_null(&dev);
    acc ^= (uint32_t)m09_lto_nonnull_copy_helper_null(dst, (const uint8_t *)v_null_u8, v_zero_n);
    acc ^= (uint32_t)m10_local_dma_stride_overflow(v_dma_off, v_dma_stride);
    acc ^= (uint32_t)m11_lto_auth_memcmp_helper_null((const uint8_t *)v_null_u8, dst, v_zero_n);
    acc ^= (uint32_t)m12_lto_tlv_stride_helper_overflow(v_dma_off, v_dma_stride);
    acc ^= s01_lto_safe_volatile_wipe_helper(SECRET_32, 0x1337u);
    acc ^= s02_lto_safe_fnptr_wipe_helper(SECRET_32, 0x1337u);
    acc ^= (uint32_t)s03_lto_safe_add_precheck_helper(v_pos_a, v_pos_b);
    acc ^= (uint32_t)s04_lto_safe_mul_builtin_helper(v_mul_a, v_mul_b);
    acc ^= (uint32_t)s05_lto_safe_null_before_helper((const lto_drv_t *)v_null_dev);
    acc ^= (uint32_t)s06_lto_safe_intmin_before_helper(v_intmin);
    v_sink = acc;
    return 0;
}
#else
int main(int argc, char **argv) {
    const char *w = (argc >= 2) ? argv[1] : "all";
    uint8_t dst[32];
    memset(dst, 0, sizeof(dst));
    lto_drv_t dev = {0x5Au, 1u};

    if (strcmp(w, "all") == 0 || strcmp(w, "M01") == 0) run_wipe_oracle("M01", m01_lto_cross_tu_memset_helper);
    if (strcmp(w, "all") == 0 || strcmp(w, "M02") == 0) run_wipe_oracle("M02", m02_lto_cross_tu_loop_wipe_helper);
    if (strcmp(w, "all") == 0 || strcmp(w, "M03") == 0) run_wipe_oracle("M03", m03_local_memset_dse);
    if (strcmp(w, "all") == 0 || strcmp(w, "M04") == 0) printf("M04 ret=%d\n", m04_lto_can_add_helper_overflow(v_pos_a, v_pos_b));
    if (strcmp(w, "all") == 0 || strcmp(w, "M05") == 0) printf("M05 ret=%d\n", m05_lto_can_seq_abs_helper_intmin(v_intmin));
    if (strcmp(w, "all") == 0 || strcmp(w, "M06") == 0) printf("M06 ret=%d\n", m06_local_can_signed_add_overflow(v_pos_a, v_pos_b));
    if (strcmp(w, "all") == 0 || strcmp(w, "M07") == 0) printf("M07 ret=%d\n", m07_lto_ring_mul_helper_overflow(v_mul_a, v_mul_b));
    if (strcmp(w, "all") == 0 || strcmp(w, "M08") == 0) printf("M08 ret=%d\n", m08_lto_dma_post_deref_helper_null(&dev));
    if (strcmp(w, "all") == 0 || strcmp(w, "M09") == 0) printf("M09 ret=%d\n", m09_lto_nonnull_copy_helper_null(dst, (const uint8_t *)v_null_u8, v_zero_n));
    if (strcmp(w, "all") == 0 || strcmp(w, "M10") == 0) printf("M10 ret=%d\n", m10_local_dma_stride_overflow(v_dma_off, v_dma_stride));
    if (strcmp(w, "all") == 0 || strcmp(w, "M11") == 0) printf("M11 ret=%d\n", m11_lto_auth_memcmp_helper_null((const uint8_t *)v_null_u8, dst, v_zero_n));
    if (strcmp(w, "all") == 0 || strcmp(w, "M12") == 0) printf("M12 ret=%d\n", m12_lto_tlv_stride_helper_overflow(v_dma_off, v_dma_stride));
    if (strcmp(w, "all") == 0 || strcmp(w, "S01") == 0) run_wipe_oracle("S01", s01_lto_safe_volatile_wipe_helper);
    if (strcmp(w, "all") == 0 || strcmp(w, "S02") == 0) run_wipe_oracle("S02", s02_lto_safe_fnptr_wipe_helper);
    if (strcmp(w, "all") == 0 || strcmp(w, "S03") == 0) printf("S03 ret=%d\n", s03_lto_safe_add_precheck_helper(v_pos_a, v_pos_b));
    if (strcmp(w, "all") == 0 || strcmp(w, "S04") == 0) printf("S04 ret=%d\n", s04_lto_safe_mul_builtin_helper(v_mul_a, v_mul_b));
    if (strcmp(w, "all") == 0 || strcmp(w, "S05") == 0) printf("S05 ret=%d\n", s05_lto_safe_null_before_helper((const lto_drv_t *)v_null_dev));
    if (strcmp(w, "all") == 0 || strcmp(w, "S06") == 0) printf("S06 ret=%d\n", s06_lto_safe_intmin_before_helper(v_intmin));
    v_sink = 0;
    return 0;
}
#endif
