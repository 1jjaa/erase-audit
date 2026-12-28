#ifndef LTO_COMMON_H
#define LTO_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t dev_id;
    uint32_t flags;
} lto_drv_t;

/* Opaque non-inlined crypto/hardware sink (in lto_helpers.c) */
uint32_t helper_opaque_digest(const uint8_t *buf, size_t n, uint32_t seed);

/* Cross-TU helpers WITHOUT noinline (opaque at -O2, inlined under -flto!) */
void helper_zeroize_plain(void *p, size_t n);
void helper_zeroize_loop(uint8_t *p, size_t n);
void helper_zeroize_volatile(uint8_t *p, size_t n);
void helper_zeroize_fnptr(void *p, size_t n);

int helper_add_signed(int a, int b);
int helper_signed_abs(int x);
int helper_mul_signed(int a, int b);
int helper_add_stride4(int off, int stride);
uint32_t helper_read_dev_id(const lto_drv_t *dev);
void helper_copy_bytes(uint8_t *dst, const uint8_t *src, size_t n);
int helper_compare_bytes(const uint8_t *a, const uint8_t *b, size_t n);

int helper_safe_add_check(int a, int b);
int helper_safe_mul_check(int a, int b);

/* Audited entrypoints across 5 separate domain .c files */
/* crypto_wipe.c (malloc(32) + wipe + free -> deterministic zero-UB -Wl,--wrap=free oracle) */
uint32_t m01_lto_cross_tu_memset_helper(const uint8_t *secret_in, uint32_t seed);
uint32_t m02_lto_cross_tu_loop_wipe_helper(const uint8_t *nonce_in, uint32_t seed);
uint32_t m03_local_memset_dse(const uint8_t *secret_in, uint32_t seed);

/* can_frame_guard.c */
int m04_lto_can_add_helper_overflow(int hdr_len, int payload_len);
int m05_lto_can_seq_abs_helper_intmin(int delta);
int m06_local_can_signed_add_overflow(int hdr_len, int payload_len);

/* ringbuf_dma.c */
int m07_lto_ring_mul_helper_overflow(int count, int elem_sz);
int m08_lto_dma_post_deref_helper_null(const lto_drv_t *dev);
int m09_lto_nonnull_copy_helper_null(uint8_t *dst, const uint8_t *src, size_t n);
int m10_local_dma_stride_overflow(int off, int stride);

/* tlv_parser.c */
int m11_lto_auth_memcmp_helper_null(const uint8_t *a, const uint8_t *b, size_t n);
int m12_lto_tlv_stride_helper_overflow(int off, int stride);

/* safe_controls.c */
uint32_t s01_lto_safe_volatile_wipe_helper(const uint8_t *secret_in, uint32_t seed);
uint32_t s02_lto_safe_fnptr_wipe_helper(const uint8_t *secret_in, uint32_t seed);
int s03_lto_safe_add_precheck_helper(int a, int b);
int s04_lto_safe_mul_builtin_helper(int count, int elem_sz);
int s05_lto_safe_null_before_helper(const lto_drv_t *dev);
int s06_lto_safe_intmin_before_helper(int delta);

#endif /* LTO_COMMON_H */
