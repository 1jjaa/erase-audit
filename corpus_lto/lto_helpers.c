#include "lto_common.h"
#include <limits.h>
#include <string.h>

/* Volatile function pointer to memset (OpenSSL/mbedTLS hardened zeroization idiom) */
static void *(*const volatile s_lto_burn_memset)(void *, int, size_t) = memset;

/* Non-inlined external crypto/hardware sink: forces materialization of secret buffers */
__attribute__((noinline, noclone, used))
uint32_t helper_opaque_digest(const uint8_t *buf, size_t n, uint32_t seed) {
    uint32_t acc = seed;
    __asm__ volatile("" : : "r"(buf) : "memory");
    for (size_t i = 0; i < n; i++) {
        acc = (acc * 33u) ^ (uint32_t)buf[i];
    }
    return acc;
}

/* --- Cross-TU helpers WITHOUT noinline: opaque at -O2, inlined by -flto --- */

void helper_zeroize_plain(void *p, size_t n) {
    memset(p, 0, n);
}

void helper_zeroize_loop(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        p[i] = 0;
    }
}

void helper_zeroize_volatile(uint8_t *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) {
        vp[i] = 0;
    }
    __asm__ volatile("" : : "r"(p) : "memory");
}

void helper_zeroize_fnptr(void *p, size_t n) {
    s_lto_burn_memset(p, 0, n);
    __asm__ volatile("" : : "r"(p) : "memory");
}

int helper_add_signed(int a, int b) {
    return a + b;
}

int helper_signed_abs(int x) {
    return (x < 0) ? -x : x;
}

int helper_mul_signed(int a, int b) {
    return a * b;
}

int helper_add_stride4(int off, int stride) {
    return off + stride * 4;
}

uint32_t helper_read_dev_id(const lto_drv_t *dev) {
    return dev->dev_id;
}

void helper_copy_bytes(uint8_t *dst, const uint8_t *src, size_t n) {
    memcpy(dst, src, n);
}

int helper_compare_bytes(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n);
}

int helper_safe_add_check(int a, int b) {
    if (a < 0 || b < 0) {
        return -2;
    }
    if (a > INT_MAX - b) {
        return -1;
    }
    return 0;
}

int helper_safe_mul_check(int a, int b) {
    if (a <= 0 || b <= 0) {
        return -2;
    }
    int prod = 0;
    if (__builtin_mul_overflow(a, b, &prod)) {
        return -1;
    }
    return 0;
}
