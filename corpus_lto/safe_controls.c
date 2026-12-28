#include "lto_common.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define ENTRY __attribute__((noinline, noclone, used))

/* S01 (SAFE_CONTROL): Cross-TU volatile byte-loop wipe before free() survives BOTH -O2 and -flto */
ENTRY uint32_t s01_lto_safe_volatile_wipe_helper(const uint8_t *secret_in, uint32_t seed) {
    uint8_t *key = (uint8_t *)malloc(32);
    if (key == NULL) {
        return 0u;
    }
    memcpy(key, secret_in, 32);
    uint32_t tag = helper_opaque_digest(key, 32, seed);
    helper_zeroize_volatile(key, 32);
    free(key);
    return tag;
}

/* S02 (SAFE_CONTROL): Cross-TU OpenSSL/mbedTLS volatile fn-ptr memset before free() survives BOTH -O2 and -flto */
ENTRY uint32_t s02_lto_safe_fnptr_wipe_helper(const uint8_t *secret_in, uint32_t seed) {
    uint8_t *key = (uint8_t *)malloc(32);
    if (key == NULL) {
        return 0u;
    }
    memcpy(key, secret_in, 32);
    uint32_t tag = helper_opaque_digest(key, 32, seed);
    helper_zeroize_fnptr(key, 32);
    free(key);
    return tag;
}

/* S03 (SAFE_CONTROL): Cross-TU UB-free signed addition pre-check survives BOTH -O2 and -flto */
ENTRY int s03_lto_safe_add_precheck_helper(int a, int b) {
    return helper_safe_add_check(a, b);
}

/* S04 (SAFE_CONTROL): Cross-TU __builtin_mul_overflow survives BOTH -O2 and -flto */
ENTRY int s04_lto_safe_mul_builtin_helper(int count, int elem_sz) {
    return helper_safe_mul_check(count, elem_sz);
}

/* S05 (SAFE_CONTROL): NULL check strictly BEFORE cross-TU deref helper survives BOTH -O2 and -flto */
ENTRY int s05_lto_safe_null_before_helper(const lto_drv_t *dev) {
    if (dev == NULL) {
        return -1;
    }
    uint32_t id = helper_read_dev_id(dev);
    return (id == 0x5Au) ? 0 : -2;
}

/* S06 (SAFE_CONTROL): Explicit INT_MIN check strictly BEFORE cross-TU abs helper survives BOTH -O2 and -flto */
ENTRY int s06_lto_safe_intmin_before_helper(int delta) {
    if (delta == INT_MIN) {
        return -1;
    }
    int d = helper_signed_abs(delta);
    return (d >= 0) ? 0 : -2;
}
