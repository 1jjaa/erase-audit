#include "lto_common.h"
#include <stdlib.h>
#include <string.h>

#define ENTRY __attribute__((noinline, noclone, used))

/* M01 (LTO_ONLY_VULN, CWE-14): Cross-TU helper_zeroize_plain before free() survives -O2, DSE-erased under -flto! */
ENTRY uint32_t m01_lto_cross_tu_memset_helper(const uint8_t *secret_in, uint32_t seed) {
    uint8_t *key = (uint8_t *)malloc(32);
    if (key == NULL) {
        return 0u;
    }
    memcpy(key, secret_in, 32);
    uint32_t tag = helper_opaque_digest(key, 32, seed);
    helper_zeroize_plain(key, 32);
    free(key);
    return tag;
}

/* M02 (LTO_ONLY_VULN, CWE-14): Cross-TU helper_zeroize_loop before free() survives -O2, DSE-erased under -flto! */
ENTRY uint32_t m02_lto_cross_tu_loop_wipe_helper(const uint8_t *nonce_in, uint32_t seed) {
    uint8_t *nonce = (uint8_t *)malloc(32);
    if (nonce == NULL) {
        return 0u;
    }
    memcpy(nonce, nonce_in, 32);
    uint32_t tag = helper_opaque_digest(nonce, 32, seed);
    helper_zeroize_loop(nonce, 32);
    free(nonce);
    return tag;
}

/* M03 (SINGLE_TU_VULN, CWE-14): Local plain memset before free() erased at BOTH -O2 and -O2 -flto */
ENTRY uint32_t m03_local_memset_dse(const uint8_t *secret_in, uint32_t seed) {
    uint8_t *key = (uint8_t *)malloc(32);
    if (key == NULL) {
        return 0u;
    }
    memcpy(key, secret_in, 32);
    uint32_t tag = helper_opaque_digest(key, 32, seed);
    memset(key, 0, 32);
    free(key);
    return tag;
}
