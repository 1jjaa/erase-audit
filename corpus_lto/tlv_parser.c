#include "lto_common.h"

#define ENTRY __attribute__((noinline, noclone, used))

/* M11 (LTO_ONLY_VULN, CWE-476): Cross-TU memcmp wrapper survives -O2 even on glibc, erased under glibc -flto! */
ENTRY int m11_lto_auth_memcmp_helper_null(const uint8_t *a, const uint8_t *b, size_t n) {
    int eq = helper_compare_bytes(a, b, n);
    if (a == NULL || b == NULL) {
        return -1;
    }
    return (eq == 0) ? 0 : -2;
}

/* M12 (LTO_ONLY_VULN, CWE-190): Cross-TU TLV stride helper survives -O2, erased under -flto! */
ENTRY int m12_lto_tlv_stride_helper_overflow(int off, int stride) {
    if (off < 0 || stride <= 0) {
        return -2;
    }
    int end = helper_add_stride4(off, stride);
    if (end < off) {
        return -1;
    }
    return 0;
}
