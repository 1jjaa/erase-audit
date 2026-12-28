#include "lto_common.h"

#define ENTRY __attribute__((noinline, noclone, used))

/* M07 (LTO_ONLY_VULN, CWE-190): Cross-TU signed mul helper survives -O2, erased under -flto! */
ENTRY int m07_lto_ring_mul_helper_overflow(int count, int elem_sz) {
    if (count <= 0 || elem_sz <= 0) {
        return -2;
    }
    int bytes = helper_mul_signed(count, elem_sz);
    if (bytes < 0) {
        return -1;
    }
    return 0;
}

/* M08 (LTO_ONLY_VULN, CWE-476): Cross-TU post-deref NULL guard survives -O2, erased under -flto! */
ENTRY int m08_lto_dma_post_deref_helper_null(const lto_drv_t *dev) {
    uint32_t id = helper_read_dev_id(dev);
    if (dev == NULL) {
        return -1;
    }
    return (id == 0x5Au) ? 0 : -2;
}

/* M09 (LTO_ONLY_VULN, CWE-476): Cross-TU memcpy wrapper survives -O2 even on glibc, erased under glibc -flto! */
ENTRY int m09_lto_nonnull_copy_helper_null(uint8_t *dst, const uint8_t *src, size_t n) {
    helper_copy_bytes(dst, src, n);
    if (src == NULL) {
        return -1;
    }
    return 0;
}

/* M10 (SINGLE_TU_VULN, CWE-190): Local DMA stride overflow erased at BOTH -O2 and -O2 -flto */
ENTRY int m10_local_dma_stride_overflow(int off, int stride) {
    if (off < 0 || stride <= 0) {
        return -2;
    }
    int end = off + stride * 4;
    if (end < off) {
        return -1;
    }
    return 0;
}
