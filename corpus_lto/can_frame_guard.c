#include "lto_common.h"

#define ENTRY __attribute__((noinline, noclone, used))

/* M04 (LTO_ONLY_VULN, CWE-190): Cross-TU signed add helper survives -O2, erased under -flto! */
ENTRY int m04_lto_can_add_helper_overflow(int hdr_len, int payload_len) {
    if (hdr_len < 0 || payload_len < 0) {
        return -2;
    }
    int total = helper_add_signed(hdr_len, payload_len);
    if (total < hdr_len) {
        return -1;
    }
    return 0;
}

/* M05 (LTO_ONLY_VULN, CWE-190): Cross-TU signed abs helper survives -O2, collapses to return 0 under -flto! */
ENTRY int m05_lto_can_seq_abs_helper_intmin(int delta) {
    int d = helper_signed_abs(delta);
    if (d < 0) {
        return -1;
    }
    return 0;
}

/* M06 (SINGLE_TU_VULN, CWE-190): Local signed add overflow erased at BOTH -O2 and -O2 -flto */
ENTRY int m06_local_can_signed_add_overflow(int hdr_len, int payload_len) {
    if (hdr_len < 0 || payload_len < 0) {
        return -2;
    }
    int total = hdr_len + payload_len;
    if (total < hdr_len) {
        return -1;
    }
    return 0;
}
