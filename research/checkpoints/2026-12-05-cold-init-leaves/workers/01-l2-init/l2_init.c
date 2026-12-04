#include "leaf_io.h"

uint32_t w18_l2_init(void)
{
    w18_diag_l2(UINT32_C(0x8401c744), UINT32_C(0x8401bf3c));
    w18_write32(UINT32_C(0x1ec0f200), UINT32_C(1));
    return w18_clear(UINT32_C(0x3e880000), UINT32_C(0), UINT32_C(0x40000));
}
