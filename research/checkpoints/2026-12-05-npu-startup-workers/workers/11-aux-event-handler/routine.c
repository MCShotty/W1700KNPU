#include "aux_8f6e.h"
#include "w19.h"

#define AUX_COUNT     UINT32_C(0x1fb50fe4)
#define AUX_STATUS    UINT32_C(0x1fb50fe0)
#define AUX_DATA      UINT32_C(0x1fb50fdc)
#define AUX_STATS_PTR UINT32_C(0x3e901f08)
#define HELPER_4D0E   UINT32_C(0x84004d0e)
#define HELPER_B074   UINT32_C(0x8400b074)

static void bump_stat(uint32_t offset)
{
    const uint32_t base = w19_read(AUX_STATS_PTR, 4u);
    if (base != 0u) {
        const uint32_t address = base + offset;
        const uint32_t old = w19_read(address, 4u);
        w19_write(address, 4u, old + 1u);
    }
}

uint32_t w19_aux_service_8f6e(uint32_t entry_a0)
{
    uint32_t a0 = entry_a0;
    uint32_t left = w19_read(AUX_COUNT, 4u) & 0xffffu;

    while (left != 0u) {
        /* s3: the same loaded word gates and supplies this attempt. */
        const uint32_t status = w19_read(AUX_STATUS, 4u);
        if ((status & 0x80000000u) != 0u) {
            break;
        }

        const uint32_t low = status & 0xffffu;
        if ((status & 0x00010000u) != 0u) {
            a0 = w19_call(HELPER_4D0E, 1u, low, 0u, 0u, 0u);
            bump_stat(4u);
        } else {
            const uint32_t data = w19_read(AUX_DATA, 4u);
            const uint32_t signed_low = (low ^ 0x8000u) - 0x8000u;
            a0 = w19_call(HELPER_B074, 3u, signed_low, data & 0xffffu,
                          (data >> 16) & 0x1fu, 0u);
            bump_stat(8u);
            if (a0 != 0u) {
                a0 = w19_call(HELPER_4D0E, 1u, low, 0u, 0u, 0u);
                bump_stat(0xcu);
            }
        }

        /* s3: one word store after work, before any re-read. */
        w19_write(AUX_STATUS, 4u, 0x40000000u);
        --left;
    }

    return a0;
}
