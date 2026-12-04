#include "ring_lookup.h"
#include "w19.h"

uint32_t w19_ring_lookup(uint32_t base, uint32_t wifi_case,
                         uint32_t wifi_subcase)
{
    if (wifi_case != 1u)
        return 0u;

    uint32_t row = 0x8401cf1cu;
    uint32_t current = 1u, next = 2u;
    uint32_t result = 0u;
    int matched = 0;

    for (;;) {
        if (current == wifi_subcase) {
            const uint32_t offset = w19_read(row, 4u);
            matched = 1;
            result = base + offset;
        }
        row += 8u;
        if (next == 0xffffu)
            break;
        current = next;
        /* This header supplies the following row's ID, not this row's. */
        next = (uint16_t)w19_read(row + 4u, 2u);
    }

    if (!matched) {
        /* Native a2 is still the requested subcase at the diagnostic JAL. */
        (void)w19_call(0x840048f4u, 3u, 0x8401d060u, 1u, wifi_subcase, 0u);
    }
    return result;
}
