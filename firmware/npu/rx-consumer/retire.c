#include "stage.h"

void rxs_retire(const struct rxs_batch *batch)
{
    if (!batch->commit)
        return; /* Initial unowned head: no accepted entries and no store. */

    uint16_t cursor = batch->head;
    uint16_t left = batch->accepted;
    const uint8_t valid = batch->valid;
    while (left != 0u) {
        const uint32_t slot = rxs_u32(RXS_FIFO) + 12u * cursor;
        uint32_t id = rxs_u32(slot);
        if (valid)
            id = rxs_attempt(slot, id);

        cursor = rxs_next(cursor);
        --left;
        rxs_free((uint16_t)id); /* Native source return (0x84004d0e). */
        rxs_w32(slot, UINT32_MAX);
        rxs_w32(slot + 4u, 0u);
        /* Native pointer sample is between the length and owner clears. */
        const uint32_t retired = rxs_u32(RXS_STATS) + 0xc0u;
        rxs_w8(slot + 8u, 0u);
        rxs_w32(retired, rxs_u32(retired) + 1u);
    }

    rxs_w16(RXS_CURSOR, cursor); /* Also commit an empty accepted prefix. */
}
