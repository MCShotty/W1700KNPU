#include "stage.h"

/* slot is the resolved FIFO record address; id is the caller's first sample. */
static int32_t publish_once(uint32_t slot, uint32_t id)
{
    const uint32_t base = rxs_u32(RXS_POOL);
    const uint32_t offset = id << 11;
    const uint32_t fragments = (uint32_t)rxs_u8(slot + 8u) >> 2;
    const uint32_t last = ((uint32_t)rxs_u8(slot + 8u) >> 1) & 1u;
    const uint32_t metadata = rxs_u32(((base & 0x3fffffffu) | 0x40000000u) + offset);
    const uint32_t segment = rxs_u16(slot + 6u);
    const uint32_t total = rxs_u16(slot + 4u);
    const uint32_t source = (((base + offset) & 0x3fffffffu) | 0x80000000u) + 0x80u;

    /* RV32: eight register words followed by metadata at 0(sp). */
    return rxs_publish(source, total, 0u, 0u, 0u, fragments, segment, last, metadata);
}

static uint32_t account_success(uint32_t slot, uint32_t stats)
{
    const uint32_t count = rxs_u32(stats + 0xbcu);
    const uint32_t id = rxs_u32(slot);
    rxs_w32(stats + 0xbcu, count + 1u);
    return id;
}

uint32_t rxs_attempt(uint32_t slot, uint32_t id)
{
    const int32_t rc = publish_once(slot, id);
    const uint32_t stats = rxs_u32(RXS_STATS);
    if (rc == 0)
        return account_success(slot, stats);

    const uint32_t rejects = rxs_u32(stats + 0x88u);
    uint16_t left = rxs_u16(RXS_BUDGET);
    id = rxs_u32(slot);
    rxs_w32(stats + 0x88u, rejects + 1u);

    while (left != 0u) {
        const int32_t retry_rc = publish_once(slot, id);
        --left;
        if (retry_rc == 0)
            return account_success(slot, rxs_u32(RXS_STATS));
        rxs_delay(8000u);  /* Also after the final failed retry. */
        id = rxs_u32(slot);
    }
    return id;
}
