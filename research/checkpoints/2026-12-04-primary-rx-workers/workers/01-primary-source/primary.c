#include "primary.h"

#define RXP_INDEX0 UINT32_C(0x3e902cec)
#define RXP_INDEX1 UINT32_C(0x3e902aac)
#define RXP_RING0  UINT32_C(0x3e902aa8)
#define RXP_RING1  UINT32_C(0x3e901f48)
#define RXP_STATS0 UINT32_C(0x3e901f04)
#define RXP_STATS1 UINT32_C(0x3e901f18)
#define RXP_POOL   UINT32_C(0x3e90396c)
#define RXP_ALIAS_MASK UINT32_C(0x3fffffff)

static inline void bump_at(uint32_t addr)
{
    const uint32_t before = rxp_u32(addr);
    rxp_w32(addr, before + 1u);
}

void rxp_consume(uint32_t lane)
{
    const uint32_t index_word = lane == 0u ? RXP_INDEX0 : RXP_INDEX1;
    const uint32_t ring_word = lane == 0u ? RXP_RING0 : RXP_RING1;
    /* Classification uses lane == 1; ring and commit use lane != 0. */
    const uint32_t work_stats_word = lane == 1u ? RXP_STATS1 : RXP_STATS0;
    const uint32_t commit_stats_word = lane == 0u ? RXP_STATS0 : RXP_STATS1;
    uint32_t index = rxp_u16(index_word);
    uint32_t budget = lane == 0u ? 256u : 1u;

    do {
        const uint32_t ring = rxp_u32(ring_word);
        const uint32_t slot = ring + index * 12u;
        const uint32_t owner = rxp_u8(slot + 10u);
        if ((owner & 1u) == 0u)
            return;

        const uint32_t stats = rxp_u32(work_stats_word);
        const uint32_t id = rxp_u32(slot);
        bump_at(stats + 0x24u);

        if ((id & UINT32_C(0x80000000)) != 0u) {
            const uint32_t current_stats = rxp_u32(work_stats_word);
            bump_at(current_stats + 0x28u);
        } else {
            const uint32_t length = rxp_u16(slot + 6u);
            if (length == 0u) {
                const uint32_t current_stats = rxp_u32(work_stats_word);
                bump_at(current_stats + 0x2cu);
            } else {
                const uint32_t pool = rxp_u32(RXP_POOL);
                const uint32_t offset = id << 11;
                const uint32_t flags = rxp_u8(slot + 10u);
                const uint32_t meta_addr = ((pool & RXP_ALIAS_MASK) | UINT32_C(0x40000000)) + offset;
                const uint32_t metadata = rxp_u32(meta_addr);
                const uint32_t field8 = rxp_u16(slot + 8u);
                const uint32_t field11 = rxp_u8(slot + 11u);
                const uint32_t field4 = rxp_u16(slot + 4u);
                const uint32_t payload = (((pool + offset) & RXP_ALIAS_MASK) | UINT32_C(0x80000000)) + 0x80u;
                const uint32_t status = rxp_publish(payload, length, lane,
                                                    field4, field11, flags >> 2,
                                                    field8, (flags >> 1) & 1u, metadata);

                /* Selected TX7 retains lane 0's head on refusal. */
                if (status != 0u && lane == 0u) {
                    rxp_selected_defer0();
                    return;
                }

                const uint32_t post_stats = rxp_u32(work_stats_word);
                const uint32_t counter = post_stats + (status == 0u ? 0x30u : 0x6cu);
                const uint32_t before = rxp_u32(counter);
                /* Fresh lhu, between the counter read and its write. */
                const uint32_t return_id = rxp_u16(slot);
                rxp_w32(counter, before + 1u);
                rxp_free(return_id);
            }
        }

        rxp_w32(slot, UINT32_MAX);
        rxp_w32(slot + 4u, 0u);
        rxp_w16(slot + 8u, 0u);
        rxp_w8(slot + 11u, 0u);
        index = (uint16_t)(index + 1u);
        rxp_w8(slot + 10u, 0u);
        if (index == 512u)
            index = 0u;

        const uint32_t commit_stats = rxp_u32(commit_stats_word);
        rxp_w16(index_word, (uint16_t)index);
        bump_at(commit_stats + 0x14u);
    } while (--budget != 0u);
}
