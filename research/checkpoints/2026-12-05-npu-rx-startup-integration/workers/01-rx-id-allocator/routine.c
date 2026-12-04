#include "routine.h"
#include "rx_id_pop_arch.h"
#include "w19.h"

#define RX_CONSUMER  0x3e901bb4u
#define LOCK_SELECT  0x3e901bb8u
#define RX_STATS_PTR 0x3e901f08u
#define LOCK_READ    0x1ec03000u
#define LOCK_REQUEST 0x1ec03180u
#define LOCK_RELEASE 0x1ec03200u

static inline void bump_word(uint32_t address)
{
    const uint32_t before = w19_read(address, 4u);
    w19_write(address, 4u, before + 1u);
}

uint32_t w19_rx_id_pop_4c16(void)
{
    const uint32_t hart = w19_rx_idpop_mhartid();
    const uint32_t selector = w19_read(LOCK_SELECT, 4u);
    const uint32_t slot = (selector & 0x1fu) << 2;
    const uint32_t owner = (hart & 0xffu) << 8;

    w19_write(LOCK_REQUEST | slot, 4u, owner | 0x40u);
    /* s2:57: one read, no software polling or test of its value. */
    (void)w19_read(LOCK_READ | slot, 4u);

    const uint32_t current = (uint16_t)w19_read(RX_CONSUMER, 2u);
    const uint32_t gp = w19_rx_idpop_gp();
    const uint32_t limit = w19_read(gp - 0x7e8u, 4u);
    uint32_t next = (current + 1u) & 0xffffu;
    if (next == limit)
        next = 0u;

    /* s2:71–72: boundary load precedes the statistics pointer load. */
    const uint32_t boundary = (uint16_t)w19_read(gp + 0x7ecu, 2u);
    const uint32_t stats = w19_read(RX_STATS_PTR, 4u);
    uint32_t a0;

    if (boundary == next) {
        if (stats != 0u)
            bump_word(stats + 0x54u);
        a0 = UINT32_MAX;
    } else {
        bump_word(gp + 0x7f0u);
        if (stats != 0u)
            bump_word(stats + 0x50u);

        const uint32_t table = w19_read(gp + 0x7dcu, 4u);
        const uint32_t id = (uint16_t)w19_read(table + (current << 1), 2u);
        /* Native lh, expressed without a signed narrowing conversion. */
        a0 = (id ^ 0x8000u) - 0x8000u;
        w19_write(RX_CONSUMER, 2u, next);
    }

    w19_write(LOCK_RELEASE | slot, 4u, owner);
    return a0;
}
