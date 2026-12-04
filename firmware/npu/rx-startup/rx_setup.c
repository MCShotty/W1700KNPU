#include "rx_setup.h"
#include "w19.h"

#define RING_REGS     0x1fb50900u
#define RING_BASES    0x3e901f28u
#define POOL_BASE     0x3e902ab8u
#define FAILED_COUNT  0x3e9046d4u
#define FILLED_COUNT  0x3e9046dcu
#define RING_BYTES    0x8000u

enum { RINGS = 2, SLOTS_PER_RING = 0x400 };

static uint32_t read_word(uint32_t address)
{
    return w19_read(address, 4u);
}

static void write_word(uint32_t address, uint32_t value)
{
    w19_write(address, 4u, value);
}

uint32_t w19_rx_setup_9fc8(void)
{
    uint32_t v = read_word(0x1fb54710u);
    write_word(0x1fb54710u, v | 0x80000000u);

    /* s3: 0x84009ffa calls the getter entry, not its fixed-table fallback. */
    uint32_t base = w19_call(0x84005200u, 1u, 0x182u, 0u, 0u, 0u);
    for (uint32_t ring = 0; ring < RINGS; ++ring) {
        const uint32_t reg = RING_REGS + ring * 0x10u;
        write_word(reg, (base + ring * RING_BYTES) & 0x1fffffffu);
        v = read_word(reg + 4u);
        write_word(reg + 4u, (v & 0xffffe000u) | 0x400u);
    }

    while (read_word(POOL_BASE) == 0u)
        (void)w19_call(0x8400420au, 1u, 100u, 0u, 0u, 0u);

    for (uint32_t ring = 0; ring < RINGS; ++ring, base += RING_BYTES) {
        const uint32_t saved_base = RING_BASES + ring * 4u;
        const uint32_t indices = RING_REGS + ring * 0x10u + 8u;
        uint32_t slot_base = base;
        write_word(saved_base, base);

        for (uint32_t index = 0; ; ) {
            /* First slot uses the register-held base; latch the address before the call. */
            const uint32_t desc = slot_base + (index << 5);
            const uint32_t id = w19_call(0x84004c16u, 0u, 0u, 0u, 0u, 0u);
            if (id == UINT32_MAX) {
                const uint32_t failed = read_word(FAILED_COUNT);
                write_word(FAILED_COUNT, failed + 1u);
                (void)w19_call(0x840048f4u, 3u, 0x8401bc24u, UINT32_MAX, index, 0u);
            } else {
                const uint32_t pool = read_word(POOL_BASE);
                const uint32_t old_word = read_word(desc + 4u);
                const uint32_t filled = read_word(FILLED_COUNT);
                const uint32_t packet = ((pool + (id << 11)) & 0x3fffffffu) | 0x80000000u;
                write_word(desc + 8u, packet);
                write_word(FILLED_COUNT, filled + 1u);
                write_word(desc + 4u, (old_word & 0x7fff0000u) | 0x800u);
            }

            if (++index == SLOTS_PER_RING)
                break;
            slot_base = read_word(saved_base);
        }

        write_word(indices, 0x3ffu);
        write_word(indices + 4u, 0u);
    }

    v = read_word(0x1fb50a04u);
    write_word(0x1fb50a04u, v | 4u);
    return 0u;
}
