#include "forward.h"
#include "w19.h"

#define WAIT_FLAG UINT32_C(0x3e9046f5)
#define LOGGER UINT32_C(0x840048f4)
#define CURRENT_BUDGET 1000u

struct band_config {
    uint32_t dma_ptr, hw_ptr, cursor, stats_ptr, regs_ptr, log_format;
    uint32_t index_mask;
};

static const struct band_config bands[2] = {
    {0x3e9021ecu, 0x3e901f38u, 0x3e903978u, 0x3e901f04u, 0x3e904700u,
     0x8401ce74u, 0x1ffu},
    {0x3e90459cu, 0x3e902abcu, 0x3e9021f4u, 0x3e901f18u, 0x3e9046fcu,
     0x8401ce98u, 0x3ffu},
};

static int sign_bit(uint32_t status)
{
    return (status & UINT32_C(0x80000000)) != 0u;
}

static void increment_stat(const struct band_config *band, uint32_t offset)
{
    uint32_t address = w19_read(band->stats_ptr, 4u) + offset;
    uint32_t count = w19_read(address, 4u);
    w19_write(address, 4u, count + 1u);
}

static inline void busy_delay(void)
{
#ifndef W19_HOSTED
    /* The native loop decrements a register and spills a word on every lap,
     * including zero. This private slot need not be at the original SP offset. */
    uint32_t left = 10000u;
    uint32_t scratch;
    __asm__ volatile (
        "1:\n\t"
        "addi %[left], %[left], -1\n\t"
        "sw %[left], 0(%[slot])\n\t"
        "bnez %[left], 1b"
        : [left] "+&r" (left)
        : [slot] "r" (&scratch)
        : "memory");
#else
    /* Hosted schedules advance at explicit poll epochs, not at RV32 cycles. */
#endif
}

static void publish_dma(uint32_t dma, uint32_t descriptor_address)
{
    w19_write(dma, 4u, descriptor_address);
    w19_write(dma + 8u, 4u, 0u);
    w19_write(dma + 4u, 4u, 0x40800000u);
}

uint32_t w23_band_forward(uint32_t packet, uint32_t length, uint32_t raw_id,
                          uint32_t src_metadata,
                          uint32_t band_output_guest_address)
{
    unsigned budget = CURRENT_BUDGET;
    uint32_t word0, word2, index, dma, hw;
    const struct band_config *band;

    for (;;) {
        word0 = w19_read(src_metadata, 4u);
        uint32_t band_id = (word0 >> 25) & 1u;
        word2 = w19_read(src_metadata + 8u, 4u);
        band = &bands[band_id];
        uint32_t dma_base = w19_read(band->dma_ptr, 4u);
        uint32_t hw_base = w19_read(band->hw_ptr, 4u);
        index = w19_read(band->cursor, 2u);
        dma = dma_base + (index << 4);
        w19_write(band_output_guest_address, 1u, band_id);
        hw = hw_base + (index << 7);
        uint32_t status = w19_read(dma + 4u, 4u);
        if (sign_bit(status) || budget == 0u)
            break;
        if (w19_read(WAIT_FLAG, 1u) != 0u)
            break;

        if (budget == CURRENT_BUDGET || budget == 1u) {
            uint32_t regs = w19_read(band->regs_ptr, 4u);
            uint32_t dma_index = w19_read(regs + 0xcu, 4u);
            (void)w19_call(LOGGER, 3u, band->log_format, index, dma_index, 0u);
        }
        increment_stat(band, 0x158u);
        busy_delay();
        --budget;
    }

    /* The next slot is polled without a budget, using a fresh DMA base but
     * the selected band's captured index. Neither wait's exit is a grant. */
    uint32_t next_offset = ((index + 1u) & band->index_mask) << 4;
    for (;;) {
        uint32_t dma_base = w19_read(band->dma_ptr, 4u);
        uint32_t status = w19_read(dma_base + next_offset + 4u, 4u);
        if (sign_bit(status))
            break;
        if (w19_read(WAIT_FLAG, 1u) != 0u)
            break;
        increment_stat(band, 0x188u);
        busy_delay();
    }

    w19_write(hw + 0x24u, 4u,
              0x210000u | (((word0 >> 26) & 0xfu) << 8) | ((word2 >> 24) & 0x7fu));
    w19_write(hw + 0x20u, 4u, (raw_id << 16) | ((word2 >> 31) << 2) | 0x180u);
    uint32_t field = (word0 >> 14) & 0x7ffu;
    w19_write(hw + 0x28u, 4u, field == 0x7ffu ? 0x0fff0008u : (field << 16) | 8u);
    w19_write(hw + 0x30u, 4u, packet);
    w19_write(hw + 0x34u, 4u, length & 0xfffu);

    uint32_t bus_descriptor = hw & 0x1fffffffu;
    publish_dma(dma, bus_descriptor);
    uint32_t readback = w19_read(dma + 4u, 4u);
    if (sign_bit(readback)) {
        unsigned retries_left = 5u;
        do {
            busy_delay();
            --retries_left;
            increment_stat(band, 0x180u);
            publish_dma(dma, bus_descriptor);
            readback = w19_read(dma + 4u, 4u);
        } while (retries_left != 0u && sign_bit(readback));
        /* The fifth rewrite exhausts the budget even if its readback clears. */
        if (retries_left == 0u)
            return UINT32_MAX;
    }

    /* Use a fresh LHU, not the selection-time index or the lookahead mask. */
    uint32_t advanced = (w19_read(band->cursor, 2u) + 1u) & 0xffffu;
    w19_write(band->cursor, 2u, advanced <= band->index_mask ? advanced : 0u);
    return 0u;
}
