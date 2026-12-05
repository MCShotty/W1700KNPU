/* Promoted from the independently tested W23 ordinary two-ring service. */
#include <stdbool.h>
#include <stdint.h>
#include "w19.h"
#include "outer.h"

#define RX_BASE_TABLE   0x3e901f28u
#define RING0_STATS_PTR 0x3e901f04u
#define RING1_STATS_PTR 0x3e901f18u
#define POOL_BASE_PTR   0x3e902ab8u
#define NO_ID_TOTAL     0x3e9046d4u
#define EMPTY_DIAG_FLAG 0x3e904640u
#define RX_INDEX_REG0   0x1fb50908u
#define RX_LAST         0x3ffu
#define RX_READY_BIT    0x80000000u
#define RX_REARM_STATUS 0x800u
#define MAX_BUDGET      128u
#define BATCH_SIZE      8u

_Static_assert(UINTPTR_MAX == UINT32_MAX, "guest addresses require RV32");

static uint32_t service_gp(void)
{
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r" (gp));
    return gp;
}

static uint32_t read_word(uint32_t a) { return w19_read(a, 4); }
static void write_word(uint32_t a, uint32_t v) { w19_write(a, 4, v); }
static void increment_word(uint32_t a) { write_word(a, read_word(a) + 1u); }

uint32_t w24_rx_service(uint32_t ring, uint32_t budget)
{
    const uint32_t cursor_slot = service_gp() + 0x3d4u + 4u * ring;
    uint32_t next = read_word(cursor_slot);
    const uint32_t rx_base = read_word(RX_BASE_TABLE + 4u * ring);
    const uint32_t stats_slot = ring == 0u ? RING0_STATS_PTR : RING1_STATS_PTR;
    const uint32_t rx_index_reg = RX_INDEX_REG0 + 0x10u * ring;
    uint32_t remaining = budget < MAX_BUDGET ? budget : MAX_BUDGET;
    uint32_t batch = 0;
    uint32_t not_handed_off = 0;
    bool indexed = false;
    uint8_t band = 0; /* One caller-local out byte for the entire invocation. */

    for (;;) {
        const uint32_t desc = rx_base + 0x20u * next;
        const uint32_t status = read_word(desc + 4u);
        if ((status & RX_READY_BIT) == 0u) {
            if (read_word(EMPTY_DIAG_FLAG) == 1u)
                native_empty_diag(0x96u);
            break;
        }

        increment_word(read_word(stats_slot) + 0x104u);
        const uint32_t old_pool_base = read_word(POOL_BASE_PTR);
        const uint32_t old_buffer = read_word(desc + 8u);
        const uint32_t replacement_id = native_pop_id();
        bool stop = false;

        if (replacement_id == UINT32_MAX) {
            /* No new ID: leave the old address in the slot. */
            const uint32_t failed_stat = read_word(stats_slot) + 0x54u;
            const uint32_t failed_total = read_word(NO_ID_TOTAL);
            increment_word(failed_stat);
            write_word(NO_ID_TOTAL, failed_total + 1u);
            write_word(desc + 4u, RX_REARM_STATUS);
            stop = true;
        } else {
            const uint32_t new_pool_base = read_word(POOL_BASE_PTR);
            const uint32_t replacement = new_pool_base + (replacement_id << 11);
            const uint32_t old_id_bits = ((old_buffer - old_pool_base) >> 11) & 0xffffu;
            const int32_t old_id = (int32_t)old_id_bits -
                ((old_id_bits & 0x8000u) != 0u ? 0x10000 : 0);

            write_word(desc + 8u, (replacement & 0x3fffffffu) | 0x80000000u);
            write_word(desc + 4u, RX_REARM_STATUS);
            if (w23_band_forward(old_buffer, status & 0xffffu, (uint32_t)old_id,
                                 desc + 0x10u, (uint32_t)(uintptr_t)&band) == UINT32_MAX) {
                /* Original caller's immediate handoff-failure path only. */
                native_put_id((uint16_t)old_id_bits);
                stop = true;
            }
        }

        if (stop)
            ++not_handed_off;
        if (++batch == BATCH_SIZE) {
            write_word(rx_index_reg, next);
            w23_band_publish(band, batch - not_handed_off);
            indexed = true;
            batch = 0;
            not_handed_off = 0;
        }
        next = next == RX_LAST ? 0u : next + 1u;

        /* Native post-attempt decrement: an initial 0 wraps on success. */
        if (stop || --remaining == 0u)
            break;
    }

    if (batch != 0u) {
        const uint32_t last = next == 0u ? RX_LAST : next - 1u;
        write_word(rx_index_reg, last);
        indexed = true;
        if (batch != not_handed_off)
            w23_band_publish(band, batch - not_handed_off);
    }

    write_word(cursor_slot, next); /* Native also saves it on no input. */
    return indexed ? 1u : 0u;
}
