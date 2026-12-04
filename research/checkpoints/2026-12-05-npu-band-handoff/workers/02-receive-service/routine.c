#include "routine.h"
#include "w19.h"

#include <stdbool.h>

#define RX_BASE_TABLE        0x3e901f28u
#define RING0_STATS_PTR      0x3e901f04u
#define RING1_STATS_PTR      0x3e901f18u
#define POOL_BASE_PTR        0x3e902ab8u
#define NO_ID_TOTAL          0x3e9046d4u
#define EMPTY_DIAG_FLAG      0x3e904640u
#define RX_INDEX_REG0        0x1fb50908u

#define ORIGINAL_POP         0x84004c16u
#define ORIGINAL_PUT         0x84004b96u
#define ORIGINAL_HANDOFF     0x8400f1eau
#define ORIGINAL_PUBLISH     0x8400f1b4u
#define ORIGINAL_EMPTY_DIAG  0x8400bad6u

#define RX_LAST              0x3ffu
#define RX_READY_BIT         0x80000000u
#define RX_REARM_STATUS      0x800u
#define MAX_BUDGET           128u
#define BATCH_SIZE           8u

#ifndef W19_HOSTED
_Static_assert(UINTPTR_MAX == UINT32_MAX, "native W23 requires RV32 addresses");
#endif

static uint32_t service_gp(void)
{
#ifdef W19_HOSTED
    return w23_host_gp();
#else
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r" (gp));
    return gp;
#endif
}

static uint32_t read_word(uint32_t address)
{
    return w19_read(address, 4);
}

static void write_word(uint32_t address, uint32_t value)
{
    w19_write(address, 4, value);
}

static void increment_word(uint32_t address)
{
    const uint32_t value = read_word(address);
    write_word(address, value + 1u);
}

static uint32_t pop_id(void)
{
#ifdef W19_HOSTED
    return w19_call(ORIGINAL_POP, 0, 0, 0, 0, 0);
#else
    return (uint32_t)((int32_t (*)(void))(uintptr_t)ORIGINAL_POP)();
#endif
}

static void put_old_id(uint32_t id_low16)
{
#ifdef W19_HOSTED
    (void)w19_call(ORIGINAL_PUT, 1, id_low16, 0, 0, 0);
#else
    ((void (*)(uint16_t))(uintptr_t)ORIGINAL_PUT)((uint16_t)id_low16);
#endif
}

static uint32_t handoff(uint32_t old_buffer, uint32_t length, int32_t old_id,
                        uint32_t metadata_addr, uint8_t *band_out)
{
#ifdef W19_HOSTED
    return w23_host_band_handoff(old_buffer, length, old_id, metadata_addr,
                                 band_out);
#else
    typedef uint32_t (*handoff_fn)(uint32_t, uint32_t, int32_t,
                                   const uint32_t *, uint8_t *);
    return ((handoff_fn)(uintptr_t)ORIGINAL_HANDOFF)(
        old_buffer, length, old_id, (const uint32_t *)(uintptr_t)metadata_addr,
        band_out);
#endif
}

static void publish_band(uint8_t band, uint32_t count)
{
    /* f1b4 uses a0; the two 9da4 sites also supply this count in a1. */
#ifdef W19_HOSTED
    (void)w19_call(ORIGINAL_PUBLISH, 2, band, count, 0, 0);
#else
    ((void (*)(uint32_t, uint32_t))(uintptr_t)ORIGINAL_PUBLISH)(band, count);
#endif
}

static void empty_input_diagnostic(void)
{
#ifdef W19_HOSTED
    (void)w19_call(ORIGINAL_EMPTY_DIAG, 1, 0x96u, 0, 0, 0);
#else
    ((void (*)(uint32_t))(uintptr_t)ORIGINAL_EMPTY_DIAG)(0x96u);
#endif
}

uint32_t w23_rx_service(uint32_t ring, uint32_t budget)
{
    if (ring > 1u)
        return 0; /* Outside this proposal's two-ring scope. */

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
                empty_input_diagnostic();
            break;
        }

        increment_word(read_word(stats_slot) + 0x104u);
        const uint32_t old_pool_base = read_word(POOL_BASE_PTR);
        const uint32_t old_buffer = read_word(desc + 8u);
        const uint32_t replacement_id = pop_id();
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
            if (handoff(old_buffer, status & 0xffffu, old_id, desc + 0x10u,
                        &band) == UINT32_MAX) {
                /* Original caller's immediate handoff-failure path only. */
                put_old_id(old_id_bits);
                stop = true;
            }
        }

        if (stop)
            ++not_handed_off;
        if (++batch == BATCH_SIZE) {
            write_word(rx_index_reg, next);
            publish_band(band, batch - not_handed_off);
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
            publish_band(band, batch - not_handed_off);
    }

    write_word(cursor_slot, next); /* Native also saves it on no input. */
    return indexed ? 1u : 0u;
}
