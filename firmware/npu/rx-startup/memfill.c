#include "w19.h"

/* Both partial spans enter the descending sb suffix in FILL_DISPATCH.json. */
static void store_descending(uint32_t address, uint32_t count, uint32_t byte)
{
    while (count != 0u) {
        --count;
        w19_write(address + count, 1u, byte);
    }
}

/* 0x840103aa: ordinary writable RV32 range with no address wrap.
 * Return the original a0, not the advanced store address.
 */
uint32_t w19_memfill(uint32_t dst, uint32_t value, uint32_t count)
{
    uint32_t cursor = dst;
    const uint32_t byte = value & UINT32_C(0xff);
    const uint32_t misalignment = dst & 15u;

    if (count >= 16u && misalignment != 0u) {
        const uint32_t lead = 16u - misalignment;
        store_descending(cursor, lead, byte);
        cursor += lead;
        count -= lead;
    }

    /* The leading span can leave fewer than 16 bytes. Retest before sw. */
    if (count >= 16u) {
        const uint32_t word = byte * UINT32_C(0x01010101);
        do {
            w19_write(cursor,       4u, word);
            w19_write(cursor + 4u,  4u, word);
            w19_write(cursor + 8u,  4u, word);
            w19_write(cursor + 12u, 4u, word);
            cursor += 16u;
            count -= 16u;
        } while (count >= 16u);
    }

    store_descending(cursor, count, byte);
    return dst;
}
