#include <stdint.h>
#include "w19.h"

#define W27_STATS_PTR 0x3e901f08u

/* Matched, acquired path only: the low-16 ID is CPU-held, below 0x4000,
 * and not resident. The guarded secondary table has room at its valid cursor.
 * Native owns the wrap, cursor store, and release. */
uint16_t w27_put_owned(uint32_t raw_id)
{
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));

    uint32_t table = w19_read(gp + 0x7e0u, 4);
    uint16_t cursor = (uint16_t)w19_read(gp + 0x7d8u, 2);
    uint32_t total = w19_read(gp + 0x7e4u, 4);
    uint32_t stats = w19_read(W27_STATS_PTR, 4);

    w19_write(table + 2u * cursor, 2, (uint16_t)raw_id);
    w19_write(gp + 0x7e4u, 4, total + 1u);
    if (stats != 0u) {
        uint32_t count = w19_read(stats + 0x18u, 4);
        w19_write(stats + 0x18u, 4, count + 1u);
    }
    return (uint16_t)(cursor + 1u);
}
