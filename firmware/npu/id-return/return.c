#include <stdint.h>
#include "w19.h"

#define RET_TOTAL  0x3e901bb0u
#define STATS_PTR  0x3e901f08u

/* Called only on the regular, successfully acquired path of the public put. */
void w25_put_owned(uint32_t raw_id)
{
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));
    uint32_t producer = w19_read(gp + 0x7ecu, 2);
    uint32_t limit = w19_read(gp - 0x7e8u, 4);
    uint32_t table = w19_read(gp + 0x7dcu, 4);
    uint32_t total = w19_read(RET_TOTAL, 4);
    uint32_t stats = w19_read(STATS_PTR, 4);
    uint32_t next = (producer + 1u) & 0xffffu;

    w19_write(table + 2u * producer, 2, raw_id);
    w19_write(RET_TOTAL, 4, total + 1u);
    w19_write(gp + 0x7ecu, 2, next == limit ? 0u : next);
    if (stats)
        w19_write(stats + 0x4cu, 4, w19_read(stats + 0x4cu, 4) + 1u);
}
