#include <stdint.h>
#include "w19.h"

/* The public epilogue folds the returned index at 0x4000 and publishes it. */
uint32_t w27_put_owned(uint32_t id)
{
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));
    uint32_t table = w19_read(gp + 0x7e0u, 4);
    uint32_t producer = w19_read(gp + 0x7d8u, 2);
    uint32_t total = w19_read(gp + 0x7e4u, 4);
    uint32_t stats = w19_read(0x3e901f08u, 4);

    w19_write(table + 2u * producer, 2, id);
    w19_write(gp + 0x7e4u, 4, total + 1u);
    if (stats)
        w19_write(stats + 0x18u, 4, w19_read(stats + 0x18u, 4) + 1u);
    return (uint16_t)(producer + 1u);
}
