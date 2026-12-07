#include <stdint.h>

/* Fixed firmware-owned CPU declaration cells. Never dereference caller-supplied values. */
#ifdef W32_HOSTED
volatile uint32_t w32_txcheck_cell;
volatile uint32_t w32_pkt_cell;
volatile uint32_t w32_txpkt_cell;
volatile uint32_t w32_ba_cell;
#else
extern volatile uint32_t w32_txcheck_cell;
extern volatile uint32_t w32_pkt_cell;
extern volatile uint32_t w32_txpkt_cell;
extern volatile uint32_t w32_ba_cell;
#endif

uint32_t w32_store_txcheck(uint32_t incoming)
{
    uint32_t resident = (incoming & 0x3fffffffu) | 0x40000000u;
    w32_txcheck_cell = resident;
    return resident;
}

void w32_store_pkt(uint32_t value)
{
    w32_pkt_cell = value;
}

void w32_store_txpkt(uint32_t value)
{
    w32_txpkt_cell = value;
}

void w32_store_ba(uint32_t value)
{
    w32_ba_cell = value;
}
