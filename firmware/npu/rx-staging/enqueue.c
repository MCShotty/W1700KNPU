/* RV32 primary and segmented RX FIFO writer. The host ring is a separate queue. */
#include <stdint.h>

_Static_assert(UINTPTR_MAX == UINT32_MAX, "RX ingress requires RV32");
#define U8(a)  (*(volatile uint8_t *)(uintptr_t)(a))
#define U16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define U32(a) (*(volatile uint32_t *)(uintptr_t)(a))

extern int w1700k_fifo_acquire(volatile uint32_t *);
extern void w1700k_fifo_release(volatile uint32_t *);
static volatile uint32_t *const fifo_lock = (volatile uint32_t *)0x3e9021e0u;

__attribute__((section(".rx_enqueue")))
uint32_t w1700k_rx_enqueue(uint32_t id, uint32_t total, uint32_t flow,
                          uint32_t reason, uint32_t group, uint32_t flags,
                          uint32_t segment)
{
    const int primary = total == segment;
    uint32_t cursor, base, stats, slot, owner;
    uint16_t head;

    if (group == 2)
        group = 1;
    stats = group == 0 ? 0x3e901f04u : group == 1 ? 0x3e901f18u : 0x3e901f08u;
    if (primary) {
        w1700k_fifo_acquire(fifo_lock);
        cursor = group ? 0x3e90390au : 0x3e901f4eu;
        base = group ? 0x3e901f48u : 0x3e902aa8u;
    } else {
        cursor = group ? 0x3e902ac4u : 0x3e901f4cu;
        base = group ? 0x3e904594u : 0x3e9045a0u;
    }
    head = U16(cursor);
    slot = U32(base) + 12u * head;
    owner = slot + (primary ? 10u : 8u);
    if (U8(owner) & 1u) {
        /* The native staged-busy branch also releases, without a local acquire. */
        w1700k_fifo_release(fifo_lock);
        if (primary)
            U32(U32(stats) + 0x1cu)++;
        return 1;
    }
    if (primary) {
        U16(slot + 6) = total;
        U16(slot + 8) = segment;
        U32(slot) = id;
        U16(slot + 4) = flow;
        U8(slot + 11) = reason;
    } else {
        U16(slot + 4) = total;
        U16(slot + 6) = segment;
        U32(slot) = id;
    }
    U8(owner) = flags | 1u;
    U32(U32(stats) + (primary ? 0x18u : 0x94u))++;
    head++;
    if (head == (primary ? 512u : 128u))
        head = 0;
    U16(cursor) = head;
    if (primary)
        w1700k_fifo_release(fifo_lock);
    return 0;
}
