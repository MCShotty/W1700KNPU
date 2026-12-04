/* Private freestanding reconstruction of 0x8400f528 (RV32LE/ILP32).
 * Use only in the original guarded RX calling context. The caller has already
 * selected an aligned, writable 24-byte slot and supplied a valid source and
 * destination; the entry statistics pointer must be valid. This writer does
 * not select a hart, manage a source ID, change admission, or advance a ring.
 */
#include <stdint.h>

#if !defined(__riscv) || __riscv_xlen != 32 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "build for little-endian RV32"
#endif

#define STATS_PTR    0x3e901f08u
#define GUARDED_GDMA 0x840053a6u

typedef void (*guarded_gdma_fn)(uint32_t channel, uint32_t source,
                               uint32_t destination, uint32_t length);

static inline volatile uint32_t *stats(void)
{
    return (volatile uint32_t *)(uintptr_t)
        *(const volatile uint32_t *)(uintptr_t)STATS_PTR;
}

static inline void io_fence(void)
{
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
}

/* In order: a0..a7, then the metadata word at entry 0(sp). */
void tx7_rx_write(volatile uint32_t *slot, uint32_t source, uint32_t total,
                  uint32_t info_low, uint32_t reason, uint32_t flags,
                  uint32_t current, uint32_t last, uint32_t metadata)
{
    const uint32_t cap = 0x700u;
    /* Decide using full input values, not the truncated descriptor fields. */
    const uint32_t copy_len = total <= cap ? total : (current < cap ? current : cap);
    volatile uint32_t *s = stats();
    ++s[(total <= cap ? 0x34u : 0x30u) / 4u];

    /* Native byte-load order; forward the complete LE destination unchanged. */
    const volatile unsigned char *p = (const volatile unsigned char *)slot;
    const uint32_t b1 = p[13];
    const uint32_t b0 = p[12];
    const uint32_t b2 = p[14];
    const uint32_t b3 = p[15];
    const uint32_t dst = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);

    /* Original synchronous four-word a0..a3 call, not npu_gdma_copy(). */
    ((guarded_gdma_fn)(uintptr_t)GUARDED_GDMA)(3u, source, dst, copy_len & 0xffffu);

    /* Owner [0], current [14:1], total [28:15], last [29]. Policy: [31:30]=0. */
    const uint32_t ctrl = 1u | ((current & 0x3fffu) << 1)
                            | ((total & 0x3fffu) << 15) | ((last & 1u) << 29);
    /* Low info [15:0], reason [20:16], flags [31:26]. Policy: [25:21]=0. */
    const uint32_t info = (info_low & 0xffffu) | ((reason & 0x1fu) << 16)
                                              | ((flags & 0x3fu) << 26);
    slot[2] = metadata;
    slot[1] = info;
    /* TX7 island 0x8405402c: full I/O fence, word owner store, full I/O fence.
     * The original island reloads the packed control word from its own frame.
     */
    io_fence();
    slot[0] = ctrl;
    io_fence();

    s = stats();
    if (s)
        ++s[0x38u / 4u];
}
