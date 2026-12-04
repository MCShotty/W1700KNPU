#include "aux_recycle.h"
#include "w19.h"

#define AUX_LOCK_ARG  UINT32_C(0x3e901ba8)
#define AUX_STATS_PTR UINT32_C(0x3e901f08)
#define AUX_TABLE_PTR UINT32_C(0x3e90396c)

#ifndef W19_HOSTED
#if !defined(__riscv) || __riscv_xlen != 32
#error "Build for freestanding RV32 or define W19_HOSTED"
#endif
static inline uint32_t w19_aux_read_gp(void)
{
    uint32_t value;
    __asm__ volatile ("mv %0, gp" : "=r" (value));
    return value;
}

static inline uint32_t w19_aux_call6(uint32_t target, uint32_t a0,
                                    uint32_t a1, uint32_t a2, uint32_t a3,
                                    uint32_t a4, uint32_t a5)
{
    typedef uint32_t (*fn6)(uint32_t, uint32_t, uint32_t, uint32_t,
                            uint32_t, uint32_t);
    return ((fn6)(uintptr_t)target)(a0, a1, a2, a3, a4, a5);
}
#endif

static inline uint32_t call1(uint32_t target, uint32_t a0)
{
#ifdef W19_HOSTED
    return w19_call(target, 1u, a0, 0u, 0u, 0u);
#else
    return ((uint32_t (*)(uint32_t))(uintptr_t)target)(a0);
#endif
}

uint32_t w19_aux_recycle_4d0e(uint32_t a0)
{
    /* s2: the 0/-1 result of this delegate is not a work gate. */
    (void)call1(UINT32_C(0x840064b4), AUX_LOCK_ARG);

    const uint32_t gp = w19_aux_read_gp();
    const uint32_t ring = w19_read(gp + 0x7e0u, 4u);
    const uint32_t index = (uint16_t)w19_read(gp + 0x7d8u, 2u);
    const uint32_t total = w19_read(gp + 0x7e4u, 4u);
    const uint32_t stats = w19_read(AUX_STATS_PTR, 4u);

    w19_write(ring + (index << 1), 2u, a0 & 0xffffu);
    const uint32_t next = (index + 1u) & 0xffffu;
    w19_write(gp + 0x7e4u, 4u, total + 1u);
    if (stats != 0u) {
        const uint32_t old = w19_read(stats + 0x18u, 4u);
        w19_write(stats + 0x18u, 4u, old + 1u);
    }
    w19_write(gp + 0x7d8u, 2u, next == 0x4000u ? 0u : next);

    return call1(UINT32_C(0x8400651c), AUX_LOCK_ARG);
}

uint32_t w19_aux_recycle_b074(uint32_t selector, uint32_t a1, uint32_t a2)
{
    /* s3: keep the incoming selector bits in a0 and in the RV32 shift. */
    const uint32_t base = w19_read(AUX_TABLE_PTR, 4u);
    const uint32_t window = (base & 0x3fffffffu) | 0x40000000u;
    const uint32_t slot = window + (selector << 11);
    const uint32_t word = w19_read(slot, 4u);
    const uint32_t field = (word & 0x1ffffu) >> 3;

    return w19_aux_call6(UINT32_C(0x8400ac30), selector, field, a1, a2,
                         1u, 2u);
}
