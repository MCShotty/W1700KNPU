#include "routine.h"
#include "w19.h"

#define LOCK_ADDR      UINT32_C(0x3e901b9c)
#define INDEX_ADDR     UINT32_C(0x3e901ba4)
#define STATS_PTR_ADDR UINT32_C(0x3e901f08)
#define ACQUIRE_ADDR   UINT32_C(0x840064b4)
#define RELEASE_ADDR   UINT32_C(0x8400651c)

/* The original pop ignores both results. Calls use the selector's address. */
#ifdef W19_HOSTED
static uint32_t read_gp(void)
{
    return gp();
}

static void acquire_ring(void)
{
    (void)w19_call(ACQUIRE_ADDR, 1u, LOCK_ADDR, 0u, 0u, 0u);
}

static void release_ring(void)
{
    (void)w19_call(RELEASE_ADDR, 1u, LOCK_ADDR, 0u, 0u, 0u);
}
#else
#if !defined(__riscv) || !defined(__riscv_xlen) || (__riscv_xlen != 32)
#error "Secondary pop requires RV32 or W19_HOSTED"
#endif

static uint32_t read_gp(void)
{
    uint32_t base;
    /* Compiler ordering only; this does not emit a hardware fence. */
    __asm__ volatile ("mv %0, gp" : "=r" (base) : : "memory");
    return base;
}

typedef int32_t (*acquire_fn)(uint32_t *);
typedef uint32_t (*release_fn)(uint32_t *);

static void acquire_ring(void)
{
    (void)((acquire_fn)(uintptr_t)ACQUIRE_ADDR)((uint32_t *)(uintptr_t)LOCK_ADDR);
}

static void release_ring(void)
{
    (void)((release_fn)(uintptr_t)RELEASE_ADDR)((uint32_t *)(uintptr_t)LOCK_ADDR);
}
#endif

static void increment_word(uint32_t address)
{
    const uint32_t old = w19_read(address, 4u);
    w19_write(address, 4u, old + 1u);
}

int32_t w19_secondary_pop(void)
{
    int32_t result = -1;

    acquire_ring();
    const uint16_t index = (uint16_t)w19_read(INDEX_ADDR, 2u);
    uint16_t next = (uint16_t)((uint32_t)index + 1u);
    if (next == 0x4000u)
        next = 0u;

    /* s2:55-56: the cursor load precedes the stats-pointer load. */
    const uint32_t base = read_gp();
    const uint16_t tail = (uint16_t)w19_read(base + 0x7d8u, 2u);
    const uint32_t stats = w19_read(STATS_PTR_ADDR, 4u);

    if (next == tail) {
        if (stats != 0u)
            increment_word(stats + 0x20u);
    } else {
        increment_word(base + 0x7e8u);
        if (stats != 0u)
            increment_word(stats + 0x1cu);

        const uint32_t table = w19_read(base + 0x7e0u, 4u);
        const uint16_t bits = (uint16_t)w19_read(table + 2u * (uint32_t)index, 2u);
        /* Match lh without out-of-range conversion to a signed 16-bit type. */
        result = (int32_t)bits;
        if (bits >= 0x8000u)
            result -= INT32_C(0x10000);
        w19_write(INDEX_ADDR, 2u, next);
    }

    release_ring();
    return result;
}
