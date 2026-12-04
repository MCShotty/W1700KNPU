#include "buffer_maintenance.h"
#include "w19.h"

static uint32_t current_gp(void)
{
#ifdef W19_HOSTED
    return bm_host_gp();
#else
#if !defined(__riscv_xlen) || __riscv_xlen != 32
#error "Use W19_HOSTED or an RV32 target"
#endif
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));
    return gp;
#endif
}

static void acquire(uint32_t descriptor)
{
    /* s4: one native helper call. The workers do not use its result. */
#ifdef W19_HOSTED
    (void)w19_call(0x840064b4u, 1u, descriptor, 0u, 0u, 0u);
#else
    typedef int32_t (*acquire_fn)(uint32_t *);
    (void)((acquire_fn)(uintptr_t)0x840064b4u)((uint32_t *)(uintptr_t)descriptor);
#endif
}

static uint32_t release(uint32_t descriptor)
{
#ifdef W19_HOSTED
    return w19_call(0x8400651cu, 1u, descriptor, 0u, 0u, 0u);
#else
    typedef uint32_t (*release_fn)(uint32_t *);
    return ((release_fn)(uintptr_t)0x8400651cu)((uint32_t *)(uintptr_t)descriptor);
#endif
}

uint32_t bm_4b96(uint32_t a0)
{
    /* s2:35–55, use the assembly's load order and its single cursor load. */
    acquire(0x3e901bc4u);
    const uint32_t gp = current_gp();
    const uint32_t old = w19_read(gp + 0x7ecu, 2u);
    const uint32_t limit = w19_read(gp - 0x7e8u, 4u);
    const uint32_t ring = w19_read(gp + 0x7dcu, 4u);
    const uint32_t count = w19_read(0x3e901bb0u, 4u);
    const uint32_t context = w19_read(0x3e901f08u, 4u);
    const uint32_t next16 = (uint16_t)(old + 1u);

    /* s2:56–70: write the old slot, then count, then cursor, then optional word. */
    w19_write(ring + 2u * old, 2u, (uint16_t)a0);
    w19_write(0x3e901bb0u, 4u, count + 1u);
    w19_write(gp + 0x7ecu, 2u, next16 == limit ? 0u : next16);
    if (context != 0u) {
        const uint32_t counter = w19_read(context + 0x4cu, 4u);
        w19_write(context + 0x4cu, 4u, counter + 1u);
    }
    return release(0x3e901bc4u);
}

uint32_t bm_4e1c(void)
{
    /* s3:28–54: both acquisitions precede the table pointer read. */
    acquire(0x3e901ba8u);
    acquire(0x3e901b9cu);
    const uint32_t gp = current_gp();
    const uint32_t table = w19_read(gp + 0x7e0u, 4u);
    for (uint32_t id = 0u; id < 0x4000u; ++id)
        w19_write(table + 2u * id, 2u, id);

    w19_write(0x3e901ba4u, 2u, 0u);
    w19_write(gp + 0x7d8u, 2u, 0u);
    /* Same order as acquire, not LIFO. */
    (void)release(0x3e901ba8u);
    return release(0x3e901b9cu);
}
