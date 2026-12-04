#include "buffer_init.h"

/* Always use explicit model hooks, including in a freestanding object.
 * The call target addresses below are tokens for the hook, not code pointers. */
#ifndef W19_HOSTED
#define W19_HOSTED 1
#endif
#include "w19.h"

static void fixed_metadata(void)
{
    w19_write(UINT32_C(0x3e901b9c), 4u, 0x1cu);
    w19_write(UINT32_C(0x3e901ba0), 4u, 0u);
    w19_write(UINT32_C(0x3e901ba8), 4u, 0x1du);
    w19_write(UINT32_C(0x3e901bac), 4u, 0u);
    w19_write(UINT32_C(0x3e901bb8), 4u, 0x13u);
    w19_write(UINT32_C(0x3e901bbc), 4u, 0u);
    w19_write(UINT32_C(0x3e901bc4), 4u, 0x14u);
    w19_write(UINT32_C(0x3e901bc8), 4u, 0u);
}

static uint32_t call1(uint32_t target, uint32_t arg)
{
    return w19_call(target, 1u, arg, 0u, 0u, 0u);
}

static void fill_indices(uint32_t base, uint32_t count)
{
    for (uint32_t index = 0; index != count; ++index) {
        w19_write(base, 2u, index);
        base += 2u;
    }
}

void buffer_init_4ccc(void)
{
    fixed_metadata();
}

uint32_t buffer_init_4e76(uint32_t gp)
{
    const uint32_t getter = UINT32_C(0x84005200);
    const uint32_t pool_slot = UINT32_C(0x3e90469c);

    fixed_metadata();

    const uint32_t first = call1(getter, 0x8au);
    w19_write(gp + 0x7e0u, 4u, first);
    fill_indices(first, 0x4000u);

    w19_write(UINT32_C(0x3e901ba4), 2u, 0u);
    w19_write(gp + 0x7d8u, 2u, 0u);
    const uint32_t second = call1(getter, 0x12u);
    w19_write(gp + 0x7dcu, 4u, second);
    fill_indices(second, 0x7000u);

    uint32_t pool = w19_read(pool_slot, 4u);
    while (pool == 0u) {
        (void)call1(UINT32_C(0x8400420a), 100u);
        pool = w19_read(pool_slot, 4u);
    }
    const uint32_t end = pool + 0xe000u;
    do {
        w19_write(pool, 2u, 0u);
        pool += 2u;
    } while (pool != end);

    const uint32_t last = call1(getter, 0x1du);
    w19_write(UINT32_C(0x3e901bc0), 4u, last);
    w19_write(UINT32_C(0x3e901bb4), 2u, 0u);
    w19_write(gp + 0x7ecu, 2u, 0u);
    return 0u;
}
