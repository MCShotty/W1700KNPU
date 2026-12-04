#include "irq_registration.h"
#include "w19.h"

enum { LAST_SOURCE = 191 };
#define DEFAULT_ISR UINT32_C(0x8400309c)
#define LOGGER      UINT32_C(0x840048f4)
#define RANGE_FMT   UINT32_C(0x8401ab08)
#define SLOT_NAME   UINT32_C(0x8401aa30)
#define ROUTE_NAME  UINT32_C(0x8401aa78)
#define OCCUPIED_FMT UINT32_C(0x8401ab30)

/* Scope check for this proposal, not an additional native validation rule.
 * Keep the native high-source diagnostic even before considering callback.
 */
static int outside_registration_scope(int32_t source, uint32_t callback)
{
    return source < 0 ||
           (source <= LAST_SOURCE && (callback == 0 || callback == DEFAULT_ISR));
}

static uint32_t report_high_source(uint32_t name, int32_t source)
{
    return w19_call(LOGGER, 4u, RANGE_FMT, name, (uint32_t)source, LAST_SOURCE);
}

#ifdef W19_HOSTED
uint32_t w19_irq_3106_at_gp(uint32_t gp, int32_t source, uint32_t callback)
#else
uint32_t w19_irq_3106(int32_t source, uint32_t callback)
#endif
{
    if (source > LAST_SOURCE)
        return report_high_source(SLOT_NAME, source);
    if (outside_registration_scope(source, callback))
        return (uint32_t)source;

#ifndef W19_HOSTED
    uint32_t gp;
    __asm__ volatile ("mv %0, gp" : "=r"(gp));
#endif
    const uint32_t slot = gp + UINT32_C(0x4a8) + (uint32_t)source * 4u;
    const uint32_t previous = w19_read(slot, 4u);
    if (previous != DEFAULT_ISR && previous != 0)
        return w19_call(LOGGER, 2u, OCCUPIED_FMT, (uint32_t)source, 0u, 0u);

    w19_write(slot, 4u, callback);
    return (uint32_t)source;
}

uint32_t w19_irq_3200(int32_t source)
{
    if (source > LAST_SOURCE)
        return report_high_source(ROUTE_NAME, source);
    if (source < 0) /* Proposal domain only; native has no lower check. */
        return (uint32_t)source;

    const uint32_t id = (uint32_t)source + 1u;
    const uint32_t offset = (id >> 5) * 4u;
    const uint32_t mask = UINT32_C(1) << (id & 31u);
    const uint32_t other = UINT32_C(0x0c003000) + offset;
    const uint32_t core0 = UINT32_C(0x0c002000) + offset;

    const uint32_t old_other = w19_read(other, 4u);
    w19_write(other, 4u, old_other & ~mask);
    const uint32_t old_core0 = w19_read(core0, 4u);
    const uint32_t new_core0 = old_core0 | mask;
    w19_write(core0, 4u, new_core0);
    return new_core0;
}

#ifdef W19_HOSTED
uint32_t w19_irq_3254_at_gp(uint32_t gp, int32_t source, uint32_t callback)
#else
uint32_t w19_irq_3254(int32_t source, uint32_t callback)
#endif
{
    if (outside_registration_scope(source, callback))
        return (uint32_t)source;
#ifdef W19_HOSTED
    (void)w19_irq_3106_at_gp(gp, source, callback);
#else
    (void)w19_irq_3106(source, callback);
#endif
    /* Native restores source and its caller frame before jumping to 3200.
     * The zero loaded into a1 on that jump is not consumed by 3200.
     */
    return w19_irq_3200(source);
}
