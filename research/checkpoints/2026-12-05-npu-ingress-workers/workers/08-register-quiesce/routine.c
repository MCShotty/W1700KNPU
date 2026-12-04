#include <stdbool.h>

#include "routine.h"
#include "w19.h"

static uint32_t delay1ms(uint32_t count)
{
    return w19_call(UINT32_C(0x84003712), 1, count, 0, 0, 0);
}

uint32_t w19_990e(uint32_t entry_a0)
{
    uint32_t a0 = entry_a0;
    for (;;) {
        /* Separate full expressions: the device word is loaded first. */
        const uint32_t live = w19_read(UINT32_C(0x1fb5080c), 4);
        const uint32_t comparison = w19_read(UINT32_C(0x3e9046c0), 4);
        if (live == comparison)
            return a0;
        a0 = delay1ms(10);
    }
}

static bool busy_9960(void)
{
    return (w19_read(UINT32_C(0x1fb50fe4), 4) & UINT32_C(0x0000ffff)) != 0;
}

uint32_t w19_9960(void)
{
    bool armed = false;
    (void)delay1ms(100);
    for (;;) {
        if (!busy_9960()) {
            const uint32_t a0 = delay1ms(100);
            if (armed) {
                /* Native restores its frame and jumps. No new argument load;
                 * carry the last delay's raw a0, not a status or flag. */
                return w19_call(UINT32_C(0x84004e1c), 0, a0, 0, 0, 0);
            }
        } else {
            do {
                (void)delay1ms(100);
            } while (busy_9960());
            (void)delay1ms(100);
        }
        armed = true;
    }
}
