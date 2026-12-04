#include "bootstrap_anchors.h"
#include "w19.h"

#define LOOKUP_ID UINT32_C(0x84005200)

uint32_t w19_b928(void)
{
    const uint32_t base = w19_call(LOOKUP_ID, 1, 1, 0, 0, 0);
    w19_write(UINT32_C(0x3e9030fc), 4, base);
    /* Original guest string; native tail jump leaves the diagnostic's a0. */
    return w19_call(UINT32_C(0x840048f4), 2, UINT32_C(0x8401c688), base, 0, 0);
}

uint32_t w19_baae(void)
{
    uint32_t cursor = w19_call(LOOKUP_ID, 1, UINT32_C(0x19), 0, 0, 0);
    w19_write(UINT32_C(0x3e901f3c), 4, cursor);

    const uint32_t end = cursor + UINT32_C(0x8000);
    do {
        w19_write(cursor, 4, UINT32_C(0x000000fe));
        cursor += UINT32_C(0x10);
    } while (cursor != end);
    return cursor;
}
