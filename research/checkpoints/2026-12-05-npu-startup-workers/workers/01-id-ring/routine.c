#include "id_ring.h"
#include "w19.h"

uint32_t w19_id_ring_init(void)
{
    /* Only the selector is a semantic argument to the selected lookup. */
    uint32_t cursor = w19_call(UINT32_C(0x84005200), 1u, UINT32_C(0x106),
                               0u, 0u, 0u);
    w19_write(UINT32_C(0x3e904634), 4u, cursor);

    for (uint32_t id = 0; id != UINT32_C(0x2000); ++id) {
        w19_write(cursor, 2u, id);
        cursor += UINT32_C(2);
    }

    w19_write(UINT32_C(0x3e903950), 2u, 0u);
    w19_write(UINT32_C(0x3e901f40), 2u, 0u);
    return cursor;
}
