/* Read-only reconstruction of @native/84004f8e (s2). No allocator entry. */
#include "w19.h"

#define USED    UINT32_C(0x3e901be0)
#define TABLE   UINT32_C(0x3e901be4)
#define HEAP    UINT32_C(0x3e800000)
#define BYTES   UINT32_C(0x78000)
#define LOG     UINT32_C(0x840048f4)
#define HEADER  UINT32_C(0x8401b25c)
#define ROW     UINT32_C(0x8401b28c)

/* Return the outgoing RV32 a0, even though the decompiler types this void. */
uint32_t npu_diag_4f8e(void)
{
    uint32_t used = w19_read(USED, 4);
    uint32_t slot = TABLE;
    uint32_t next = 0;

    (void)w19_call(LOG, 4, HEADER, HEAP, BYTES, used);
    for (;;) {
        uint32_t address = w19_read(slot + 4u, 4);
        uint32_t index = next++;
        if (address == 0u)
            return ROW; /* 4fe2 sets a0 even on the zero-address probe. */

        uint32_t kind = (uint16_t)w19_read(slot, 2);
        slot += 8u;
        uint32_t a0 = w19_call(LOG, 4, ROW, index, kind, address);
        if (next == 100u)
            return a0; /* 4fda takes the cap branch, with no next probe. */
    }
}
