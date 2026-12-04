#include "publisher.h"
#include "w19.h"

uint32_t w23_band_publish(uint32_t band, uint32_t credits)
{
    uint32_t port, cursor;
    (void)credits; /* The service supplies a count. The native publisher reads the current cursor. */
    if (band == 0u) {
        port = w19_read(0x3e904700u, 4);
        cursor = w19_read(0x3e903978u, 2);
    } else if (band == 1u) {
        port = w19_read(0x3e9046fcu, 4);
        cursor = w19_read(0x3e9021f4u, 2);
    } else {
        return band;
    }
    w19_write(port + 8u, 4, cursor);
    return band;
}
