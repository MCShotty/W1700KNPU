/* Hosted value model only: the caller supplies 12 stable, readable octets. */
#include <stdint.h>

enum { SNAPSHOT_SIZE = 12, PAYLOAD_OFFSET = 8 };

uint32_t w29_read_byte(const uint8_t snapshot[static SNAPSHOT_SIZE])
{
    return (uint32_t)snapshot[PAYLOAD_OFFSET];
}

uint32_t w29_read_word(const uint8_t snapshot[static SNAPSHOT_SIZE])
{
    const uint8_t *const payload = snapshot + PAYLOAD_OFFSET;
    return (uint32_t)payload[0]
         | ((uint32_t)payload[1] << 8)
         | ((uint32_t)payload[2] << 16)
         | ((uint32_t)payload[3] << 24);
}
