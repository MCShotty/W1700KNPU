#include <stddef.h>
#include <stdint.h>

/* Internal, already-validated bootstrap snapshot; owns neither dispatch nor the payload destination. */
struct w29_snapshot {
    uint32_t header;
    uint32_t operation;
    uint32_t value;
};

_Static_assert(sizeof(struct w29_snapshot) == 12, "bootstrap snapshot size");
_Static_assert(offsetof(struct w29_snapshot, value) == 8, "bootstrap value offset");

uint32_t w29_read_word(const volatile struct w29_snapshot *snapshot)
{
    return snapshot->value;
}

uint32_t w29_read_byte(const volatile struct w29_snapshot *snapshot)
{
    return *(const volatile uint8_t *)&snapshot->value;
}
