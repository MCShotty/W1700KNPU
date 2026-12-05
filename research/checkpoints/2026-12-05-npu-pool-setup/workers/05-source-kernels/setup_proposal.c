/* W28 store-only source proposal. No entry adapters or firmware selection. */
#include <stdint.h>

#ifdef W28_HOSTED
/* Install a sink before calling any routine. Single-threaded test use only. */
typedef void (*w28_store_sink)(uint32_t address, unsigned width, uint32_t value);
static w28_store_sink hosted_store;

void w28_host_set_store(w28_store_sink sink)
{
    hosted_store = sink;
}
#endif

static inline void put32(uint32_t address, uint32_t value)
{
#ifdef W28_HOSTED
    hosted_store(address, 4u, value);
#else
    *(volatile uint32_t *)(uintptr_t)address = value;
#endif
}

static inline void put16(uint32_t address, uint16_t value)
{
#ifdef W28_HOSTED
    hosted_store(address, 2u, value);
#else
    *(volatile uint16_t *)(uintptr_t)address = value;
#endif
}

static inline void descriptor_pair(uint32_t address, uint32_t id)
{
    put32(address, id);
    put32(address + 4u, 0u);
}

/* s2, s3: the same ordered eight word stores at two distinct sites. */
void w28_descriptors(void)
{
    descriptor_pair(UINT32_C(0x3e901b9c), 28u);
    descriptor_pair(UINT32_C(0x3e901ba8), 29u);
    descriptor_pair(UINT32_C(0x3e901bb8), 19u);
    descriptor_pair(UINT32_C(0x3e901bc4), 20u);
}

/* cell is the caller-supplied address, not a location to read a pointer from. */
void w28_pointer(uint32_t cell, uint32_t value)
{
    put32(cell, value);
}

void w28_clear_small(uint32_t gp)
{
    put16(UINT32_C(0x3e901ba4), 0u);
    put16(gp + UINT32_C(0x7d8), 0u);
}

void w28_finish(uint32_t gp, uint32_t value)
{
    put32(UINT32_C(0x3e901bc0), value);
    put16(UINT32_C(0x3e901bb4), 0u);
    put16(gp + UINT32_C(0x7ec), 0u);
}
