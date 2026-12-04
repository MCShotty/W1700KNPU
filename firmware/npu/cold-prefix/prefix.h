#ifndef W17_PREFIX_H
#define W17_PREFIX_H

/* Address of the native pointer word, not its contents. Also used by enter.S. */
#define W17_RING_PTR_WORD 0x3e9030fc

#ifndef __ASSEMBLER__
#include <stdint.h>

uint32_t w17_setup_prefix(void);

uint32_t w17_first(void);
uint32_t w17_second(void);
uint32_t w17_lookup(uint32_t base, uint32_t one, uint32_t selector);
uint32_t w17_primary_init(void);
uint32_t w17_aux_init(void);
uint32_t w17_rx_init(void);
void w17_diag(uint32_t fmt, uint32_t function, uint32_t zero);

#ifdef W17_HOSTED
uint32_t w17_read32(uint32_t address);
void w17_write32(uint32_t address, uint32_t value);
#else
static inline uint32_t w17_read32(uint32_t address)
{
    return *(volatile uint32_t *)(uintptr_t)address;
}

static inline void w17_write32(uint32_t address, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)address = value;
}
#endif

#endif /* !__ASSEMBLER__ */
#endif /* W17_PREFIX_H */
