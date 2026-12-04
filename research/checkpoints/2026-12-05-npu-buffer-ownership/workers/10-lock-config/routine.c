#include "routine.h"
#include "w19.h"

#if !defined(W19_HOSTED) && (!defined(__riscv_xlen) || __riscv_xlen != 32)
#error "Define W19_HOSTED for hosted tests, or build an RV32 object."
#endif

_Static_assert(sizeof(uint32_t) == 4 && sizeof(int32_t) == 4,
               "65be uses four-byte words");

static uint32_t read_hart_id_4212(void)
{
#ifdef W19_HOSTED
    return w19_call(0x84004212u, 0u, 0u, 0u, 0u, 0u);
#else
    uint32_t hart;
    /* Inline s5's CSR read. The compiler clobber is not an I/O fence. */
    __asm__ volatile ("csrr %0, 0xf14" : "=r" (hart) : : "memory");
    return hart;
#endif
}

int32_t w19_sem_configure_65be(const volatile uint32_t *selector_word)
{
    /* s2 calls the helper before loading the word, even on rejection. */
    const uint32_t hart = read_hart_id_4212();
    const uint32_t selector = *selector_word;
    if (selector > 0x1fu)
        return -1;

    const uint32_t slot = selector << 2;
    const uint32_t command = ((hart & 0xffu) << 8) | 0x40u;
    w19_write(0x1ec03100u | slot, 4u, command);
    const uint32_t status = w19_read(0x1ec03000u | slot, 4u);

    /* RV32 slli by 15 followed by bge against zero tests original bit 16. */
    if ((status & 0x00010000u) == 0u)
        return -8;
    return ((status >> 8) & 0xffu) == hart ? 0 : -8;
}
