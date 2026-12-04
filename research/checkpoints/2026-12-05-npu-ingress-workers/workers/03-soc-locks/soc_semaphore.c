#include "soc_semaphore.h"
#include "w19.h"

#if !defined(W19_HOSTED) && (!defined(__riscv_xlen) || __riscv_xlen != 32)
#error "Use W19_HOSTED for hosted tests, or compile an RV32 object."
#endif

static uint32_t read_hart_id(void)
{
#ifdef W19_HOSTED
    return w19_call(0x84004212u, 0u, 0u, 0u, 0u, 0u);
#else
    uint32_t hart;
    /* s4: mhartid. Clobber only at the compiler level to keep the load after it. */
    __asm__ volatile ("csrr %0, 0xf14" : "=r" (hart) : : "memory");
    return hart;
#endif
}

static uint32_t slot_offset(const volatile uint32_t *lock_word)
{
    return (*lock_word & 0x1fu) << 2;
}

int32_t w19_sem_try_acquire_64b4(const volatile uint32_t *lock_word)
{
    const uint32_t hart = read_hart_id();
    const uint32_t slot = slot_offset(lock_word);
    const uint32_t bank = (hart & 3u) << 10;
    const uint32_t owner = (hart & 0xffu) << 8;

    w19_write(0x1ec03180u | slot, 4u, owner | 0x40u);
    const uint32_t status = w19_read(0x1ec03000u | bank | slot, 4u);
    /* s2 shifts bit 16 into the sign position. No polling branch follows. */
    if ((status & 0x00010000u) == 0u)
        return -1;
    return ((status >> 8) & 0xffu) == hart ? 0 : -1;
}

uint32_t w19_sem_release_651c(const volatile uint32_t *lock_word)
{
    const uint32_t hart = read_hart_id();
    const uint32_t slot = slot_offset(lock_word);
    const uint32_t bank = (hart & 3u) << 10;
    const uint32_t owner = (hart & 0xffu) << 8;

    w19_write(0x1ec03200u | bank | slot, 4u, owner);
    return 0u;
}
