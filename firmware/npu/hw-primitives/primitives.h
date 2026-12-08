#ifndef W1700K_HW_PRIMITIVES_H
#define W1700K_HW_PRIMITIVES_H

#include <stdint.h>

struct w36_hw_spinlock {
    uint32_t id;
    uint32_t mode;
};

uint32_t w36_read_mhartid(void);
uint32_t w36_hart_ascii_char(void);
uint32_t w36_core_slot_word2(void);

int32_t w36_hw_spinlock_acquire_64b4(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_release_651c(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_try_slot_655c(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_hart_enable_666a(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_hart_all_66b6(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_lock_ex_67b8(const volatile struct w36_hw_spinlock *lock);
int32_t w36_hw_spinlock_unlock_ex_6854(const volatile struct w36_hw_spinlock *lock);

int32_t w36_mbox_bit_cmd_deb0(uint32_t cmd, uint32_t packed_arg);
int32_t w36_host_ring_bases_wait_f832(void);

#ifdef W36_HOSTED
uint32_t w36_hosted_csrr_mhartid(void);
uint32_t w36_hosted_read32(uint32_t addr);
void w36_hosted_write32(uint32_t addr, uint32_t val);
void w36_hosted_write8(uint32_t addr, uint8_t val);
int32_t w36_hosted_printf_48f4(uint32_t fmt, uint32_t a1, uint32_t a2, uint32_t a3, unsigned nargs);
#endif

#endif
