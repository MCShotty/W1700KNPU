/* Clean-room freestanding RV32 C11 Wave 1 hardware primitives (W36):
 *  - Core & CSR helpers: 0x84004212, 0x84004218, 0x8400678e
 *  - NPU HW spinlock unit (0x1ec03000..0x1ec033ff): 0x840064b4, 0x8400651c,
 *    0x8400655c, 0x8400666a, 0x840066b6, 0x840067b8, 0x84006854
 *  - Host WLAN ring base wait & mapping (0x1ec0d0a0..0x1ec0d190): 0x8400f832
 *  - Host<->NPU mailbox bitmap diagnostic command: 0x8400deb0
 */
#include "primitives.h"

#define W36_CORE_SLOT_MMIO_BASE 0x1ec02008u
#define W36_SPIN_STATUS_BASE    0x1ec03000u
#define W36_SPIN_ACQ_EX_BASE    0x1ec03080u
#define W36_SPIN_ACQ_TAG_BASE   0x1ec03100u
#define W36_SPIN_ACQ_STD_BASE   0x1ec03180u
#define W36_SPIN_RELEASE_BASE   0x1ec03200u
#define W36_SPIN_HART_EN_BASE   0x1ec03380u

#define W36_RING_TX0_BASE_REG   0x1ec0d0a0u
#define W36_RING_TX0_DESC_REG   0x1ec0d0a4u
#define W36_RING_TX1_BASE_REG   0x1ec0d0b0u
#define W36_RING_TX1_DESC_REG   0x1ec0d0b4u
#define W36_RING_RX0_BASE_REG   0x1ec0d180u
#define W36_RING_RX1_BASE_REG   0x1ec0d190u

#define W36_SRAM_RX1_MAP        0x3e90470cu
#define W36_SRAM_RX0_MAP        0x3e904710u
#define W36_SRAM_TX1_MAP        0x3e904714u
#define W36_SRAM_TX0_MAP        0x3e904718u
#define W36_SRAM_TX1_RAW_DESC   0x3e904724u
#define W36_SRAM_TX0_RAW_DESC   0x3e904728u
#define W36_SRAM_RING_INIT_DONE 0x3e90472cu
#define W36_SRAM_MBOX_BITMAP    0x3e902ac0u

#define W36_RODATA_FUNC_DEB0    0x8401c1ecu
#define W36_RODATA_FMT_BOUNDS   0x8401cb38u
#define W36_RODATA_FMT_SET      0x8401cb5cu
#define W36_RODATA_FMT_CLR      0x8401cb80u
#define W36_RODATA_FMT_READ     0x8401cba8u
#define W36_RODATA_FMT_ZERO     0x8401cbbcu
#define W36_RODATA_FMT_BADCMD   0x8401cbd4u

#ifdef W36_HOSTED
static inline uint32_t csrr_mhartid(void) { return w36_hosted_csrr_mhartid(); }
static inline uint32_t rd32(uint32_t a) { return w36_hosted_read32(a); }
static inline void wr32(uint32_t a, uint32_t v) { w36_hosted_write32(a, v); }
static inline void wr8(uint32_t a, uint8_t v) { w36_hosted_write8(a, v); }
static inline uint32_t lock_id(const volatile struct w36_hw_spinlock *l) { return l->id; }
static inline uint32_t lock_mode(const volatile struct w36_hw_spinlock *l) { return l->mode; }
#else
extern int32_t w36_printf_48f4(uint32_t fmt, ...);

static inline uint32_t csrr_mhartid(void)
{
    uint32_t v;
    __asm__ volatile ("csrr %0, mhartid" : "=r"(v));
    return v;
}

static inline uint32_t rd32(uint32_t a)
{
    return *(volatile uint32_t *)(uintptr_t)a;
}

static inline void wr32(uint32_t a, uint32_t v)
{
    *(volatile uint32_t *)(uintptr_t)a = v;
}

static inline void wr8(uint32_t a, uint8_t v)
{
    *(volatile uint8_t *)(uintptr_t)a = v;
}

static inline uint32_t lock_id(const volatile struct w36_hw_spinlock *l)
{
    return l->id;
}

static inline uint32_t lock_mode(const volatile struct w36_hw_spinlock *l)
{
    return l->mode;
}
#endif

static inline uint32_t ring_alias(uint32_t phys)
{
    return (phys & 0x3fffffffu) | 0x40000000u;
}

__attribute__((noinline))
uint32_t w36_read_mhartid(void)
{
    return csrr_mhartid();
}

uint32_t w36_hart_ascii_char(void)
{
    uint32_t hart = csrr_mhartid();
    if (hart > 7u)
        return 0x58u;
    return (hart + 0x30u) & 0xffu;
}

uint32_t w36_core_slot_word2(void)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t v = rd32(W36_CORE_SLOT_MMIO_BASE | (hart << 8));
    uint32_t entry_addr = ((0x03e90780u + (v >> 8)) << 4) + 8u;
    return rd32(entry_addr);
}

int32_t w36_hw_spinlock_acquire_64b4(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;
    uint32_t req = ((hart << 8) & 0xffffu) | 0x40u;

    wr32(W36_SPIN_ACQ_STD_BASE | slot, req);
    uint32_t status = rd32(W36_SPIN_STATUS_BASE | bank | slot);
    if ((status & 0x10000u) == 0u)
        return -1;
    return (((status >> 8) & 0xffu) == hart) ? 0 : -1;
}

int32_t w36_hw_spinlock_release_651c(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;

    wr32(W36_SPIN_RELEASE_BASE | bank | slot, (hart << 8) & 0xffffu);
    return 0;
}

int32_t w36_hw_spinlock_try_slot_655c(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t v = rd32(W36_CORE_SLOT_MMIO_BASE);
    uint32_t idx = v >> 8;
    uint32_t entry_addr = ((0x03e90780u + idx) << 4) + 8u;
    uint32_t id = lock_id(lock);
    uint32_t word2 = rd32(entry_addr);
    uint32_t tag = idx + 8u;

    if (id > 0x1fu)
        return -1;

    uint32_t slot = id << 2;
    uint32_t req = ((tag << 8) & 0xffffu) | (word2 & 0xffu);
    wr32(W36_SPIN_ACQ_TAG_BASE | slot, req);
    uint32_t status = rd32(W36_SPIN_STATUS_BASE | slot);
    if ((status & 0x10000u) == 0u)
        return -8;
    return (((status >> 8) & 0xffu) == tag) ? 0 : -8;
}

int32_t w36_hw_spinlock_hart_enable_666a(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t raw_hart = csrr_mhartid();
    uint32_t hart = w36_read_mhartid();
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;
    uint32_t mask = (1u << (raw_hart & 31u)) & 0xffu;

    wr32(W36_SPIN_HART_EN_BASE | bank | slot, 0x10000u | mask);
    return 0;
}

int32_t w36_hw_spinlock_hart_all_66b6(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;

    wr32(W36_SPIN_HART_EN_BASE | bank | slot, 0x100ffu);
    return 0;
}

int32_t w36_hw_spinlock_lock_ex_67b8(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t mode = lock_mode(lock);
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;
    uint32_t owner_bits = (hart << 8) & 0xffffu;

    if (mode == 0u)
        wr32(W36_SPIN_ACQ_STD_BASE | slot, owner_bits | 0x40u);
    else
        wr32(W36_SPIN_ACQ_EX_BASE | slot, owner_bits | 0x10040u);

    uint32_t status = rd32(W36_SPIN_STATUS_BASE | bank | slot);
    if ((status & 0x10000u) == 0u)
        return -1;
    return (((status >> 8) & 0xffu) == hart) ? 0 : -1;
}

int32_t w36_hw_spinlock_unlock_ex_6854(const volatile struct w36_hw_spinlock *lock)
{
    uint32_t hart = w36_read_mhartid();
    uint32_t id = lock_id(lock);
    uint32_t slot = (id << 2) & 0x7cu;
    uint32_t bank = (hart << 10) & 0x0c00u;

    wr32(W36_SPIN_RELEASE_BASE | bank | slot, (hart << 8) & 0xffffu);
    return 0;
}

static int32_t call_printf2(uint32_t fmt, uint32_t a1)
{
#ifdef W36_HOSTED
    return w36_hosted_printf_48f4(fmt, a1, 0u, 0u, 2u);
#else
    return w36_printf_48f4(fmt, a1);
#endif
}

static int32_t call_printf3(uint32_t fmt, uint32_t a1, uint32_t a2)
{
#ifdef W36_HOSTED
    return w36_hosted_printf_48f4(fmt, a1, a2, 0u, 3u);
#else
    return w36_printf_48f4(fmt, a1, a2);
#endif
}

static int32_t call_printf4(uint32_t fmt, uint32_t a1, uint32_t a2, uint32_t a3)
{
#ifdef W36_HOSTED
    return w36_hosted_printf_48f4(fmt, a1, a2, a3, 4u);
#else
    return w36_printf_48f4(fmt, a1, a2, a3);
#endif
}

int32_t w36_mbox_bit_cmd_deb0(uint32_t cmd, uint32_t packed_arg)
{
    uint32_t idx = packed_arg & 0x7ffu;
    uint32_t bit = (packed_arg >> 11) & 0xfu;

    if (idx > 0x402u || bit > 8u)
        return call_printf4(W36_RODATA_FMT_BOUNDS, W36_RODATA_FUNC_DEB0, idx, bit);

    if (cmd == 1u) {
        uint32_t base = rd32(W36_SRAM_MBOX_BITMAP);
        uint32_t addr = base + (idx << 2);
        uint32_t cur = rd32(addr);
        wr32(addr, cur & ~(1u << bit));
        uint32_t after = rd32(addr);
        return call_printf4(W36_RODATA_FMT_CLR, idx, after, bit);
    }
    if (cmd == 0u) {
        uint32_t base = rd32(W36_SRAM_MBOX_BITMAP);
        uint32_t addr = base + (idx << 2);
        uint32_t cur = rd32(addr);
        wr32(addr, cur | (1u << bit));
        uint32_t after = rd32(addr);
        return call_printf4(W36_RODATA_FMT_SET, idx, after, bit);
    }
    if (cmd == 2u) {
        uint32_t base = rd32(W36_SRAM_MBOX_BITMAP);
        uint32_t val = rd32(base + (idx << 2));
        return call_printf3(W36_RODATA_FMT_READ, idx, val);
    }
    if (cmd == 3u) {
        uint32_t base = rd32(W36_SRAM_MBOX_BITMAP);
        for (uint32_t off = 0u; off != 0x1008u; off += 4u)
            wr32(base + off, 0u);
        return call_printf2(W36_RODATA_FMT_ZERO, base);
    }
    return call_printf4(W36_RODATA_FMT_BADCMD, W36_RODATA_FUNC_DEB0, cmd, packed_arg);
}

int32_t w36_host_ring_bases_wait_f832(void)
{
    while (rd32(W36_RING_TX1_BASE_REG) == 0u) {
    }
    uint32_t tx0 = rd32(W36_RING_TX0_BASE_REG);
    uint32_t tx1 = rd32(W36_RING_TX1_BASE_REG);
    wr32(W36_SRAM_TX1_MAP, ring_alias(tx1));
    uint32_t tx0_desc = rd32(W36_RING_TX0_DESC_REG);
    wr32(W36_SRAM_TX0_MAP, ring_alias(tx0));
    wr32(W36_SRAM_TX0_RAW_DESC, tx0_desc);
    uint32_t tx1_desc = rd32(W36_RING_TX1_DESC_REG);
    wr32(W36_SRAM_TX1_RAW_DESC, tx1_desc);

    while (rd32(W36_RING_RX1_BASE_REG) == 0u) {
    }
    uint32_t rx0 = rd32(W36_RING_RX0_BASE_REG);
    wr32(W36_SRAM_RX0_MAP, ring_alias(rx0));
    uint32_t rx1 = rd32(W36_RING_RX1_BASE_REG);
    wr8(W36_SRAM_RING_INIT_DONE, 1u);
    wr32(W36_SRAM_RX1_MAP, ring_alias(rx1));
    return 0;
}
