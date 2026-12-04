#include "leaf_io.h"

uint32_t w18_aux_init(void)
{
    const uint32_t base = w18_lookup_id(0x181u);
    const uint32_t descriptor_word = 0x7f4087ffu;

    w18_write32(0x1fb50800u, base & 0x1fffffffu);
    w18_write32(0x1fb50804u, 0x800u);
    w18_write32(0x3e901f34u, descriptor_word);
    w18_write32(0x3e901f1cu, base);

    /* The flag byte is sampled before the word store (8400985e..84009874). */
    for (uint32_t i = 0, slot = base; i < 0x800u; ++i, slot += 0x20u) {
        const uint8_t flags = w18_read8(slot + 7u);
        w18_write32(slot + 0x14u, descriptor_word);
        w18_write8(slot + 7u, (uint8_t)((flags & 0x3fu) | 0x80u));
    }

    w18_write32(0x1fb50808u, 0u);
    w18_write32(0x3e9046c8u, 0x7ffu);
    w18_write32(0x1fb50a2cu, 0x01010101u);
    w18_write32(0x1fb50a28u, 1u);

    /* Each write depends on a fresh device read. */
    const uint32_t control = 0x1fb50a04u;
    uint32_t value = w18_read32(control);
    w18_write32(control, value | 0x01u);
    value = w18_read32(control);
    w18_write32(control, value | 0x40u);
    value = w18_read32(control);
    w18_write32(control, value | 0x30u);

    w18_register_irq(0x5fu, 0x84008f6eu, 1u);
    w18_write32(0x1fb52230u, 3u);
    w18_write32(0x1fb521f0u, 0x80048004u);

    const uint32_t final_control = 0x1fb50fe8u;
    value = w18_read32(final_control);
    w18_write32(final_control, (value & 0xfff300ffu) | 0x00190100u);
    return 0u;
}
