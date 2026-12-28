/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef W1700K_PPE_COMMAND_H
#define W1700K_PPE_COMMAND_H

#include "bootstrap.h"

#define NPU_PPE_FLAGS ((5u << 11) | 1u)
#define NPU_PPE_INIT 1u
#define NPU_PPE_DEINIT 2u

/* Linux ppe_mbox_data for this board. SRAM programming is on the CPU,
 * and NET_AIROHA_FLOW_STATS is off. Never forward a host DMA pointer. */
struct npu_ppe_command {
    uint32_t type, selector, options[2], ppe_type, wan_mode, wan_sel;
};

static inline int npu_ppe_transport(const struct npu_bootstrap *boot,
                                   uint32_t address, uint32_t bytes, uint32_t flags)
{
    const struct npu_bootstrap_range *r = &boot->plan.region[NPU_BOOT_REQUEST];

    return boot->magic == NPU_BOOTSTRAP_MAGIC && !boot->failed && !boot->inflight &&
           flags == NPU_PPE_FLAGS && bytes == sizeof(struct npu_ppe_command) &&
           r->bytes == 256 && address == r->base && !(address & 3u) &&
           address >= 0x80000000u && address <= 0xc0000000u - 256;
}

static inline int npu_ppe_valid(const struct npu_ppe_command *p)
{
    if (p->type != 1 || p->options[0] || p->options[1] || p->wan_sel)
        return 0;
    if (p->selector == NPU_PPE_INIT)
        return p->ppe_type == 3 && p->wan_mode == 1;
    return p->selector == NPU_PPE_DEINIT && !p->ppe_type && !p->wan_mode;
}

uint32_t npu_ppe_dispatch(uint32_t address, uint32_t bytes);

#endif
