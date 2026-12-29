/* SPDX-License-Identifier: GPL-2.0-only */
/* Count decoded RV32IMAC instructions in entered translation blocks.
 * No guest writes or changed control flow. Not a hardware cycle counter. */
#include <stdint.h>
#include <stdlib.h>
#include <unicorn/unicorn.h>

#define BASE 0x84000000u
#define LIMIT 0x200000u
struct slot { uint16_t size, instructions; };
struct meter {
    uc_hook hook;
    uint64_t total;
    unsigned bad;
    struct slot cache[LIMIT / 2];
};

static void enter(uc_engine *uc, uint64_t pc, uint32_t bytes, void *opaque)
{
    struct meter *m = opaque;
    if (pc < BASE || pc >= BASE + LIMIT || (pc & 1u) || !bytes ||
        bytes > 4096 || (bytes & 1u) || pc + bytes > BASE + LIMIT)
        goto invalid;
    struct slot *entry = &m->cache[(pc - BASE) / 2];
    if (entry->size != bytes) {
        unsigned char code[4096];
        uint32_t offset = 0, count = 0;
        if (uc_mem_read(uc, pc, code, bytes))
            goto invalid;
        while (offset < bytes) {
            offset += (code[offset] & 3u) == 3 ? 4 : 2;
            ++count;
        }
        if (offset != bytes)
            goto invalid;
        entry->size = bytes;
        entry->instructions = count;
    }
    m->total += entry->instructions;
    return;
invalid:
    m->bad = 1;
    uc_emu_stop(uc);
}

void *meter_start(uc_engine *uc)
{
    struct meter *m = calloc(1, sizeof(*m));
    if (m && uc_hook_add(uc, &m->hook, UC_HOOK_BLOCK, enter, m, 1, 0)) {
        free(m);
        return NULL;
    }
    return m;
}

uint64_t meter_read(const struct meter *m)
{
    return m->bad ? UINT64_MAX : m->total;
}

int meter_stop(uc_engine *uc, struct meter *m)
{
    if (uc_hook_del(uc, m->hook))
        return -1;
    free(m);
    return 0;
}
