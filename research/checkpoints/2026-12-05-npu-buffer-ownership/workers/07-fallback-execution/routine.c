/* Reference adapted from s4. Keep its I/O order and unsigned RV32 words.
 * Hosted callers supply the memory and helper effects; no guest dereferences. */
#include "routine.h"
#if defined(W19_HOSTED) && !defined(W22_PROVIDED_W19)
#include "catalog_host_w19.h"
#else
#include "w19.h"
#endif

#define LOCK_WORD       0x3e901bccu
#define RESTORE_COUNT   0x3e901bd4u
#define ATTEMPTS        0x3e901bdcu
#define CURSOR          0x3e901be0u
#define CACHE           0x3e901be4u
#define FIRST_TABLE_PTR 0x8401b1f0u
#define ENTRY_BYTES     8u
#define END_TYPE        0xffffu

#define SRAM_BASE       0x3e800000u
#define SRAM_BYTES      0x00078000u
#define RAW_REFUSAL     0x3e878000u
#define LAST_START      0x3e877ffeu
#define QUOTA_COUNT     100u

#define ACQUIRE         0x840064b4u
#define RELEASE         0x8400651cu
#define DIAGNOSTIC      0x840048f4u
#define FORMAT_HIT      0x8401b2f8u
#define FORMAT_START    0x8401b32cu
#define FORMAT_QUOTA    0x8401b2acu

static void sync_call(uint32_t target)
{
    (void)w19_call(target, 1u, LOCK_WORD, 0u, 0u, 0u);
}

static void start_log(uint32_t kind, uint32_t cursor, uint32_t count, uint32_t start)
{
#ifdef W19_HOSTED
    (void)catalog_host_call5(DIAGNOSTIC, FORMAT_START, kind, cursor, count, start);
#else
    typedef uint32_t (*call5)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
    (void)((call5)(uintptr_t)DIAGNOSTIC)(FORMAT_START, kind, cursor, count, start);
#endif
}

uint32_t fallback_4ff8_model(uint32_t kind, uint32_t selector)
{
    sync_call(ACQUIRE);
    const uint32_t cursor = w19_read(CURSOR, 4u);
    const uint32_t count = w19_read(RESTORE_COUNT, 4u);
    if (cursor >= SRAM_BYTES && count >= QUOTA_COUNT) {
        sync_call(RELEASE);
        (void)w19_call(DIAGNOSTIC, 4u, FORMAT_QUOTA, kind, cursor, count);
        return RAW_REFUSAL;
    }

    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t slot = CACHE + i * ENTRY_BYTES;
        if (w19_read(slot, 2u) == kind) {
            const uint32_t found = w19_read(slot + 4u, 4u);
            (void)w19_call(DIAGNOSTIC, 3u, FORMAT_HIT, kind, found, 0u);
            sync_call(RELEASE);
            return found;
        }
    }

    const uint32_t attempts = w19_read(ATTEMPTS, 4u);
    uint32_t row = w19_read(FIRST_TABLE_PTR + selector * ENTRY_BYTES, 4u);
    uint32_t key = w19_read(row, 2u);
    w19_write(ATTEMPTS, 4u, attempts + 1u);
    while (key != END_TYPE && key != kind) {
        row += ENTRY_BYTES;
        key = w19_read(row, 2u);
    }

    uint32_t start = 0u;
    uint32_t next_cursor = 0u;
    if (key != END_TYPE) {
        const uint32_t size = w19_read(row + 4u, 4u);
        start = SRAM_BASE + cursor;
        if (cursor != 0u) {
            const uint32_t tag = w19_read(row + 2u, 1u);
            const uint32_t mask = tag == 1u ? 15u : (tag == 0u ? 31u : 0u);
            start = SRAM_BASE + ((cursor + mask) & ~mask);
            if (start > LAST_START) {
                start_log(kind, cursor, count, start);
                sync_call(RELEASE);
                return RAW_REFUSAL;
            }
        }
        next_cursor = (start - SRAM_BASE) + size;
    }

    /* Even a ROM miss commits a record. The two padding bytes are untouched. */
    const uint32_t slot = CACHE + count * ENTRY_BYTES;
    w19_write(slot, 2u, (uint16_t)kind);
    w19_write(slot + 4u, 4u, start);
    w19_write(CURSOR, 4u, next_cursor);
    w19_write(RESTORE_COUNT, 4u, count + 1u);
    sync_call(RELEASE);
    return start;
}
