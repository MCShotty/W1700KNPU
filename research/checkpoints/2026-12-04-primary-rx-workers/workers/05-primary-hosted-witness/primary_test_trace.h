#ifndef PRIMARY_TEST_TRACE_H
#define PRIMARY_TEST_TRACE_H

#include <stddef.h>
#include <stdint.h>

#define PT_PUBLISH_PC UINT32_C(0x8400f8be)
#define PT_FREE_PC    UINT32_C(0x84004d0e)
#define PT_DEFER_SITE UINT32_C(0x8400a5b6) /* source-side marker, not a code fetch */

/* Test-only transcript. Widths are in bytes; helper events have width zero. */
struct pt_event {
    char kind;                 /* R, W, P (publish), F (free), D (defer), E (end) */
    unsigned bytes;
    uint32_t address, value;   /* value: read/write word, publish reply, or free ID */
    uint32_t args[9];           /* publish only, in ABI argument order */
    unsigned park;             /* matched P suspends instead of returning */
    unsigned patch_bytes;      /* optional fixture change after a matched event */
    uint32_t patch_address, patch_value;
};

enum pt_status {
    PT_RETURNED, PT_PARKED, PT_EXTRA, PT_MISSING, PT_SHAPE, PT_VALUE, PT_UNMAPPED
};

struct pt_report {
    const char *label;
    uint32_t lane;
    enum pt_status status;
    size_t at, seen, length;
    struct pt_event expected, actual;
};

void pt_begin(const char *label, uint32_t lane);
/* Replace only the script and label; keep the lane, maps, and backing bytes. */
void pt_rearm(const char *label);
void pt_map(uint32_t base, uint8_t *data, size_t length);
/* Fixture initialization/inspection, not events visible to the candidate. */
void pt_put(unsigned bytes, uint32_t address, uint32_t word);
void pt_eq(unsigned bytes, uint32_t address, uint32_t want, const char *what);
void pt_add(struct pt_event event);
void pt_after(unsigned bytes, uint32_t address, uint32_t word);
struct pt_report pt_run(void (*entry)(uint32_t));
void pt_show(const struct pt_report *report);
void pt_require(int condition, const char *message);

#endif
