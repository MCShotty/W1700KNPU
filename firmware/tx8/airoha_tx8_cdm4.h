/* SPDX-License-Identifier: GPL-2.0-only */
/* W1700K CDM4 ABI v2. All addresses are offsets in local SRAM. The
 * checked image initializes the gate, keys and sequence words. Linux
 * initializes each counter before publishing a fresh non-zero owner.
 */
#ifndef AIROHA_TX8_CDM4_H
#define AIROHA_TX8_CDM4_H

#define TX8_DL_CONTROL    0x4780
#define TX8_DL_BASE       0x5000
#define TX8_DL_SEQ        0x4e00
#define TX8_DL_COUNTS     0x4800
#define TX8_DL_SLOTS      512
#define TX8_DL_WAYS       4
#define TX8_DL_STRIDE     8
#define TX8_DL_MAGIC      0x31445741
#define TX8_DL_VERSION    2
#define TX8_DL_ON         2
#define TX8_DL_GATE       (TX8_DL_CONTROL + 16)

#ifndef __ASSEMBLER__
struct tx8_dl_slot {
	unsigned int owner, key;
};

struct tx8_dl_counts {
	unsigned int packets_lo, packets_hi, bytes_lo, bytes_hi;
};

struct tx8_dl_header {
	unsigned int magic, version, base, slots, enabled;
	unsigned int seen, invalid, unmatched, changed, failed;
};

/* The low seven hash bits are recoverable from the set and the tag.
 * Bit 8 of the tag separates an enrolled key from zero and rejects
 * out-of-range 16-bit descriptor IDs. No two valid hashes alias.
 */
static inline unsigned int tx8_dl_bucket(unsigned int hash)
{
	return ((hash ^ (hash >> 7)) & 127) * TX8_DL_WAYS;
}

static inline unsigned int tx8_dl_key(unsigned int hash, unsigned int route)
{
	return ((hash >> 7) ^ 0x100) | ((route >> 16) << 9) | ((route & 0xfff) << 16);
}

/* Leave the startup records, loader descriptor and poll scratch alone.
 * Slot ranges [0,96), [96,272), [272,512) occupy exactly 8 KiB.
 */
#define TX8_DL_COUNT_OFFSET(i) (TX8_DL_COUNTS + 16 * (i) + \
				((i) >= 96 ? 0x1700 : 0) + ((i) >= 272 ? 0x100 : 0))

_Static_assert(sizeof(struct tx8_dl_slot) == TX8_DL_STRIDE, "CDM4 slot ABI");
_Static_assert(sizeof(struct tx8_dl_counts) == 16, "CDM4 counter ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_slot, key) == 4, "CDM4 key ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, seen) == 20, "CDM4 count ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, unmatched) == 28, "CDM4 miss ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, failed) == 36, "CDM4 failure ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, enabled) == 16, "CDM4 gate ABI");
_Static_assert(TX8_DL_CONTROL >= 0x4754 &&
	       TX8_DL_CONTROL + sizeof(struct tx8_dl_header) <= TX8_DL_COUNTS,
	       "CDM4 control extent");
_Static_assert(TX8_DL_BASE + TX8_DL_SLOTS * TX8_DL_STRIDE == 0x6000 &&
	       TX8_DL_SEQ + TX8_DL_SLOTS / TX8_DL_WAYS * 4 == TX8_DL_BASE,
	       "CDM4 key and sequence extents");
_Static_assert(TX8_DL_COUNT_OFFSET(95) + 16 == TX8_DL_SEQ &&
	       TX8_DL_COUNT_OFFSET(96) == 0x6500 &&
	       TX8_DL_COUNT_OFFSET(271) + 16 == 0x7000 &&
	       TX8_DL_COUNT_OFFSET(272) == 0x7100 &&
	       TX8_DL_COUNT_OFFSET(TX8_DL_SLOTS - 1) + 16 == 0x8000,
	       "CDM4 counter extents");
#endif
#endif
