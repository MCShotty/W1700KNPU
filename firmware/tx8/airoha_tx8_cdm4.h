/* SPDX-License-Identifier: GPL-2.0-only */
/* W1700K CDM4 ABI v4. Only the spill index lives outside local SRAM.
 * The checked loader initializes the directory, gate, keys, hints and
 * sequence words. Linux resets each counter before publishing its owner.
 */
#ifndef AIROHA_TX8_CDM4_H
#define AIROHA_TX8_CDM4_H

/* One host instance per checked boot, even if no packet was counted. */
#define TX8_DL_CLAIM      0x4754
#define TX8_DL_CONTROL    0x4758
#define TX8_DL_BASE       0x5000
#define TX8_DL_SEQ        0x4e00
#define TX8_DL_COUNTS     0x4800
#define TX8_DL_SLOTS      512
#define TX8_DL_WAYS       4
#define TX8_DL_STRIDE     8
#define TX8_DL_MAGIC      0x31445741
#define TX8_DL_VERSION    4
#define TX8_DL_ON         2
#define TX8_DL_INDEX_FIRST 258
#define TX8_DL_GATE       (TX8_DL_CONTROL + 16)

/* One directory entry per 15-bit FOE number, in the checked firmware
 * reservation. Hart 2 reads the uncached alias only for a spill. The
 * host never publishes a pointer and firmware never writes this area.
 */
#define TX8_DL_HASHES     32768
#define TX8_DL_INDEX      0x84110000
#define TX8_DL_ALIAS      0x44110000
#define TX8_DL_BYTES      (TX8_DL_HASHES * 8)
#define TX8_DL_HINT       0x4780
#define TX8_DL_HINT_WORDS 32
#define TX8_DL_CACHE      0x6480
#define TX8_DL_CACHE_SIZE 16
#define TX8_DL_HOME       0
#define TX8_DL_SECONDARY  11
#define TX8_DL_SPILL      15

#ifndef __ASSEMBLER__
struct tx8_dl_index {
	unsigned int entry, owner;
};

struct tx8_dl_slot {
	unsigned int owner, key;
};

struct tx8_dl_counts {
	unsigned int packets_lo, packets_hi, bytes_lo, bytes_hi;
};

struct tx8_dl_header {
	unsigned int magic, version, base, slots, enabled;
	unsigned int matched, invalid, unmatched, changed, failed;
};

/* Given the quotient, any local bucket and its selector recover
 * every hash bit. The selector is part of the verified key. A stale
 * selector cannot turn a hit for another hash into a valid match.
 */
static inline unsigned int tx8_dl_bucket(unsigned int hash)
{
	/* Spread both nibbles of a cluster. For a fixed quotient,
	 * x ^ (x >> 4) is self-inverse on the seven remaining bits.
	 */
	return ((hash ^ (hash >> 4) ^ (hash >> 7)) & 127) * TX8_DL_WAYS;
}

static inline unsigned int tx8_dl_alternate(unsigned int hash, unsigned int selector)
{
	/* Selectors 1..11 distribute members with different high bytes.
	 * When this choice is pinned and full, 12..14 allow the same
	 * residue to use one more local set before going to DRAM.
	 */
	if (selector > TX8_DL_SECONDARY)
		return ((hash ^ (9 * (selector - TX8_DL_SECONDARY))) & 127) * TX8_DL_WAYS;
	return ((hash ^ (hash >> 8) ^ (13 * selector)) & 127) * TX8_DL_WAYS;
}

static inline unsigned int tx8_dl_key(unsigned int hash, unsigned int route, unsigned int place)
{
	return (place << 8) | (hash >> 7) | ((route >> 16) << 24) | ((route & 0xfff) << 12);
}

/* Index tag includes every hash bit, a live marker and the bounded slot.
 * The second word must match the full local owner, even on a reused slot.
 */
static inline unsigned int tx8_dl_entry(unsigned int hash, unsigned int slot)
{
	return (hash << 16) | 0x8000 | slot;
}

/* Leave the startup records, loader descriptor and poll scratch alone.
 * Slot ranges [0,96), [96,272), [272,512) occupy exactly 8 KiB.
 */
#define TX8_DL_COUNT_OFFSET(i) (TX8_DL_COUNTS + 16 * (i) + \
				((i) >= 96 ? 0x1700 : 0) + ((i) >= 272 ? 0x100 : 0))

_Static_assert(sizeof(struct tx8_dl_slot) == TX8_DL_STRIDE, "CDM4 slot ABI");
_Static_assert(sizeof(struct tx8_dl_counts) == 16, "CDM4 counter ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_slot, key) == 4, "CDM4 key ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, matched) == 20, "CDM4 count ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, unmatched) == 28, "CDM4 miss ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, failed) == 36, "CDM4 failure ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, enabled) == 16, "CDM4 gate ABI");
_Static_assert(TX8_DL_CLAIM >= 0x4754 && TX8_DL_CLAIM + 4 == TX8_DL_CONTROL &&
	       TX8_DL_CONTROL + sizeof(struct tx8_dl_header) <= TX8_DL_HINT,
	       "CDM4 control extent");
_Static_assert(TX8_DL_HINT + TX8_DL_HINT_WORDS * 4 == TX8_DL_COUNTS &&
	       sizeof(struct tx8_dl_index) == 8 && TX8_DL_ALIAS + 0x40000000u == TX8_DL_INDEX &&
	       TX8_DL_INDEX + TX8_DL_BYTES <= 0x84200000, "CDM4 spill extents");
_Static_assert(TX8_DL_CACHE == 0x6400 + 128 &&
	       TX8_DL_CACHE + sizeof(struct tx8_dl_index) * TX8_DL_CACHE_SIZE ==
	       TX8_DL_COUNT_OFFSET(96), "CDM4 spill cache extent");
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
