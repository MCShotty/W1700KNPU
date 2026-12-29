/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Shared RV32 and Linux ABI, relative to local NPU SRAM. All fields
 * are little-endian 32-bit words. Neither side follows a supplied pointer.
 * Native zeroing ends at 0x4754. Checked startup state starts at 0x6000.
 */
#ifndef AIROHA_TX8_CDM4_H
#define AIROHA_TX8_CDM4_H

#define TX8_DL_BASE       0x4800
#define TX8_DL_CONTROL    0x5c00
#define TX8_DL_SLOTS      128
#define TX8_DL_WAYS       4
#define TX8_DL_STRIDE     40
#define TX8_DL_MAGIC      0x31445741
#define TX8_DL_VERSION    1
#define TX8_DL_ON         0x43444d34
#define TX8_DL_GATE       (TX8_DL_CONTROL + 16)

#ifndef __ASSEMBLER__
struct tx8_dl_slot {
	/* Linux publishes owner last. A zero owner disables the slot. */
	unsigned int owner, hash, route;
	/* Hart 2 owns the remaining words. An odd sequence is in flight. */
	unsigned int seq, stamp;
	unsigned int packets_lo, packets_hi, bytes_lo, bytes_hi;
	unsigned int last_info;
};

struct tx8_dl_header {
	/* Immutable in the checked image, followed by a Linux enable word. */
	unsigned int magic, version, base, slots, enabled;
	/* Wrapping diagnostic event counts, written by hart 2 only. */
	unsigned int seen, invalid, unmatched, changed, failed;
};

static inline unsigned int tx8_dl_bucket(unsigned int hash)
{
	return ((hash ^ (hash >> 5) ^ (hash >> 10)) &
		(TX8_DL_SLOTS / TX8_DL_WAYS - 1)) * TX8_DL_WAYS;
}

_Static_assert(sizeof(struct tx8_dl_slot) == TX8_DL_STRIDE, "CDM4 slot ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_slot, hash) == 4, "CDM4 key ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, seen) == 20, "CDM4 count ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, unmatched) == 28, "CDM4 miss ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, failed) == 36, "CDM4 failure ABI");
_Static_assert(__builtin_offsetof(struct tx8_dl_header, enabled) == 16, "CDM4 gate ABI");
_Static_assert(TX8_DL_BASE + TX8_DL_SLOTS * sizeof(struct tx8_dl_slot) == TX8_DL_CONTROL,
	       "CDM4 table extent");
_Static_assert(TX8_DL_CONTROL + sizeof(struct tx8_dl_header) <= 0x6000, "CDM4 control extent");
#endif
#endif
