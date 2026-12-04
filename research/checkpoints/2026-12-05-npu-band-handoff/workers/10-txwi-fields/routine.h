#ifndef W1700K_F1EA_TXWI_CODEC_H
#define W1700K_F1EA_TXWI_CODEC_H

#include <stdbool.h>
#include <stdint.h>

/* Normalized fields. Names involving metadata give source bit numbers. */
struct w1700k_f1ea_txwi_fields {
    uint32_t a0_word;
    uint32_t length12;
    uint32_t token16;           /* Saved a2 bits, not a Linux token ID. */
    uint32_t meta00_bits24_14;
    uint32_t meta00_bits29_26;
    uint32_t meta08_bits30_24;
    uint32_t meta08_bit31;
};

/* Field names denote hex byte offsets. This is NOT a TXWI memory overlay. */
struct w1700k_f1ea_txwi_words {
    uint32_t at_20;
    uint32_t at_24;
    uint32_t at_28;
    uint32_t at_30;
    uint32_t at_34;
};

/* Pointer arguments designate valid, non-overlapping local C objects.
 * meta00/meta08 are numeric inputs from a3+0x00/a3+0x08, not addresses. */
void w1700k_f1ea_txwi_project(uint32_t a0_word, uint32_t a1_bits,
                             uint32_t a2_bits, uint32_t meta00,
                             uint32_t meta08,
                             struct w1700k_f1ea_txwi_fields *out);

/* Mask fields to their source widths before encoding. */
void w1700k_f1ea_txwi_encode(const struct w1700k_f1ea_txwi_fields *fields,
                            struct w1700k_f1ea_txwi_words *out);

/* Invert canonical images only; on false leave *out unchanged. */
bool w1700k_f1ea_txwi_decode(const struct w1700k_f1ea_txwi_words *words,
                            struct w1700k_f1ea_txwi_fields *out);

/* Sideband only, not inferable from the five encoded words. */
uint32_t w1700k_f1ea_txwi_band(uint32_t meta00);

/* Pure successor: cursor must be in 0..511 (band 0) or 0..1023 (band 1).
 * This does not test availability or advance a live cursor. */
uint32_t w1700k_f1ea_txwi_next_cursor(uint32_t meta00, uint32_t cursor);

#endif
