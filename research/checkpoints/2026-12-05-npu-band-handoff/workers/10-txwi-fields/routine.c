#include "routine.h"

/* s2 assembly only: slli/srli/andi and the immediates of the five stores. */
#define TOKEN16_MASK UINT32_C(0xffff)
#define LENGTH12_MASK UINT32_C(0xfff)
#define META11_MASK UINT32_C(0x7ff)
#define META4_MASK UINT32_C(0xf)
#define META7_MASK UINT32_C(0x7f)
#define BIT_MASK UINT32_C(1)
#define W20_FIXED UINT32_C(0x00000180)
#define W24_FIXED UINT32_C(0x00210000)
#define W28_LOW UINT32_C(0x0008)
#define W28_SPECIAL_HIGH UINT32_C(0x0fff)

void w1700k_f1ea_txwi_project(uint32_t a0_word, uint32_t a1_bits,
                             uint32_t a2_bits, uint32_t meta00,
                             uint32_t meta08,
                             struct w1700k_f1ea_txwi_fields *out)
{
    out->a0_word = a0_word;
    out->length12 = a1_bits & LENGTH12_MASK;
    out->token16 = a2_bits & TOKEN16_MASK;
    out->meta00_bits24_14 = (meta00 >> 14) & META11_MASK;
    out->meta00_bits29_26 = (meta00 >> 26) & META4_MASK;
    out->meta08_bits30_24 = (meta08 >> 24) & META7_MASK;
    out->meta08_bit31 = meta08 >> 31;
}

void w1700k_f1ea_txwi_encode(const struct w1700k_f1ea_txwi_fields *fields,
                            struct w1700k_f1ea_txwi_words *out)
{
    uint32_t code28 = fields->meta00_bits24_14 & META11_MASK;

    if (code28 == META11_MASK)
        code28 = W28_SPECIAL_HIGH;

    out->at_20 = W20_FIXED | ((fields->token16 & TOKEN16_MASK) << 16)
                          | ((fields->meta08_bit31 & BIT_MASK) << 2);
    out->at_24 = W24_FIXED | ((fields->meta00_bits29_26 & META4_MASK) << 8)
                          | (fields->meta08_bits30_24 & META7_MASK);
    out->at_28 = (code28 << 16) | W28_LOW;
    out->at_30 = fields->a0_word;
    out->at_34 = fields->length12 & LENGTH12_MASK;
}

bool w1700k_f1ea_txwi_decode(const struct w1700k_f1ea_txwi_words *words,
                            struct w1700k_f1ea_txwi_fields *out)
{
    const uint32_t w20_data = (TOKEN16_MASK << 16) | (BIT_MASK << 2);
    const uint32_t w24_data = (META4_MASK << 8) | META7_MASK;
    uint32_t code28 = words->at_28 >> 16;

    if ((words->at_20 & ~w20_data) != W20_FIXED ||
        (words->at_24 & ~w24_data) != W24_FIXED ||
        (words->at_28 & UINT32_C(0xffff)) != W28_LOW ||
        (words->at_34 & ~LENGTH12_MASK) != 0u)
        return false;

    if (code28 == W28_SPECIAL_HIGH)
        code28 = META11_MASK;
    else if (code28 >= META11_MASK)
        return false;

    out->a0_word = words->at_30;
    out->length12 = words->at_34;
    out->token16 = words->at_20 >> 16;
    out->meta00_bits24_14 = code28;
    out->meta00_bits29_26 = (words->at_24 >> 8) & META4_MASK;
    out->meta08_bits30_24 = words->at_24 & META7_MASK;
    out->meta08_bit31 = (words->at_20 >> 2) & BIT_MASK;
    return true;
}

uint32_t w1700k_f1ea_txwi_band(uint32_t meta00)
{
    return (meta00 >> 25) & BIT_MASK;
}

uint32_t w1700k_f1ea_txwi_next_cursor(uint32_t meta00, uint32_t cursor)
{
    const uint32_t mask = w1700k_f1ea_txwi_band(meta00) != 0u
                        ? UINT32_C(0x3ff) : UINT32_C(0x1ff);
    return (cursor + 1u) & mask;
}
