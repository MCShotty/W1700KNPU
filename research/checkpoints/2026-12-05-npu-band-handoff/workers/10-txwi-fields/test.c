#include "routine.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(c) do {                                                   \
    if (!(c)) {                                                         \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c);         \
        exit(EXIT_FAILURE);                                             \
    }                                                                   \
} while (0)

typedef struct w1700k_f1ea_txwi_fields TxFields;
typedef struct w1700k_f1ea_txwi_words TxWords;

struct vector {
    uint32_t a0, a1, a2, meta00, meta08;
    TxFields fields;
    TxWords words;
};

static void expect_fields(const TxFields *got, const TxFields *want)
{
    CHECK(got->a0_word == want->a0_word);
    CHECK(got->length12 == want->length12);
    CHECK(got->token16 == want->token16);
    CHECK(got->meta00_bits24_14 == want->meta00_bits24_14);
    CHECK(got->meta00_bits29_26 == want->meta00_bits29_26);
    CHECK(got->meta08_bits30_24 == want->meta08_bits30_24);
    CHECK(got->meta08_bit31 == want->meta08_bit31);
}

static void expect_words(const TxWords *got, const TxWords *want)
{
    CHECK(got->at_20 == want->at_20);
    CHECK(got->at_24 == want->at_24);
    CHECK(got->at_28 == want->at_28);
    CHECK(got->at_30 == want->at_30);
    CHECK(got->at_34 == want->at_34);
}

static void check_vector(const struct vector *v)
{
    TxFields projected, decoded;
    TxWords encoded;

    w1700k_f1ea_txwi_project(v->a0, v->a1, v->a2, v->meta00, v->meta08,
                             &projected);
    expect_fields(&projected, &v->fields);
    w1700k_f1ea_txwi_encode(&projected, &encoded);
    expect_words(&encoded, &v->words);

    /* Decode independent golden words, not just the encoder's result. */
    CHECK(w1700k_f1ea_txwi_decode(&v->words, &decoded));
    expect_fields(&decoded, &v->fields);
    w1700k_f1ea_txwi_encode(&decoded, &encoded);
    expect_words(&encoded, &v->words);
}

static void test_ordinary_boundaries(void)
{
    /* Zero, first nonzero, both sides of the width midpoints,
     * then the two biggest ordinary values of each multi-bit field. */
    static const struct vector cases[] = {
        {0u, 0u, 0u, 0u, 0u,
         {0u, 0u, 0u, 0u, 0u, 0u, 0u},
         {0x00000180u, 0x00210000u, 0x00000008u, 0u, 0u}},
        {1u, 1u, 1u, 0x04004000u, 0x81000000u,
         {1u, 1u, 1u, 1u, 1u, 1u, 1u},
         {0x00010184u, 0x00210101u, 0x00010008u, 1u, 1u}},
        {0x7fffffffu, 0x7ffu, 0x7fffu, 0x1cffc000u, 0x3f000000u,
         {0x7fffffffu, 0x7ffu, 0x7fffu, 0x3ffu, 7u, 0x3fu, 0u},
         {0x7fff0180u, 0x0021073fu, 0x03ff0008u, 0x7fffffffu, 0x7ffu}},
        {0x80000000u, 0x800u, 0xffff8000u, 0x21000000u, 0xc0000000u,
         {0x80000000u, 0x800u, 0x8000u, 0x400u, 8u, 0x40u, 1u},
         {0x80000184u, 0x00210840u, 0x04000008u, 0x80000000u, 0x800u}},
        {0xfffffffeu, 0xffeu, 0xfffffffeu, 0x39ff4000u, 0x7e000000u,
         {0xfffffffeu, 0xffeu, 0xfffeu, 0x7fdu, 0xeu, 0x7eu, 0u},
         {0xfffe0180u, 0x00210e7eu, 0x07fd0008u, 0xfffffffeu, 0xffeu}},
        {0xffffffffu, 0xfffu, 0xffffffffu, 0x3dff8000u, 0xff000000u,
         {0xffffffffu, 0xfffu, 0xffffu, 0x7feu, 0xfu, 0x7fu, 1u},
         {0xffff0184u, 0x00210f7fu, 0x07fe0008u, 0xffffffffu, 0xfffu}},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        check_vector(&cases[i]);
}

static void test_ordinary_subfield(void)
{
    /* Check that every ordinary 11-bit value uses its own unexpanded code. */
    for (uint32_t k = 0; k < 2047u; ++k) {
        const struct vector v = {
            0x80001000u, 64u, 2u, k * 16384u, 0u,
            {0x80001000u, 64u, 2u, k, 0u, 0u, 0u},
            {0x00020180u, 0x00210000u, k * 65536u + 8u, 0x80001000u, 64u}
        };
        check_vector(&v);
    }
}

static void test_mask_loss(void)
{
    /* Compared with (a1,a2,meta00,meta08) = (1,1,0x04004000,0x81000000),
     * these operands set every ignored bit except the separate band bit. */
    const struct vector aliases = {
        1u, 0xfffff001u, 0xffff0001u, 0xc4007fffu, 0x81ffffffu,
        {1u, 1u, 1u, 1u, 1u, 1u, 1u},
        {0x00010184u, 0x00210101u, 0x00010008u, 1u, 1u}
    };
    const TxFields wide = {1u, 0x1001u, 0x10001u, 0x801u, 0x11u, 0x81u, 3u};
    const TxFields just_over = {0u, 0x1000u, 0x10000u, 0x800u, 0x10u, 0x80u, 2u};
    const TxWords zero_fields = {0x00000180u, 0x00210000u, 8u, 0u, 0u};
    TxWords encoded;

    check_vector(&aliases);
    w1700k_f1ea_txwi_encode(&wide, &encoded);
    expect_words(&encoded, &aliases.words);
    w1700k_f1ea_txwi_encode(&just_over, &encoded);
    expect_words(&encoded, &zero_fields);
}

static void test_all_ones_subfield(void)
{
    /* Only the extracted field is all ones, not the entire input word. */
    const struct vector special = {
        0x80123000u, 0x314u, 0xfffffffdu, 0x01ffc000u, 0x52000000u,
        {0x80123000u, 0x314u, 0xfffdu, 0x7ffu, 0u, 0x52u, 0u},
        {0xfffd0180u, 0x00210052u, 0x0fff0008u, 0x80123000u, 0x314u}
    };
    struct vector neighbor = special;

    neighbor.meta00 = 0x01ff8000u;
    neighbor.fields.meta00_bits24_14 = 0x7feu;
    neighbor.words.at_28 = 0x07fe0008u;
    check_vector(&neighbor);
    check_vector(&special);
}

static void test_band(void)
{
    const struct vector band0 = {
        0x81234000u, 0xaceu, 0xffffabcdu, 0x3dff8000u, 0x9a000000u,
        {0x81234000u, 0xaceu, 0xabcdu, 0x7feu, 0xfu, 0x1au, 1u},
        {0xabcd0184u, 0x00210f1au, 0x07fe0008u, 0x81234000u, 0xaceu}
    };
    struct vector band1 = band0;

    band1.meta00 = 0x3fff8000u; /* Flip bit 25 only; same five words. */
    CHECK(w1700k_f1ea_txwi_band(band0.meta00) == 0u);
    CHECK(w1700k_f1ea_txwi_band(band1.meta00) == 1u);
    check_vector(&band0);
    check_vector(&band1);
}

static void test_cursor_wrap(void)
{
    /* Only in-range cursors. Includes 511 -> 0 versus 511 -> 512. */
    for (uint32_t i = 0; i < 512u; ++i)
        CHECK(w1700k_f1ea_txwi_next_cursor(0x3dff8000u, i) ==
              (i == 511u ? 0u : i + 1u));
    for (uint32_t i = 0; i < 1024u; ++i)
        CHECK(w1700k_f1ea_txwi_next_cursor(0x3fff8000u, i) ==
              (i == 1023u ? 0u : i + 1u));
}

int main(void)
{
    test_ordinary_boundaries();
    test_ordinary_subfield();
    test_mask_loss();
    test_all_ones_subfield();
    test_band();
    test_cursor_wrap();
    puts("f1ea TXWI codec tests passed");
    return EXIT_SUCCESS;
}
