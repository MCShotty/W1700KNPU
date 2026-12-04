#include "leaf_io.h"

/* s3: AUIPC uses its own PC, not the following instruction's PC.
 * Add the U-immediate and signed byte displacement modulo 2^32; e.g.
 * 0x8400d1d4 + 0xba8f6000 + 0x797 -> 0x3e90396b.
 * Address comments show the low 16 bits of the AUIPC PC and displacement.
 */
uint32_t w18_tables_init(void)
{
    const uint32_t status = UINT32_C(0x3e90396b);  /* d1d4/+0x797, d1f8/+0x773 */
    w18_write8(status, 0);
    w18_write8(UINT32_C(0x3e901fd8), 0);           /* d1dc/-0x204 */
    w18_write8(UINT32_C(0x3e9045e4), 0);           /* d1e4/+0x400 */
    w18_write16(UINT32_C(0x3e9021f0), 3);          /* d1ee/+0x002 */
    w18_write8(status, 1);

    uint32_t a5 = UINT32_C(0x3e90461c);            /* d204/+0x418 */
    uint32_t a7 = UINT32_C(0x3e9045e8);            /* d20c/+0x3dc */
    uint32_t a6 = UINT32_C(0x3e9029f8);            /* d214/+0x7e4 */
    uint32_t a0 = UINT32_C(0x3e901f50);            /* d21c/-0x2cc */
    uint32_t a1 = UINT32_C(0x3e9045a4);            /* d224/+0x380 */
    uint32_t a2 = UINT32_C(0x3e903910);            /* d22c/+0x6e4 */
    uint32_t a3 = UINT32_C(0x3e902cd0);            /* d234/-0x564 */
    uint32_t a4 = UINT32_C(0x3e9045fc);            /* d23c/+0x3c0 */
    const uint32_t end = UINT32_C(0x3e90462c);     /* t3: d244/+0x3e8 */

    /* d252..d28a: ten separate stores, then byte strides. */
    do {
        w18_write8(a5, 0);
        w18_write8(a7, 0);
        w18_write32(a6, 0);
        w18_write32(a6 + 4, 0);
        w18_write32(a0, 0);
        w18_write32(a0 + 4, 0);
        w18_write32(a1, 0);
        w18_write32(a2, 0);
        w18_write8(a3, 0xff);
        w18_write8(a4, 0xff);
        ++a5;
        ++a7;
        a6 += 8;
        a0 += 8;
        a1 += 4;
        a2 += 4;
        ++a3;
        ++a4;
    } while (a5 != end);

    w18_table_pre();
    w18_table_mode(2);
    w18_write32(UINT32_C(0x3e904588), 0);          /* d298/+0x2f0 */
    w18_write32(UINT32_C(0x3e9021e0), 0x1a);       /* d2a2/-0x0c2 */
    w18_write32(UINT32_C(0x3e9021e4), 0);          /* d2aa/-0x0c6 */
    w18_write32(UINT32_C(0x3e902a84), 0);          /* d2b2/+0x7d2 */
    w18_table_post();

    const uint32_t result = w18_lookup_id(0x109);
    w18_write32(UINT32_C(0x3e902ac0), result);     /* d2c8/+0x7f8 */
    return result;                               /* d2cc stores a0 without changing it. */
}
