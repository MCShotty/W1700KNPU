/* W26 native loop anchors. Listing reference only: no executable bytes.
 * The old words below are shown as raw little-endian bytes (s10:7-31).
 * The W26 SH replacement/rejoin contract is s1:7. No adapter is defined here.
 *
 * s2:81-92, 0x84004e76 secondary index fill: selector 0x8a, gp+0x7e0.
 *   0x84004ed0  c.lui   a4,0x4
 *   0x84004ed2  sh      a5,0(a0)          // 23 10 f5 00
 *   0x84004ed6  c.addi  a5,1
 *   0x84004ed8  c.addi  a0,2
 *   0x84004eda  bne     a5,a4,0x84004ed2
 *   0x84004ede  c.li    a0,0x12           // rejoin
 *
 * s2:93-102, 0x84004e76 regular index fill: selector 0x12, gp+0x7dc.
 *   0x84004ef4  c.lui   a4,0x7
 *   0x84004ef6  sh      a5,0(a0)          // 23 10 f5 00
 *   0x84004efa  c.addi  a5,1
 *   0x84004efc  c.addi  a0,2
 *   0x84004efe  bne     a5,a4,0x84004ef6
 *   0x84004f02  auipc   s0,0xba8ff        // rejoin, scratch lookup
 *
 * s2:101-115, 0x84004e76 scratch zero fill (not an index table).
 *   0x84004f1a  c.lui   a4,0xe            // byte extent 0xe000
 *   0x84004f1c  c.add   a4,a5
 *   0x84004f1e  sh      zero,0(a5)        // 23 90 07 00
 *   0x84004f22  c.addi  a5,2
 *   0x84004f24  bne     a4,a5,0x84004f1e
 *   0x84004f28  c.li    a0,0x1d           // rejoin
 *
 * s3:36-48, 0x84004e1c secondary reinit: existing gp+0x7e0.
 *   0x84004e3e  c.lui   a3,0x4
 *   0x84004e40  c.li    a5,0
 *   0x84004e42  sh      a5,0(a4)          // 23 10 f7 00
 *   0x84004e46  c.addi  a5,1
 *   0x84004e48  c.addi  a4,2
 *   0x84004e4a  bne     a5,a3,0x84004e42
 *   0x84004e4e  auipc   a0,0xba8fd        // rejoin, first release descriptor
 */
.equ W26_SECONDARY_SH,      0x84004ed2
.equ W26_SECONDARY_REJOIN,  0x84004ede
.equ W26_REGULAR_SH,        0x84004ef6
.equ W26_REGULAR_REJOIN,    0x84004f02
.equ W26_SCRATCH_SH,        0x84004f1e
.equ W26_SCRATCH_REJOIN,    0x84004f28
.equ W26_REINIT_SH,         0x84004e42
.equ W26_REINIT_REJOIN,     0x84004e4e
