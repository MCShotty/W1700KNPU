/* W26 builder: original RV32 assembly site map (s2:56-125; s1:7).
 * Documentary equates only. No instructions, patch payload, or adapter.
 * Absolute data addresses are the listing's RV32 AUIPC+offset results.
 */

.equ W26_INIT_ENTRY,          0x84004e76
.equ W26_INIT_RET,            0x84004f48  /* ret; a0=0, original SP restored */
.equ W26_INIT_FRAME_BYTES,    0x10
.equ W26_INIT_GETTER,         0x84005200

/* Original selector setup SW sites in execution order. */
.equ W26_INIT_SETUP_0,        0x84004e7c  /* sw 0x1c to 0x3e901b9c */
.equ W26_INIT_SETUP_1,        0x84004e84  /* sw zero to 0x3e901ba0 */
.equ W26_INIT_SETUP_2,        0x84004e8e  /* sw 0x1d to 0x3e901ba8 */
.equ W26_INIT_SETUP_3,        0x84004e96  /* sw zero to 0x3e901bac */
.equ W26_INIT_SETUP_4,        0x84004ea0  /* sw 0x13 to 0x3e901bb8 */
.equ W26_INIT_SETUP_5,        0x84004ea8  /* sw zero to 0x3e901bbc */
.equ W26_INIT_SETUP_6,        0x84004eb8  /* sw 0x14 to 0x3e901bc4 */
.equ W26_INIT_SETUP_7,        0x84004ec2  /* sw zero to 0x3e901bc8 */

.equ W26_INIT_CALL_8A,        0x84004ec8  /* c.jal 0x84005200; a0=0x8a */
.equ W26_INIT_LINK_8A,        0x84004eca  /* sw a0,0x7e0(gp) */
.equ W26_INIT_SH_8A,          0x84004ed2  /* sh a5,0(a0); 0x4000 indices */
.equ W26_INIT_REJOIN_8A,      0x84004ede
.equ W26_INIT_CUR_8A_ABS,     0x84004ee4  /* sh zero to 0x3e901ba4 */
.equ W26_INIT_CUR_8A_GP,      0x84004ee8  /* sh zero,0x7d8(gp) */

.equ W26_INIT_CALL_12,        0x84004eec  /* c.jal 0x84005200; a0=0x12 */
.equ W26_INIT_LINK_12,        0x84004eee  /* sw a0,0x7dc(gp) */
.equ W26_INIT_SH_12,          0x84004ef6  /* sh a5,0(a0); 0x7000 indices */
.equ W26_INIT_REJOIN_12,      0x84004f02
.equ W26_INIT_RESIDENT_LOAD,  0x84004f0a  /* c.lw a5,0(s0); one read on resident path */
.equ W26_INIT_RESIDENT_SLOT,  0x3e90469c
.equ W26_INIT_SH_RESIDENT,    0x84004f1e  /* sh zero,0(a5); 0x7000 zeros */
.equ W26_INIT_REJOIN_RESIDENT,0x84004f28

.equ W26_INIT_CALL_1D,        0x84004f2a  /* c.jal 0x84005200; a0=0x1d */
.equ W26_INIT_LINK_1D,        0x84004f2c  /* c.lwsp ra,0xc(sp), then restore s0 */
.equ W26_INIT_PUBLISH_1D,     0x84004f34  /* sw a0 to 0x3e901bc0 */
.equ W26_INIT_CUR_12_ABS,     0x84004f3c  /* sh zero to 0x3e901bb4 */
.equ W26_INIT_CUR_12_GP,      0x84004f40  /* sh zero,0x7ec(gp) */

/* s1 names the three 4-byte SH replacement sites and rejoins above.
 * The fill event contract does not pin store PCs to those original sites.
 * The independent 0x84004e1c reinitializer is not part of this map.
 */
