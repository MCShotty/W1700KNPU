/* Static audit map only: absolute symbols, no instructions or runtime patch.
 * s1 specifies the four SH sites, joins, and reserved adapter window.
 * s5 supplies the original boot instruction annotations below.
 * The local W26 link map, not this file, identifies the linked loop bodies.
 */

.equ BOOT_ENTRY,                 0x84004e76
.equ BOOT_RETURN,                0x84004f48 /* ret */
.equ SECONDARY_REINIT_ENTRY,     0x84004e1c
.equ NATIVE_GETTER,              0x84005200
.equ NATIVE_DELAY,               0x8400420a

/* Original four-byte SH sites and unchanged rejoin PCs. */
.equ BOOT_SECONDARY_SH,          0x84004ed2 /* sh a5,0(a0) */
.equ BOOT_SECONDARY_LAST_BRANCH, 0x84004eda /* bne a5,a4,0x84004ed2 */
.equ BOOT_SECONDARY_JOIN,        0x84004ede
.equ BOOT_REGULAR_SH,            0x84004ef6 /* sh a5,0(a0) */
.equ BOOT_REGULAR_LAST_BRANCH,   0x84004efe /* bne a5,a4,0x84004ef6 */
.equ BOOT_REGULAR_JOIN,          0x84004f02
.equ BOOT_SCRATCH_SH,            0x84004f1e /* sh zero,0(a5) */
.equ BOOT_SCRATCH_LAST_BRANCH,   0x84004f24 /* bne a4,a5,0x84004f1e */
.equ BOOT_SCRATCH_JOIN,          0x84004f28
.equ REINIT_SECONDARY_SH,        0x84004e42 /* s1 does not supply operands */
.equ REINIT_SECONDARY_JOIN,      0x84004e4e
.equ ADAPTER_WINDOW_START,      0x84059000
.equ ADAPTER_WINDOW_END,        0x84059800 /* exclusive */

/* Static links are expected destinations, not evidence of a return. */
.equ GET_8A_CALL,                0x84004ec8 /* c.jal 0x84005200 */
.equ GET_8A_LINK,                0x84004eca /* sw a0,0x7e0(gp) */
.equ GET_12_CALL,                0x84004eec /* c.jal 0x84005200 */
.equ GET_12_LINK,                0x84004eee /* sw a0,0x7dc(gp) */
.equ GET_1D_CALL,                0x84004f2a /* c.jal 0x84005200 */
.equ GET_1D_LINK,                0x84004f2c

/* Late resident slot: observe these dynamically or report it unobserved. */
.equ RESIDENT_SLOT,              0x3e90469c
.equ RESIDENT_FIRST_READ,        0x84004f0a /* c.lw a5,0(s0) */
.equ RESIDENT_SKIP_DELAY,        0x84004f0c /* c.bnez a5,0x84004f1a */
.equ RESIDENT_DELAY_ARG,         0x84004f0e /* li a0,0x64 */
.equ RESIDENT_DELAY_CALL,        0x84004f12 /* jal ra,0x8400420a */
.equ RESIDENT_REREAD,            0x84004f16 /* c.lw a5,0(s0) */
.equ RESIDENT_RETRY,             0x84004f18 /* c.beqz a5,0x84004f0e */
