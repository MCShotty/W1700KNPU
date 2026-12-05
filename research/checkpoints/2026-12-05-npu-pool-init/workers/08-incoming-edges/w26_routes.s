/* W26 route witness transcription. Addressed excerpts, not assemblable
 * firmware, a patch, or a caller. There are deliberately no emitted instructions.
 * Ellipses omit intervening instructions. PC/link columns use RV32 addresses.
 *
 * s2:16-21, wrapper 0x84000164:
 *   84000164  c.addi sp,-0x10
 *   84000166  c.swsp ra,0xc(sp)
 *   84000168  jal    ra,0x84005296
 *   8400016c  jal    ra,0x84004e76    # link / continuation 84000170
 *   84000170  jal    ra,0x8400e330
 *
 * s4:74-82,89-94,114-116, builder 0x84004e76:
 *   84004eb0  addi   a0,zero,0x8a
 *     ...
 *   84004ec8  c.jal  0x84005200       # writes ra=84004eca
 *     ...
 *   84004ede  c.li   a0,0x12
 *     ...
 *   84004eec  c.jal  0x84005200       # writes ra=84004eee
 *     ...
 *   84004f28  c.li   a0,0x1d
 *   84004f2a  c.jal  0x84005200       # writes ra=84004f2c
 *
 * s3:33-37,48-52, visible outer frame and tail only:
 *   84009960  c.addi sp,-0x10
 *     ...
 *   8400996a  c.swsp ra,0xc(sp)
 *     ...                            # no claim of reaching the epilogue
 *   8400998a  c.lwsp s0,0x8(sp)
 *   8400998c  c.lwsp ra,0xc(sp)
 *   8400998e  c.lwsp s1,0x4(sp)
 *   84009990  c.addi sp,0x10
 *   84009992  jal    zero,0x84004e1c  # no link; does not write 84009996
 *
 * s5:28-35,49-54, reinitializer 0x84004e1c:
 *   84004e1c  c.addi sp,-0x10
 *     ...
 *   84004e26  c.swsp ra,0xc(sp)
 *   84004e28  jal    ra,0x840064b4    # writes ra=84004e2c
 *     ...
 *   84004e34  jal    ra,0x840064b4    # writes ra=84004e38
 *     ...
 *   84004e62  jal    ra,0x8400651c    # writes ra=84004e66
 *   84004e66  c.lwsp ra,0xc(sp)
 *     ...
 *   84004e70  c.addi sp,0x10
 *   84004e72  jal    zero,0x8400651c  # no link; does not write 84004e76
 *
 * s8:18-21,52-66; s12:62-125; s19/s20. W26 hook/rejoin addresses and
 * expected linked call layout from the section/symbol receipt and assembly:
 *   hook PC    W25 SH LE  W26 dispatch   C call PC   C target   link        rejoin
 *   84004ed2   2310f500   j 84059000     84059048    84059284   8405904c   84004ede
 *   84004ef6   2310f500   j 840590a0     840590e8    84059284   840590ec   84004f02
 *   84004f1e   23900700   j 84059140     84059190    840592a0   84059194   84004f28
 *   84004e42   2310f700   j 840591e0     8405922c    84059284   84059230   84004e4e
 * Each dispatch and rejoin is jal x0, not a public function call. Each middle
 * C call is jal x1; the trampoline's frame carries its incoming ra separately.
 * actual_routes.py checks this edge structure from matching CODE and ELF;
 * this transcription makes no independent claim about the binary bytes.
 * The standalone 84004e1c receipt's fixture link (46510008) is not the link
 * of the outer tail and does not identify an outer caller (s10, s13).
 */
