/*
 * Addressed RV32/C reference listing only. No sections, code emission,
 * patch, adapter, startup path, or device exercise is supplied here.
 * Mnemonics and addresses are from s2-s5. Annotations about links,
 * completion, and retirement describe the validator's interpretation.
 *
 * s2: independent native reinitializer (not the boot initializer).
 *   PC        instruction
 *   84004e1c  c.addi sp,-0x10
 *   84004e1e  auipc a0,0xba8fd
 *   84004e22  addi a0,a0,-0x276           # A = 3e901ba8
 *   84004e26  c.swsp ra,0xc(sp)
 *   84004e28  jal ra,0x840064b4          # acquire A, ra=84004e2c
 *   84004e2c  auipc a0,0xba8fd
 *   84004e30  addi a0,a0,-0x290           # B = 3e901b9c
 *   84004e34  jal ra,0x840064b4          # acquire B, ra=84004e38
 *   84004e38  addi a5,gp,0x7e0
 *   84004e3c  c.lw a4,0x0(a5)           # first table-pointer read
 *   84004e3e  c.lui a3,0x4
 *   84004e40  c.li a5,0x0
 *   84004e42  sh a5,0x0(a4)             # original W26 reinit SH site (s1)
 *   84004e46  c.addi a5,0x1
 *   84004e48  c.addi a4,0x2
 *   84004e4a  bne a5,a3,0x84004e42
 *   84004e4e  auipc a0,0xba8fd
 *   84004e52  addi a0,a0,-0x2a6           # A
 *   84004e56  auipc a5,0xba8fd
 *   84004e5a  sh zero,-0x2b2(a5)         # 3e901ba4
 *   84004e5e  sh zero,0x7d8(gp)
 *   84004e62  jal ra,0x8400651c          # release A, ra=84004e66
 *   84004e66  c.lwsp ra,0xc(sp)          # restore public caller link
 *   84004e68  auipc a0,0xba8fd
 *   84004e6c  addi a0,a0,-0x2cc           # B
 *   84004e70  c.addi sp,0x10
 *   84004e72  j 0x8400651c               # release B, jal x0, preserves ra
 *
 * s3: acquire, including the nested identity call.
 *   840064b4  c.addi sp,-0x10
 *   840064b6  c.swsp s0,0x8(sp)
 *   840064b8  c.swsp ra,0xc(sp)
 *   840064ba  c.mv s0,a0
 *   840064bc  jal ra,0x84004212          # ra=840064c0
 *   840064c0  c.lw a3,0x0(s0)           # full descriptor word
 *   840064c2  c.lui a1,0x10
 *   840064c4  c.lui a6,0x1
 *   840064c6  lui a5,0x1ec03
 *   840064ca  c.addi a1,-0x1
 *   840064cc  c.slli a3,0x2
 *   840064ce  slli a2,a0,0x8
 *   840064d2  slli a4,a0,0xa
 *   840064d6  addi a6,a6,-0x400
 *   840064da  andi a3,a3,0x7c
 *   840064de  c.and a2,a1
 *   840064e0  and a4,a4,a6
 *   840064e4  addi a1,a5,0x180
 *   840064e8  ori a2,a2,0x40
 *   840064ec  c.or a1,a3
 *   840064ee  c.or a4,a3
 *   840064f0  c.or a4,a5
 *   840064f2  c.sw a2,0x0(a1)           # request, retired before a status cut
 *   840064f4  c.lw a5,0x0(a4)           # passive cut BEFORE either occurrence
 *   840064f6  slli a4,a5,0xf
 *   840064fa  bge a4,zero,0x84006518     # not taken in accepted histories
 *   840064fe  c.srai a5,0x8
 *   84006500  andi a5,a5,0xff
 *   84006504  sub a0,a5,a0
 *   84006508  sltu a0,zero,a0
 *   8400650c  neg a0,a0
 *   84006510  c.lwsp ra,0xc(sp)
 *   84006512  c.lwsp s0,0x8(sp)
 *   84006514  c.addi sp,0x10
 *   84006516  ret
 *   84006518  c.li a0,-0x1              # outside accepted path
 *   8400651a  c.j 0x84006510
 *
 * s4: release, linked for A and tail-entered for B.
 *   8400651c  c.addi sp,-0x10
 *   8400651e  c.swsp s0,0x8(sp)
 *   84006520  c.swsp ra,0xc(sp)
 *   84006522  c.mv s0,a0
 *   84006524  jal ra,0x84004212          # ra=84006528
 *   84006528  c.lw a5,0x0(s0)
 *   8400652a  c.lui a3,0x1
 *   8400652c  slli a4,a0,0xa
 *   84006530  c.slli a5,0x2
 *   84006532  addi a3,a3,-0x400
 *   84006536  c.and a4,a3
 *   84006538  andi a5,a5,0x7c
 *   8400653c  c.or a5,a4
 *   8400653e  c.lui a4,0x10
 *   84006540  c.addi a4,-0x1
 *   84006542  c.slli a0,0x8
 *   84006544  c.and a0,a4
 *   84006546  lui a4,0x1ec03
 *   8400654a  c.lwsp ra,0xc(sp)
 *   8400654c  c.lwsp s0,0x8(sp)
 *   8400654e  addi a4,a4,0x200
 *   84006552  c.or a5,a4
 *   84006554  c.sw a0,0x0(a5)           # passive cut BEFORE either occurrence
 *   84006556  c.li a0,0x0
 *   84006558  c.addi sp,0x10
 *   8400655a  ret                         # to 84004e66 for A, caller for B
 *
 * s5: native identity helper, called twice per acquire/release pair.
 *   84004212  csrr a0,0x0f14
 *   84004216  ret
 */
