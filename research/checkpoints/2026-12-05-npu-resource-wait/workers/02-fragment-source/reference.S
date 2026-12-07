/* Original RV32C decisions, transcribed from the instruction descriptions.
 * The branch expressions are relative to each branch's PC, not the load's.
 * Same-section expressions let the assembler resolve the short branches
 * without emitting the code at either destination or at the delay call.
 */
    .option push
    .option rvc
    .option norelax

    .section .rw_first,"ax",@progbits
    .balign 2
    .globl reference_first
    .type reference_first,@function
reference_first:
    c.lw    a5, 0(s0)                         /* 0x84004f0a */
    c.bnez  a5, .+(0x84004f1a-0x84004f0c)    /* +14, else wait */
    .size reference_first, .-reference_first

    .section .rw_retry,"ax",@progbits
    .balign 2
    .globl reference_retry
    .type reference_retry,@function
reference_retry:
    c.lw    a5, 0(s0)                         /* 0x84004f16 */
    c.beqz  a5, .+(0x84004f0e-0x84004f18)    /* -10, else span */
    .size reference_retry, .-reference_retry

    .option pop
