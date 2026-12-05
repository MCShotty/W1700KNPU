/* Offline W26 layout reference. These are interior edges, not public entries. */
    .option push
    .option norvc
    .option norelax

    .macro W26_HOOK sec, sym, adapter
    .section \sec,"ax",@progbits
    .balign 2
    .globl \sym
    .type \sym,@function
\sym\():
    jal     zero, \adapter
    .size \sym, .-\sym
    .endm

    W26_HOOK .w26.hook.boot_aux,     w26_hook_boot_aux,     w26_adapter_boot_aux
    W26_HOOK .w26.hook.boot_regular, w26_hook_boot_regular, w26_adapter_boot_regular
    W26_HOOK .w26.hook.boot_scratch, w26_hook_boot_scratch, w26_adapter_boot_scratch
    W26_HOOK .w26.hook.reinit_aux,   w26_hook_reinit_aux,   w26_adapter_reinit_aux

    /* Native SP is already ABI-aligned. Preserve the incoming link across
       the ordinary ILP32 C call, restore SP, and jump without a new link. */
    .macro W26_ADAPTER sec, sym, ptr, count, body, join
    .section \sec,"ax",@progbits
    .balign 2
    .globl \sym
    .type \sym,@function
\sym\():
    addi    sp, sp, -16
    sw      ra, 12(sp)
    addi    a0, \ptr, 0
    .ifc \count,zero
    lui     a1, 0x7                  /* scratch: 0x7000 halfwords */
    .else
    addi    a1, \count, 0
    .endif
    jal     ra, \body
    lw      ra, 12(sp)
    addi    sp, sp, 16
    jal     zero, \join
    .size \sym, .-\sym
    .endm

    /* Both boot publications precede these hooks. The scratch hook is after
       the native nonzero wait, and reinit is after both native acquisitions. */
    W26_ADAPTER .w26.adapter.boot_aux,     w26_adapter_boot_aux,     a0, a4,   w26_loop_index, __w26_join_boot_aux
    W26_ADAPTER .w26.adapter.boot_regular, w26_adapter_boot_regular, a0, a4,   w26_loop_index, __w26_join_boot_regular
    W26_ADAPTER .w26.adapter.boot_scratch, w26_adapter_boot_scratch, a5, zero, w26_loop_zero,  __w26_join_boot_scratch
    W26_ADAPTER .w26.adapter.reinit_aux,   w26_adapter_reinit_aux,   a4, a3,   w26_loop_index, __w26_join_reinit_aux

    .option pop
    .section .note.GNU-stack,"",@progbits
