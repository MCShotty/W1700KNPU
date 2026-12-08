/* Wave 1 (W36) 4-byte entry hooks for low-level hardware spinlocks, core helpers,
 * host ring base waiter, and mailbox bit-command diagnostics on top of linear W35.
 */
    .option push
    .option norvc
    .option norelax

    .section .w36_hook_4212,"ax",@progbits
    .globl w36_hook_4212
    .type w36_hook_4212,@function
w36_hook_4212:
#ifdef W36_REFERENCE
    .byte 0x73, 0x25, 0x40, 0xf1
#else
    jal zero, w36_read_mhartid
#endif
    .size w36_hook_4212, .-w36_hook_4212

    .section .w36_hook_4218,"ax",@progbits
    .globl w36_hook_4218
    .type w36_hook_4218,@function
w36_hook_4218:
#ifdef W36_REFERENCE
    .byte 0xf3, 0x27, 0x40, 0xf1
#else
    jal zero, w36_hart_ascii_char
#endif
    .size w36_hook_4218, .-w36_hook_4218

    .section .w36_hook_64b4,"ax",@progbits
    .globl w36_hook_64b4
    .type w36_hook_64b4,@function
w36_hook_64b4:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x22, 0xc4
#else
    jal zero, w36_hw_spinlock_acquire_64b4
#endif
    .size w36_hook_64b4, .-w36_hook_64b4

    .section .w36_hook_651c,"ax",@progbits
    .globl w36_hook_651c
    .type w36_hook_651c,@function
w36_hook_651c:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x22, 0xc4
#else
    jal zero, w36_hw_spinlock_release_651c
#endif
    .size w36_hook_651c, .-w36_hook_651c

    .section .w36_hook_655c,"ax",@progbits
    .globl w36_hook_655c
    .type w36_hook_655c,@function
w36_hook_655c:
#ifdef W36_REFERENCE
    .byte 0xb7, 0x27, 0xc0, 0x1e
#else
    jal zero, w36_hw_spinlock_try_slot_655c
#endif
    .size w36_hook_655c, .-w36_hook_655c

    .section .w36_hook_666a,"ax",@progbits
    .globl w36_hook_666a
    .type w36_hook_666a,@function
w36_hook_666a:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x26, 0xc2
#else
    jal zero, w36_hw_spinlock_hart_enable_666a
#endif
    .size w36_hook_666a, .-w36_hook_666a

    .section .w36_hook_66b6,"ax",@progbits
    .globl w36_hook_66b6
    .type w36_hook_66b6,@function
w36_hook_66b6:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x22, 0xc4
#else
    jal zero, w36_hw_spinlock_hart_all_66b6
#endif
    .size w36_hook_66b6, .-w36_hook_66b6

    .section .w36_hook_678e,"ax",@progbits
    .globl w36_hook_678e
    .type w36_hook_678e,@function
w36_hook_678e:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x06, 0xc6
#else
    jal zero, w36_core_slot_word2
#endif
    .size w36_hook_678e, .-w36_hook_678e

    .section .w36_hook_67b8,"ax",@progbits
    .globl w36_hook_67b8
    .type w36_hook_67b8,@function
w36_hook_67b8:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x22, 0xc4
#else
    jal zero, w36_hw_spinlock_lock_ex_67b8
#endif
    .size w36_hook_67b8, .-w36_hook_67b8

    .section .w36_hook_6854,"ax",@progbits
    .globl w36_hook_6854
    .type w36_hook_6854,@function
w36_hook_6854:
#ifdef W36_REFERENCE
    .byte 0x41, 0x11, 0x22, 0xc4
#else
    jal zero, w36_hw_spinlock_unlock_ex_6854
#endif
    .size w36_hook_6854, .-w36_hook_6854

    .section .w36_hook_deb0,"ax",@progbits
    .globl w36_hook_deb0
    .type w36_hook_deb0,@function
w36_hook_deb0:
#ifdef W36_REFERENCE
    .byte 0x93, 0xd7, 0xb5, 0x00
#else
    jal zero, w36_mbox_bit_cmd_deb0
#endif
    .size w36_hook_deb0, .-w36_hook_deb0

    .section .w36_hook_f832,"ax",@progbits
    .globl w36_hook_f832
    .type w36_hook_f832,@function
w36_hook_f832:
#ifdef W36_REFERENCE
    .byte 0xb7, 0xd7, 0xc0, 0x1e
#else
    jal zero, w36_host_ring_bases_wait_f832
#endif
    .size w36_hook_f832, .-w36_hook_f832

    .option pop
