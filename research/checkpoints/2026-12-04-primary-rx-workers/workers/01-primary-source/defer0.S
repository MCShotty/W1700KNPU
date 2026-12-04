/* Lane-0 refused publish only. The linker binds rxp_defer_site to 0x8400a5b6.
 * Selected code takes 0x8400a5b6 -> 0x840528bc -> 0x8400a4fa. Build exactly
 * the frame consumed by that epilogue, whether C called or tail-called us.
 * This entry requires the selected no-link detour, not the stock load.
 */
    .section .text.rxp_selected_defer0,"ax",@progbits
    .option push
    .option rvc
    .option norelax
    .p2align 1
    .globl rxp_selected_defer0
    .type rxp_selected_defer0,@function
rxp_selected_defer0:
    c.addi16sp sp, -0x50
    c.swsp s9,  0x24(sp)
    c.swsp ra,  0x4c(sp)
    c.swsp s0,  0x48(sp)
    c.swsp s1,  0x44(sp)
    c.swsp s2,  0x40(sp)
    c.swsp s3,  0x3c(sp)
    c.swsp s4,  0x38(sp)
    c.swsp s5,  0x34(sp)
    c.swsp s6,  0x30(sp)
    c.swsp s7,  0x2c(sp)
    c.swsp s8,  0x28(sp)
    c.swsp s10, 0x20(sp)
    c.swsp s11, 0x1c(sp)
    c.li s9, 0
    .option norvc
    jal x0, rxp_defer_site
    .size rxp_selected_defer0, .-rxp_selected_defer0
    .option pop
