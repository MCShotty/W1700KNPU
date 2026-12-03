/* Hart 4 alone owns the pending TXDONE record. Retry once per worker entry. */
.option norvc
.section .txdone_return_text,"ax",@progbits
.globl w1700k_txdone_retry
w1700k_txdone_retry:
    la t0, w1700k_txdone_pending
    lw t1, 0(t0)
    bnez t1, .Lretry
    /* The displaced AUIPC and following ADDI addressed the RX consumer index. */
    li a5, 0x3e903974
    j w1700k_txdone_read_slot

.Lretry:
    fence r, rw
    addi sp, sp, -16
    sw ra, 12(sp)
    lw a0, 4(t0)
    lw a1, 8(t0)
    li a2, 0
    li a3, 0
    li a4, 0
    li a5, 2
    mv a6, a1
    call w1700k_txdone_enqueue
    bnez a0, .Lstill_full
    la t0, w1700k_txdone_pending
    fence rw, w
    sw zero, 0(t0)
    li a0, 1
    j .Lreturn
.Lstill_full:
    li a0, 0
.Lreturn:
    lw ra, 12(sp)
    /* The native prologue has reserved 112 bytes, but has saved no registers. */
    addi sp, sp, 128
    ret

.globl w1700k_txdone_publish
w1700k_txdone_publish:
    addi sp, sp, -16
    sw a0, 0(sp)
    sw a1, 4(sp)
    call w1700k_txdone_enqueue
    beqz a0, .Lrearm
    /* Queue 0 rejected this record under its producer lock. No publication occurred. */
    la t0, w1700k_txdone_pending
    lw t1, 0(sp)
    sw t1, 4(t0)
    lw t1, 4(sp)
    sw t1, 8(t0)
    fence rw, w
    li t1, 1
    sw t1, 0(t0)
.Lrearm:
    addi sp, sp, 16
    j w1700k_txdone_rearm

.globl w1700k_rx0_defer
w1700k_rx0_defer:
    /* The RX0 writer returns nonzero only before copying to the host. Keep the FIFO head. */
    bnez s9, .Lother_queue
    j w1700k_rx_worker_exit
.Lother_queue:
    lw a5, 0(s10)
    j w1700k_rx_original_drop

.section .txdone_return_state,"aw",@nobits
.balign 4
.globl w1700k_txdone_pending
.type w1700k_txdone_pending,@object
w1700k_txdone_pending:
    .zero 12
.size w1700k_txdone_pending, .-w1700k_txdone_pending
