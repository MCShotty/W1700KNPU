/* These two genuine JAL return addresses are inputs to the selected allocator ABI. */
.option push
.option rvc
.option norelax
.section .checked_base,"ax",@progbits
.balign 2
.globl w19_b928
.type w19_b928,@function
w19_b928:
    c.addi sp, -16
    c.li a0, 1
    c.swsp ra, 12(sp)
    jal ra, w20_selected_get
    c.mv a5, a0
    c.lwsp ra, 12(sp)
.Lbase_cell:
    auipc a4, %pcrel_hi(w20_ring_base)
    sw a5, %pcrel_lo(.Lbase_cell)(a4)
    c.mv a1, a0
.Ldiag_text:
    auipc a0, %pcrel_hi(w20_base_message)
    addi a0, a0, %pcrel_lo(.Ldiag_text)
    c.addi sp, 16
    jal zero, w20_log
.size w19_b928, .-w19_b928

.section .checked_slots,"ax",@progbits
.balign 2
.globl w19_baae
.type w19_baae,@function
w19_baae:
    c.addi sp, -16
    c.li a0, 25
    c.swsp ra, 12(sp)
    jal ra, w20_selected_get
.Lslot_cell:
    auipc a5, %pcrel_hi(w20_slot_base)
    sw a0, %pcrel_lo(.Lslot_cell)(a5)
    c.lui a5, 8
    c.add a5, a0
    addi a4, zero, 254
.Lslot:
    c.sw a4, 0(a0)
    c.addi a0, 16
    bne a5, a0, .Lslot
    c.lwsp ra, 12(sp)
    c.addi sp, 16
    c.jr ra
.size w19_baae, .-w19_baae
.option pop
