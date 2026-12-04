/* Synthetic unit-test reader; the joined case keeps the selected firmware reader. */
    .option norvc
    .option norelax
    .text
    .global read_word
read_word:
    li t0,4
    beq a2,t0,word
    li t0,2
    beq a2,t0,half
    lbu t0,0(a1)
    j done
word:
    lw t0,0(a1)
    j done
half:
    lhu t0,0(a1)
done:
    sw t0,0(a3)
    li a0,1
    ret
