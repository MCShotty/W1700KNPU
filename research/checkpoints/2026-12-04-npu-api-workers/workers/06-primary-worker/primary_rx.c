/* Offline RV32 proposal for the selected TX7 primary FIFO at 0x8400a3f6.
 * The native symbol bindings (see test_primary_rx.py) are to unmodified
 * entries in the paired image. In particular 0x8400a5b6 MUST be the TX7
 * no-link jump to w1700k_rx0_defer, not the stock load at that address.
 * This is not the 128-entry staged/retry FIFO, the host ring scheduler, or
 * a TX completion path. Assumes valid single-consumer FIFO/pool state.
 */
#include <stddef.h>
#include <stdint.h>

#define W8(a)  (*(volatile uint8_t  *)(uintptr_t)(a))
#define W16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define W32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define STATS0 0x3e901f04u
#define STATS1 0x3e901f18u
#define MASK   0x3fffffffu

extern int tx7_ring_submit(uint32_t source, uint32_t length, uint32_t group,
                           uint32_t flow, uint32_t reason, uint32_t fragments,
                           uint32_t segment_length, uint32_t last, uint32_t metadata);
extern void tx7_source_return(uint32_t id);

struct submission {
    uint32_t source, length, group, flow, reason, fragments, segment_length, last, metadata;
    uint32_t slot, cursor, left;
};
_Static_assert(offsetof(struct submission, metadata) == 32 &&
               offsetof(struct submission, left) == 44 && sizeof(struct submission) == 48,
               "RV32 adapter argument layout");
extern int primary_submit_retaining(const struct submission *call);

static inline void count(uint32_t cell, uint32_t offset)
{
    uint32_t base = W32(cell);
    W32(base + offset)++;
}

void w1700k_rx_primary_consume(uint32_t group)
{
    /* The stock code uses ==1 for per-packet stats but !=0 for FIFO selection. */
    const uint32_t fifo_cell = group ? 0x3e901f48u : 0x3e902aa8u;
    const uint32_t cursor_cell = group ? 0x3e902aacu : 0x3e902cecu;
    const uint32_t packet_stats = group == 1 ? STATS1 : STATS0;
    const uint32_t consume_stats = group ? STATS1 : STATS0;
    uint32_t cursor = W16(cursor_cell);
    uint32_t left = 256;

    for (;;) {
        uint32_t slot = W32(fifo_cell) + 12u * cursor;
        if (!(W8(slot + 10u) & 1u))
            return;

        uint32_t stats = W32(packet_stats);
        uint32_t id = W32(slot);
        W32(stats + 0x24u)++;
        if (id & 0x80000000u) {
            count(packet_stats, 0x28u);
        } else {
            uint32_t length = W16(slot + 6u);
            if (!length) {
                count(packet_stats, 0x2cu);
            } else {
                uint32_t pool = W32(0x3e90396cu);
                uint32_t stride = id << 11;
                uint32_t flags = W8(slot + 10u);
                uint32_t metadata = W32(((pool & MASK) | 0x40000000u) + stride);
                uint32_t segment_length = W16(slot + 8u);
                uint32_t reason = W8(slot + 11u);
                uint32_t flow = W16(slot + 4u);
                struct submission call = {
                    (((pool + stride) & MASK) | 0x80000000u) + 0x80u,
                    length, group, flow, reason, flags >> 2, segment_length,
                    (flags >> 1) & 1u, metadata, slot, cursor, left
                };
                int rc;
                if (group == 1) {
                    rc = tx7_ring_submit(call.source, call.length, group, flow, reason,
                                         call.fragments, segment_length, call.last, metadata);
                } else {
                    rc = primary_submit_retaining(&call);
                    if (rc)
                        return; /* The TX7 detour has already run. Leave FIFO head owned. */
                }

                uint32_t done = W32(packet_stats) + (rc ? 0x6cu : 0x30u);
                uint32_t n = W32(done);
                uint32_t returned = W16(slot);
                W32(done) = n + 1u;
                tx7_source_return(returned);
            }
        }

        W32(slot) = UINT32_MAX;
        W32(slot + 4u) = 0;
        W16(slot + 8u) = 0;
        W8(slot + 11u) = 0;
        W8(slot + 10u) = 0;
        cursor = (uint16_t)(cursor + 1u);
        if (cursor == 512u)
            cursor = 0;
        uint32_t done = W32(consume_stats) + 0x14u;
        W16(cursor_cell) = (uint16_t)cursor;
        W32(done)++;
        if (group || !--left)
            return;
    }
}

/* a5b6 is a mid-function branch, not a C entry point. Set up the native
 * 80-byte frame and live s-registers BEFORE calling the real publisher.
 * The busy branch thus arrives with its real publisher result and scratch
 * state, and the native unwind has a valid landing pad. The extra 16 bytes
 * underneath our C caller are private to this adapter. On success use only
 * the stock register-restore epilogue, not the stock FIFO success path.
 */
__asm__(
    ".pushsection .text.primary_submit_retaining,\"ax\",@progbits\n"
    ".option push\n.option norelax\n.p2align 2\n"
    ".globl primary_submit_retaining\n"
    ".type primary_submit_retaining,@function\n"
    "primary_submit_retaining:\n"
    "  addi sp,sp,-96\n"
    "  sw ra,92(sp)\n"
    "  lla t0,.Lprimary_deferred\n  sw t0,76(sp)\n"
    "  sw s0,72(sp)\n  sw s1,68(sp)\n  sw s2,64(sp)\n  sw s3,60(sp)\n"
    "  sw s4,56(sp)\n  sw s5,52(sp)\n  sw s6,48(sp)\n  sw s7,44(sp)\n"
    "  sw s8,40(sp)\n  sw s9,36(sp)\n  sw s10,32(sp)\n  sw s11,28(sp)\n"
    "  lw s0,36(a0)\n  lw s1,40(a0)\n  lw s8,44(a0)\n  lw s9,8(a0)\n"
    "  seqz s2,s9\n  li s3,0x3fffffff\n  li s4,0x3e902aa8\n"
    "  li s5,0x3e901f48\n  li s6,0x3e901f18\n  li s7,0x3e90396c\n"
    "  li s10,0x3e901f04\n  li s11,1\n"
    "  lw a1,4(a0)\n  mv a2,s9\n  lw a3,12(a0)\n  lw a4,16(a0)\n"
    "  lw a5,20(a0)\n  lw a6,24(a0)\n  lw a7,28(a0)\n  lw t3,32(a0)\n"
    "  sw t3,0(sp)\n  lw a0,0(a0)\n"
    "  jal ra,tx7_ring_submit\n"
    "  bnez a0,.Lprimary_busy\n"
    "  lla t0,.Lprimary_return\n  sw t0,76(sp)\n"
    "  j tx7_primary_epilogue\n"
    ".Lprimary_busy:\n"
    "  lui ra,0x8400a\n  addi ra,ra,0x574\n"
    "  j tx7_primary_defer_site\n"
    ".Lprimary_deferred:\n  li a0,1\n"
    ".Lprimary_return:\n  lw ra,12(sp)\n  addi sp,sp,16\n  ret\n"
    ".size primary_submit_retaining,.-primary_submit_retaining\n"
    ".option pop\n.popsection\n"
);
