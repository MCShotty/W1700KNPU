/* Feed the real RRO C codec and lifetime journal an independently placed DMA address for each extent. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rro-wire.h"

static struct npu_rro_lifetime journal;

int main(int argc, char **argv)
{
    struct npu_rro_plan plan;
    struct npu_rro_wire_message msg;
    struct npu_rro_wire_packet packet;
    uint32_t i, seq = 0, count, words[3];
    int records;

    if (argc != 2 || (strcmp(argv[1], "geometry") && strcmp(argv[1], "records")) ||
        fread(&plan, sizeof(plan), 1, stdin) != 1 || npu_rro_open(&journal, &plan))
        return 1;
    records = !strcmp(argv[1], "records");
    count = npu_rro_extent_count(plan.profile);
    if (!count || (records && fread(&seq, sizeof(seq), 1, stdin) != 1))
        return 2;
    if (!records) {
        words[0] = count;
        words[1] = sizeof(journal);
        if (fwrite(words, sizeof(uint32_t), 2, stdout) != 2)
            return 3;
    }
    for (i = 0; i < count; i++) {
        memset(&msg, 0, sizeof(msg));
        if (npu_rro_extent_geometry(plan.profile, i, &msg.extent))
            return 4;
        if (!records) {
            words[0] = msg.extent.role;
            words[1] = msg.extent.index;
            words[2] = msg.extent.bytes;
            if (fwrite(words, sizeof(uint32_t), 3, stdout) != 3)
                return 5;
            continue;
        }
        msg.plan = plan;
        msg.operation = NPU_RRO_WIRE_ENROLL;
        msg.sequence = ++seq;
        msg.ordinal = i;
        msg.extent.cpu_lo = 0x10000000u + i * 0x20000u;
        msg.extent.cpu_hi = 1;
        if (fread(&msg.extent.dma_lo, sizeof(uint32_t), 1, stdin) != 1)
            return 6;
        if (npu_rro_enroll(&journal, &plan, &msg.extent))
            return 7;
        if (npu_rro_wire_encode(&packet, sizeof(packet), &msg) ||
            fwrite(&packet, sizeof(packet), 1, stdout) != 1 || fwrite(&journal, sizeof(journal), 1, stdout) != 1)
            return 8;
    }
    return getchar() != EOF || fflush(stdout) || ferror(stdout);
}
