/* Feed the real RRO C codec and lifetime journal an independently placed DMA address for each extent. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rro-wire.h"

static struct npu_rro_lifetime journal;

static int action(const struct npu_rro_plan *plan, const uint32_t cmd[4])
{
    struct npu_rro_wire_message m = { .plan = *plan, .operation = cmd[0], .sequence = cmd[1] };
    struct npu_rro_wire_packet packet;
    uint32_t status, header[] = { 0x314f524e, cmd[0], cmd[1], sizeof(journal) };

    switch (m.operation) {
    case NPU_RRO_WIRE_PUBLISH:
        m.ordinal = cmd[2];
        if (npu_rro_publish_begin(&journal, plan, m.ordinal, &m.ticket, &m.command))
            return 10;
        status = npu_rro_publish_complete(&journal, plan, m.ordinal, m.ticket, 0);
        break;
    case NPU_RRO_WIRE_HARDWARE:
        status = npu_rro_hardware_begin(&journal, plan);
        break;
    case NPU_RRO_WIRE_RESET_NPU:
        m.session = cmd[2];
        m.generation = cmd[3];
        if (npu_rro_reset_queue(&journal, plan, m.session, m.generation, &m.ticket) ||
            npu_rro_reset_npu_begin(&journal, plan, m.session, m.generation, m.ticket, &m.command))
            return 11;
        status = npu_rro_reset_npu_complete(&journal, plan, m.session, m.generation, m.ticket, 0);
        break;
    case NPU_RRO_WIRE_MCU_BEGIN:
    case NPU_RRO_WIRE_MCU_COMPLETE:
        m.session = cmd[2];
        m.generation = cmd[3];
        if (m.session >= NPU_RRO_SESSIONS)
            return 12;
        m.ticket = journal.resets[m.session].ticket;
        status = m.operation == NPU_RRO_WIRE_MCU_BEGIN ?
            npu_rro_reset_mcu_begin(&journal, plan, m.session, m.generation, m.ticket) :
            npu_rro_reset_mcu_complete(&journal, plan, m.session, m.generation, m.ticket, 0);
        break;
    case NPU_RRO_WIRE_CLOSE:
        m.stop_epoch = 2;
        status = npu_rro_retirement_begin(&journal, plan, m.stop_epoch, &m.ticket);
        break;
    default:
        return 13;
    }
    if (status || npu_rro_wire_encode(&packet, sizeof(packet), &m))
        return 14;
    return fwrite(header, sizeof(header), 1, stdout) != 1 ||
           fwrite(&packet, sizeof(packet), 1, stdout) != 1 ||
           fwrite(&journal, sizeof(journal), 1, stdout) != 1 || fflush(stdout);
}

int main(int argc, char **argv)
{
    struct npu_rro_plan plan;
    struct npu_rro_wire_message msg;
    struct npu_rro_wire_packet packet;
    uint32_t i, seq = 0, count, words[3];
    int records, lifecycle;

    if (argc != 2 || (strcmp(argv[1], "geometry") && strcmp(argv[1], "records") && strcmp(argv[1], "lifecycle")) ||
        fread(&plan, sizeof(plan), 1, stdin) != 1 || npu_rro_open(&journal, &plan))
        return 1;
    lifecycle = !strcmp(argv[1], "lifecycle");
    records = lifecycle || !strcmp(argv[1], "records");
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
    if (lifecycle) {
        uint32_t cmd[4];
        size_t got;
        if (fflush(stdout))
            return 15;
        while ((got = fread(cmd, 1, sizeof(cmd), stdin)) != 0) {
            if (got != sizeof(cmd) || cmd[1] <= seq)
                return 16;
            seq = cmd[1];
            if ((records = action(&plan, cmd)) != 0)
                return records;
        }
        return ferror(stdin) || ferror(stdout);
    }
    return getchar() != EOF || fflush(stdout) || ferror(stdout);
}
