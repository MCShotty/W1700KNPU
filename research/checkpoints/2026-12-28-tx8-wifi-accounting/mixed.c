/* SPDX-License-Identifier: GPL-2.0-only */
/* Compiled with the existing qdma.c fixtures and pinned kernel extracts. */
int main(void)
{
    struct airoha_eth eth = {.npu = true, .qdma = {{.regs = true}, {.regs = true}}};
    struct tx8_accounting ac = {};
    struct airoha_ppe p = {.eth = &eth, .tx8 = &ac};
    struct airoha_tx8_report report;
    struct airoha_foe_stats64 stats;
    struct airoha_foe_entry copy;
    struct flow_cls_offload tc = {};

    tx8_ppe_counters = true;
    tx8_wifi_counters = true;
    tx8_cdm4_probes = 1;
    tx8_start(&p);

    /* Charge one slot on each side. The probe must never advance TC. */
    for (unsigned n = 0; n < 2; n++) {
        struct airoha_flow_table_entry e = {.hash = 13 + n};
        live = rule(0, 7);
        spin_lock_bh(NULL);
        tx8_claim(&p, &e, &live, e.hash, false);
        spin_unlock_bh(NULL);
        if (n == 1) {
            assert(!e.tx8_group);
            break;
        }
        assert(airoha_tx8_snapshot(&p, e.hash, &copy, &stats, &report));
        assert(!report.valid && report.probe && !strcmp(report.bank, "pending"));
        eth.qdma[0].value[0][0][1] += 9000;
        eth.qdma[0].value[0][1][1] += 9;
        assert(airoha_tx8_snapshot(&p, e.hash, &copy, &stats, &report));
        assert(report.valid && report.probe && stats.packets == 9 && stats.bytes == 9000);
        tx8_flow_delta(&p, &e, &tc);
        assert(!tc.stats.pkts && !tc.stats.bytes);
    }

    /* Fill the remaining slots. Re-reading TC must not double the count. */
    for (unsigned b = 0; b < 2; b++) {
        for (unsigned i = 0; i < 91; i++) {
            struct airoha_flow_table_entry e = {.tx8_port = b + 1, .hash = 100 + b * 100 + i};
            live = rule(5, 1 + b);
            spin_lock_bh(NULL);
            tx8_claim(&p, &e, &live, e.hash, true);
            spin_unlock_bh(NULL);
            if (i == 90) {
                assert(!e.tx8_group);
                break;
            }
            assert(e.tx8_group && e.tx8_banks == BIT(b));
            u8 family = e.tx8_group >> 6, id = e.tx8_group & 63;
            eth.qdma[b].value[family][0][id] += 850;
            eth.qdma[b].value[family][1][id]++;
            assert(airoha_tx8_snapshot(&p, e.hash, &copy, &stats, &report));
            assert(!report.probe && report.valid && stats.packets == 1 && stats.bytes == 850);
            tx8_flow_delta(&p, &e, &tc);
            tx8_flow_delta(&p, &e, &tc);
        }
    }
    assert(tc.stats.pkts == 180 && tc.stats.bytes == 180 * 850);
    airoha_tx8_counter_status(&p, NULL);
    tx8_stop(&p);
    return 0;
}
