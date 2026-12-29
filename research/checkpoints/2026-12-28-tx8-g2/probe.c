/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile with the qdma.c fixtures and the pinned kernel debugfs formatter. */
int main(void)
{
    static struct tx8_g2_counter probes[TX8_G2_MAX];
    struct airoha_eth eth = {.npu = true, .qdma = {{.regs = true}, {.regs = true}}};
    struct tx8_accounting ac = {.g2 = {probes, NULL}};
    struct airoha_ppe p = {.eth = &eth, .tx8 = &ac};
    struct flow_cls_offload tc = {};

    tx8_ppe_counters = tx8_g2_first = true;
    tx8_g2_probes = 4;
    tx8_start(&p);
    for (u32 i = 1; i <= 5; i++) {
        struct airoha_flow_table_entry e = {.hash = i, .tx8_port = 1};
        struct airoha_tx8_report report;
        struct airoha_foe_stats64 stats = {};
        struct airoha_foe_entry copy;

        live = rule(i & 1 ? 0 : 5, 1);
        spin_lock_bh(NULL);
        tx8_claim(&p, &e, &live, i, false);
        spin_unlock_bh(NULL);
        if (i < 5) {
            assert(e.tx8_group == (TX8_G2_KEY | i));
            if (i == 1 || i == 3) {
                eth.qdma[0].value[2][0][i] = 100;
                eth.qdma[0].value[2][1][i] = 1;
            }
            if (i == 2 || i == 3) {
                eth.qdma[0].value[2][0][64+i] = 200;
                eth.qdma[0].value[2][1][64+i] = 2;
            }
        } else {
            assert(e.tx8_group == 1);
            eth.qdma[0].value[0][0][1] = 400;
            eth.qdma[0].value[0][1][1] = 4;
        }
        assert(airoha_tx8_snapshot(&p, i, &copy, &stats, &report));
        assert(report.valid == (i == 1 || i == 2 || i == 5));
        tx8_flow_delta(&p, &e, &tc);
        tx8_flow_delta(&p, &e, &tc);
        assert(tc.stats.pkts == (i < 5 ? 0 : 4));
        assert(tc.stats.bytes == (i < 5 ? 0 : 400));
        printf("%05x BND IP 5T orig=fixture", i);
        format_report(&p, report, stats);
    }
    airoha_tx8_counter_status(&p, NULL);
    tx8_stop(&p);
    return 0;
}
