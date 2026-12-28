/* SPDX-License-Identifier: GPL-2.0-only */
/* Use the same synthetic register and flow fixtures as the portable replay. */
#include "g2_direct_cases.h"

static void emit(struct binding *item, unsigned slot)
{
    struct airoha_tx8_report report;
    struct airoha_foe_stats64 totals = {};
    struct airoha_foe_entry copy;
    struct flow_cls_offload tc = {};

    live = item->row;
    assert(airoha_tx8_snapshot(&direct_ppe, item->owner.hash, &copy, &totals, &report));
    printf("%05x BND IP 5T orig=redaction-test", slot);
    format_report(&direct_ppe, report, totals);
    tc_read(item, &tc);
    tc_read(item, &tc);
    assert(tc.stats.pkts == totals.packets && tc.stats.bytes == totals.bytes);
}

int main(void)
{
    struct binding active[126];

    reset_direct(3);
    qualify(0);
    tx8_g2_first = true;
    for (unsigned i = 0; i < 126; i++) {
        active[i] = bind_wired(0, 100+i);
        assert(wire_tag(&active[i]) == i+1);
        add_count(0, 2, i+1, i+1, 100*(i+1));
    }
    emit(&active[0], 1);
    emit(&active[64], 2);
    emit(&active[125], 3);

    /* The 127th flow falls back to G0. */
    struct binding normal = bind_wired(0, 405);
    assert(wire_tag(&normal) == 0 && normal.owner.tx8_group == 1);
    add_count(0, 0, 1, 3, 512);
    emit(&normal, 4);

    /* An unexpected high count while the low tag is selected fails WAN.
     * Its ordinary G0 flow must remain observable and valid. */
    struct binding reference = bind_wired(1, 333);
    assert(wire_tag(&reference) == 1);
    add_count(1, 0, 1, 12, 600);
    add_count(1, 2, 65, 12, 600);
    emit(&reference, 5);
    assert(!tx8_g2_ready(&direct_ac, 1) && tx8_g2_ready(&direct_ac, 0));
    airoha_tx8_counter_status(&direct_ppe, NULL);
    tx8_stop(&direct_ppe);
    return 0;
}
