/* SPDX-License-Identifier: GPL-2.0-only */
/* Host sanitizer coverage for the exact G2 helpers shipped in the patch.
 * Simulated traffic is injected into register indices, independently of
 * the driver's tag decoder, so masking bit 6 must break these checks.
 */
static struct airoha_eth direct_eth;
static struct tx8_g2_bank direct_banks[2];
static struct tx8_accounting direct_ac;
static struct airoha_ppe direct_ppe;

struct binding {
    struct airoha_flow_table_entry owner;
    struct airoha_foe_entry row;
};

static void reset_direct(unsigned mask)
{
    tx8_ppe_counters = true;
    tx8_wifi_counters = false;
    tx8_g2_first = false;
    tx8_g2_probes = 0;
    tx8_g2_direct = mask;
    direct_eth = (struct airoha_eth){.npu=true, .qdma={{.regs=true},{.regs=true}}};
    memset(direct_banks, 0, sizeof(direct_banks));
    direct_ac = (struct tx8_accounting){.g2={&direct_banks[0],&direct_banks[1]}};
    direct_ppe = (struct airoha_ppe){.eth=&direct_eth, .tx8=&direct_ac};
    tx8_start(&direct_ppe);
}

static struct binding bind_wired(unsigned bank, unsigned hash)
{
    const u32 format[] = {0, 1, 4, 5};
    struct binding item = {
        .owner = {.tx8_port=1+bank, .hash=hash, .tx8_generation=direct_ac.generation},
        .row = rule(format[hash%4], bank+1)
    };
    item.row.ipv4.tuple[0] = hash;
    item.row.ipv4.tuple[1] = 0xdecafbad;
    spin_lock_bh(NULL);
    tx8_claim(&direct_ppe, &item.owner, &item.row, hash, false);
    spin_unlock_bh(NULL);
    return item;
}

static void release_wired(struct binding *item, bool uncertain)
{
    spin_lock_bh(NULL);
    tx8_release(&direct_ppe, &item->owner, uncertain);
    spin_unlock_bh(NULL);
}

static unsigned wire_tag(const struct binding *item)
{
    u32 meter;
    memcpy(&meter, item->row.data+0x40, sizeof(meter));
    assert(!(meter & ~GENMASK(15,9)));
    return (meter>>9)&127;
}

static bool debug_read(struct binding *b, struct airoha_foe_stats64 *value,
                       struct airoha_tx8_report *report)
{
    bool ok;
    *report = (struct airoha_tx8_report){};
    spin_lock_bh(NULL);
    ok = tx8_sample(&direct_ppe, b->owner.hash, &b->row, NULL, value, report);
    spin_unlock_bh(NULL);
    return ok;
}

static void tc_read(struct binding *b, struct flow_cls_offload *tc)
{
    live = b->row;
    tx8_flow_delta(&direct_ppe, &b->owner, tc);
}

static void add_count(unsigned bank, unsigned family, unsigned id, u64 pkts, u64 bytes)
{
    struct airoha_qdma *q = &direct_eth.qdma[bank];
    q->value[family][0][id] += bytes;
    q->value[family][1][id] += pkts;
}

static void pass_check(unsigned bank, struct binding *item, unsigned index)
{
    const u8 expected[] = {1,66,63,64,126};
    struct tx8_g2_bank *g = &direct_banks[bank];
    struct airoha_foe_stats64 value;
    struct flow_cls_offload tc = {};
    struct airoha_tx8_report report;
    unsigned key = item->owner.tx8_group, tag = wire_tag(item);
    assert(key && key<128 && tag==expected[index]);
    assert(!(g->passed & BIT(index)));
    assert(debug_read(item, &value, &report) && !value.packets && !value.bytes);
    assert(report.check==tag && !report.probe && !g->fault);
    add_count(bank,key>>6,key&63,5,800);
    add_count(bank,2,tag,5,800);
    assert(debug_read(item, &value, &report) && value.packets==5 && value.bytes==800);
    assert(g->seen & BIT(index));
    tc_read(item, &tc);
    tc_read(item, &tc);
    assert(tc.stats.pkts==5 && tc.stats.bytes==800);
    assert(!(g->passed & BIT(index)));
    add_count(bank,key>>6,key&63,3,400);
    add_count(bank,2,tag,3,400);
    tc_read(item, &tc);
    assert(tc.stats.pkts==8 && tc.stats.bytes==1200);
    assert(!g->fault && (g->passed & BIT(index)));
}

static void qualify(unsigned bank)
{
    struct binding checks[5];
    assert(!tx8_g2_ready(&direct_ac,bank));
    for (unsigned i=0;i<5;i++) {
        checks[i] = bind_wired(bank, 5000+bank*100+i);
        pass_check(bank,&checks[i],i);
        assert(tx8_g2_ready(&direct_ac,bank)==(i==4));
    }
    tx8_g2_first = true;
    struct binding concurrent=bind_wired(bank, 7000+bank);
    assert(wire_tag(&concurrent)==3); /* 1 and 2 still guarded */
    release_wired(&concurrent,false);
    for (unsigned i=0;i<5;i++)
        release_wired(&checks[i],false);
    assert(!direct_banks[bank].busy[0] && !direct_banks[bank].busy[1]);
    assert(!direct_banks[bank].pending && tx8_g2_ready(&direct_ac,bank));
    tx8_g2_first=false;
}

static void test_exact_indices(void)
{
    struct binding items[2][218];
    struct airoha_tx8_report report;
    struct airoha_foe_stats64 totals;
    reset_direct(3);
    qualify(0);
    assert(!tx8_g2_ready(&direct_ac,1));
    qualify(1);
    for (unsigned b=0;b<2;b++) {
        for (unsigned i=0;i<218;i++) {
            unsigned hash=1000*b+i;
            struct binding *item=&items[b][i];
            *item=bind_wired(b,hash);
            unsigned key=item->owner.tx8_group;
            if (i<91) {
                assert(key && key<128 && !wire_tag(item));
            } else if (i<217) {
                unsigned id=i-90;
                assert(key==(128|id) && wire_tag(item)==id);
                assert(FIELD_GET(AIROHA_FOE_IB2_PORT_AG,*tx8_ib2(&item->row))==2047);
                assert(item->owner.tx8_banks==BIT(b));
                assert(!debug_read(item,&totals,&report));
                assert(report.id==id && report.family==2 && !report.probe);
                add_count(b,2,id,hash+1,((u64)(hash+1)<<32)+id);
            } else {
                assert(!key && !wire_tag(item));
                assert(FIELD_GET(AIROHA_FOE_IB2_PORT_AG,*tx8_ib2(&item->row))==31);
            }
        }
        assert(direct_ac.g2_used[b]==126);
        assert(direct_banks[b].busy[0]==UINT64_MAX-1);
        assert(direct_banks[b].busy[1]==(UINT64_MAX>>1));
    }
    assert(direct_ac.full==2);
    /* All IDs are live simultaneously, with different bytes and packets.
     * A query must address only the programmed ID in the correct bank. */
    for (unsigned b=0;b<2;b++) {
        struct airoha_qdma *q=&direct_eth.qdma[b];
        for (unsigned id=1;id<127;id++) {
            struct binding *item=&items[b][90+id];
            u64 packets=item->owner.hash+1;
            u64 bytes=(packets<<32)+id;
            struct flow_cls_offload tc={};
            unsigned before=q->selects, reads=q->g2_reads[id];
            assert(debug_read(item,&totals,&report));
            assert(totals.packets==packets && totals.bytes==bytes);
            assert(report.id==id && report.family==2 && !report.probe && !strcmp(report.observed,"direct"));
            assert(!strcmp(report.bank,b?"wan":"lan"));
            assert(q->selects==before+6 && q->g2_reads[id]==reads+6);
            tc_read(item,&tc);
            tc_read(item,&tc);
            assert(tc.stats.pkts==packets && tc.stats.bytes==bytes);
            add_count(b,2,id,1,92);
            tc_read(item,&tc);
            assert(tc.stats.pkts==packets+1 && tc.stats.bytes==bytes+92);
            assert(!q->g2_reads[0]);
        }
        /* Exercise upper and lower holes while every other ID is busy. */
        for (unsigned n=0;n<126;n++) {
            unsigned id=(n*67+64)%126+1;
            struct binding *item=&items[b][90+id];
            release_wired(item,false);
            assert(!item->owner.tx8_group);
            *item=bind_wired(b,9000+500*b+n);
            assert(wire_tag(item)==id && !debug_read(item,&totals,&report));
            add_count(b,2,id,1,100+id);
            assert(debug_read(item,&totals,&report));
            assert(totals.packets==1 && totals.bytes==100+id);
        }
    }
    /* Unconfirmed invalidation holds the ID. A live reset blocks only
     * the affected bank, while ordinary and opposite-bank reads continue. */
    release_wired(&items[0][155],true);
    struct binding blocked=bind_wired(0,9900);
    assert(!blocked.owner.tx8_group && direct_banks[0].slots[65].retired);
    assert(debug_read(&items[0][91],&totals,&report));
    direct_eth.qdma[0].value[2][1][64]=0;
    assert(!debug_read(&items[0][154],&totals,&report));
    assert(!strcmp(report.observed,"reset") && !tx8_g2_ready(&direct_ac,0));
    assert(!debug_read(&items[0][91],&totals,&report));
    assert(debug_read(&items[0][0],&totals,&report));
    assert(debug_read(&items[1][91],&totals,&report));
    tx8_stop(&direct_ppe);
}

static void test_refusals(void)
{
    struct airoha_tx8_report report;
    struct airoha_foe_stats64 stats;
    /* A conflicting probe budget, invalid mask or unselected bank must
     * leave the G0/G1 pool alone. */
    reset_direct(0);
    tx8_stop(&direct_ppe);
    tx8_g2_direct=1;
    tx8_g2_probes=5;
    assert(tx8_g2_conflict() && !tx8_g2_limit());
    tx8_start(&direct_ppe);
    assert(direct_ac.enabled[0]==3 && direct_ac.enabled[1]==3);
    tx8_stop(&direct_ppe);
    reset_direct(4);
    assert(tx8_g2_conflict() && direct_ac.enabled[0]==3 && direct_ac.enabled[1]==3);
    tx8_stop(&direct_ppe);

    for (unsigned fault=0;fault<7;fault++) {
        reset_direct(1);
        assert(direct_ac.enabled[0]==7 && direct_ac.enabled[1]==3);
        struct binding ctrl=bind_wired(0,101);
        struct binding wan=bind_wired(1,102);
        assert(wire_tag(&ctrl)==1 && !wire_tag(&wan));
        unsigned key=ctrl.owner.tx8_group;
        add_count(0,0,key,3,300);
        switch (fault) {
        case 0: break; /* silent */
        case 1: add_count(0,2,1,2,300); break;
        case 2: add_count(0,2,1,3,299); break;
        case 3: add_count(0,2,65,3,300); break; /* legacy OR */
        case 4:
            add_count(0,2,1,3,300);
            add_count(0,2,65,3,300); /* both registers mirror */
            break;
        case 5: add_count(0,2,1,3,0); break;
        case 6: add_count(0,2,1,0,300); break;
        }
        assert(debug_read(&ctrl,&stats,&report) && stats.packets==3 && stats.bytes==300);
        assert(!tx8_g2_ready(&direct_ac,0) && direct_banks[0].fault);
        assert(!strcmp(direct_banks[0].fault,fault==3 || fault==4 ? "alias" : "mismatch"));
        struct flow_cls_offload tc={};
        tc_read(&ctrl,&tc);
        assert(tc.stats.pkts==3 && tc.stats.bytes==300);
        release_wired(&ctrl,false);
        ctrl=bind_wired(0,103);
        assert(!wire_tag(&ctrl) && ctrl.owner.tx8_group==1);
        tx8_stop(&direct_ppe);
    }

    /* A changing reference must defer the observation. */
    reset_direct(1);
    struct binding moving=bind_wired(0,11);
    struct airoha_qdma *q=&direct_eth.qdma[0];
    q->race_id=1;
    q->race_at=q->selects+7;
    add_count(0,0,1,1,256);
    add_count(0,2,1,1,256);
    assert(debug_read(&moving,&stats,&report) && stats.packets==1);
    assert(!direct_banks[0].seen && !direct_banks[0].fault);
    add_count(0,2,1,1,128);
    assert(debug_read(&moving,&stats,&report) && stats.packets==2);
    assert(direct_banks[0].seen==1 && !direct_banks[0].passed);
    release_wired(&moving,false);
    moving=bind_wired(0,12);
    assert(!direct_banks[0].seen && wire_tag(&moving)==1);
    release_wired(&moving,true);
    assert(!strcmp(direct_banks[0].fault,"ownership"));
    tx8_stop(&direct_ppe);

    /* Check the upper half separately. If bit 6 is stripped, 66 will
     * hit 2 even if 1 was a genuine match. */
    reset_direct(3);
    struct binding low=bind_wired(0,27);
    pass_check(0,&low,0);
    struct binding high=bind_wired(0,28);
    assert(wire_tag(&high)==66);
    add_count(0,0,2,6,384);
    add_count(0,2,2,6,384);
    assert(debug_read(&high,&stats,&report));
    assert(!strcmp(direct_banks[0].fault,"alias"));
    qualify(1);
    assert(tx8_g2_ready(&direct_ac,1) && !tx8_g2_ready(&direct_ac,0));
    tx8_stop(&direct_ppe);

    reset_direct(1);
    qualify(0);
    airoha_tx8_migrate(&direct_ppe);
    assert(!direct_ac.migrated && !tx8_g2_ready(&direct_ac,0));
    moving=bind_wired(0,101);
    assert(moving.owner.tx8_group==1 && wire_tag(&moving)==1);
    airoha_tx8_migrate(&direct_ppe);
    assert(direct_ac.migrated);
    tx8_stop(&direct_ppe);
}

static void test_session_changes(void)
{
    struct airoha_foe_stats64 totals;
    struct airoha_tx8_report report;
    struct flow_cls_offload tc={};
    reset_direct(1);
    qualify(0);
    tx8_stop(&direct_ppe);
    tx8_start(&direct_ppe);
    assert(!tx8_g2_ready(&direct_ac,0));
    qualify(0);

    /* Same bank, same ID, same table slot and tuple, different owner. */
    tx8_g2_first=true;
    struct binding old=bind_wired(0,120);
    struct binding late=old;
    release_wired(&old,false);
    struct binding current=bind_wired(0,120);
    assert(wire_tag(&late)==wire_tag(&current) && wire_tag(&current)==1);
    add_count(0,2,1,3,600);
    tc_read(&late,&tc);
    assert(!tc.stats.pkts);
    release_wired(&late,true);
    assert(direct_ac.g2_used[0]==1 && !direct_banks[0].slots[1].retired);
    tc_read(&current,&tc);
    assert(tc.stats.pkts==3 && tc.stats.bytes==600);
    release_wired(&current,false);
    tx8_stop(&direct_ppe);

    /* A live control also checks for G2 motion while the reference is idle. */
    reset_direct(1);
    old=bind_wired(0,130);
    assert(debug_read(&old,&totals,&report) && !totals.packets);
    add_count(0,2,1,1,100);
    assert(debug_read(&old,&totals,&report) && !totals.packets);
    assert(!strcmp(direct_banks[0].fault,"mismatch"));
    tx8_stop(&direct_ppe);
    tx8_start(&direct_ppe);
    assert(direct_ac.migrated && !direct_ac.enabled[0] && !direct_ac.enabled[1]);

    /* G1 may serve as the independent reference if G0 includes drops. */
    reset_direct(1);
    tx8_stop(&direct_ppe);
    direct_eth.qdma[0].cfg=1;
    tx8_start(&direct_ppe);
    assert(direct_ac.enabled[0]==6);
    qualify(0);
    tx8_g2_first=true;
    current=bind_wired(0,102);
    assert(wire_tag(&current)==1);
    struct airoha_flow_table_entry e={.hash=123,.tx8_port=1,
                                        .tx8_generation=direct_ac.generation};
    live=rule(0,1);
    live.ipv4.l2.meter=1<<9;
    spin_lock_bh(NULL);
    tx8_claim(&direct_ppe,&e,&live,e.hash,false);
    spin_unlock_bh(NULL);
    assert(!tx8_g2_ready(&direct_ac,0) && !strcmp(direct_banks[0].fault,"foreign"));
    assert(!debug_read(&current,&totals,&report));
    tx8_stop(&direct_ppe);

    /* G2 alone cannot validate itself. Do not even arm the bank. */
    reset_direct(1);
    tx8_stop(&direct_ppe);
    direct_eth.qdma[0].cfg=3;
    tx8_start(&direct_ppe);
    assert(!direct_ac.enabled[0] && direct_eth.qdma[0].cfg==3);
    tx8_stop(&direct_ppe);
}

void check_direct(void)
{
    test_exact_indices();
    test_refusals();
    test_session_changes();
}
