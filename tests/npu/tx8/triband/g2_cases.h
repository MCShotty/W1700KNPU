/* SPDX-License-Identifier: GPL-2.0-only */
/* Selected driver helpers with synthetic counters. Nothing runs on a board. */
void check_g2(void)
{
    static struct tx8_g2_bank extra[2];
    struct airoha_eth eth = {.npu=true, .qdma={{.regs=true},{.regs=true}}};
    struct airoha_qdma *q = eth.qdma;
    struct tx8_accounting ac = {};
    struct airoha_ppe p = {.eth=&eth, .tx8=&ac};
    struct airoha_flow_table_entry e;
    struct airoha_foe_stats64 v;
    struct airoha_tx8_report r;
    struct flow_cls_offload f = {};

    assert(!tx8_g2_probes && !tx8_g2_first && !tx8_g2_limit());
    tx8_g2_probes=UINT32_MAX;
    assert(tx8_g2_limit()==62);
    for (u32 policy=0; policy<16; policy++) {
        ac=(struct tx8_accounting){.g2={&extra[0],&extra[1]}};
        q[0].cfg=0x100 | policy;
        q[1].cfg=BIT(31) | policy;
        tx8_start(&p);
        unsigned allowed=policy & BIT(3) ? 0 : 7 & ~policy;
        assert(ac.enabled[0]==allowed && !ac.enabled[1]);
        assert(q[0].cfg==(0x100 | policy | (allowed ? BIT(31) : 0)));
        assert(q[1].cfg==(BIT(31) | policy));
        tx8_stop(&p);
        assert(q[0].cfg==(0x100 | policy) && q[1].cfg==(BIT(31) | policy));
    }

    q[0].cfg=q[1].cfg=0;
    ac=(struct tx8_accounting){.g2={&extra[0],&extra[1]}};
    tx8_start(&p);
    /* Regular G0/G1 allocations are exhausted first. Additional bindings
     * use disjoint pairs 1/65 .. 62/126 without changing the meter or MTU.
     */
    for (unsigned b=0; b<2; b++) {
        for (unsigned i=0; i<154; i++) {
            e=(struct airoha_flow_table_entry){.tx8_port=b+1,.hash=1000*b+i};
            live=rule((unsigned[]){0,1,4,5}[i%4],b+1);
            u32 prior=*tx8_ib2(&live);
            spin_lock_bh(NULL);
            tx8_claim(&p,&e,&live,e.hash,false);
            if (i<91) {
                assert(e.tx8_group && !(e.tx8_group & TX8_G2_KEY));
                assert(!*tx8_meter(&live) && !ac.g2_used[b]);
            } else if (i<153) {
                unsigned id=i-90;
                assert(e.tx8_group==(TX8_G2_KEY | (64+id)) && e.tx8_banks==BIT(b));
                assert(*tx8_ib2(&live)==(prior | AIROHA_FOE_IB2_PORT_AG));
                assert(*tx8_meter(&live)==((64+id)<<9));
                assert(tx8_entry_key(&live,*tx8_ib2(&live))==e.tx8_group);
                assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&r));
                assert(r.family==2 && r.probe && r.id==64+id && !strcmp(r.observed,"pending"));
                /* Model each possible silicon interpretation independently. */
                unsigned observed=id+(b ? 64 : 0);
                q[b].value[2][0][observed]+=0x100000000ULL+i;
                q[b].value[2][1][observed]+=i;
                assert(tx8_sample(&p,e.hash,&live,NULL,&v,&r));
                assert(!strcmp(r.observed,b ? "high" : "low"));
                assert(v.bytes==0x100000000ULL+i && v.packets==i);
                assert(!tx8_sample(&p,e.hash,&live,&e,&v,NULL));
                live.data[64]^=1;
                assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&r));
                live.data[64]^=1;
            } else {
                assert(!e.tx8_group && *tx8_ib2(&live)==prior && !*tx8_meter(&live));
            }
            spin_unlock_bh(NULL);
            if (i>=91) {
                unsigned n=q[b].selects;
                tx8_flow_delta(&p,&e,&f);
                assert(!f.stats.pkts && !f.stats.bytes && q[b].selects==n);
            }
        }
        assert(ac.g2_used[b]==62);
    }
    assert(ac.full==2);
    tx8_stop(&p);

    memset(extra,0,sizeof(extra));
    ac=(struct tx8_accounting){.g2={&extra[0],&extra[1]}};
    tx8_g2_first=true;
    tx8_g2_probes=1;
    tx8_start(&p);
    spin_lock_bh(NULL);
    for (int i=0;i<7;i++) {
        e=(struct airoha_flow_table_entry){.tx8_port=i==6 ? 0 : 1,.hash=500+i};
        live=rule(0,i==6 ? FE_PSE_PORT_CDM4 : 1);
        if (i==0) live.ipv4.data &= ~AIROHA_FOE_SHAPER_ID;
        if (i==1) live.ipv4.data |= AIROHA_FOE_TUNNEL;
        if (i==2) live.ipv4.l2.meter=0xffff0000;
        if (i==3) live.ipv4.l2.meter=1;
        if (i==4) live.ipv4.l2.meter=(65<<9);
        u32 meter=live.ipv4.l2.meter, route=live.ipv4.data;
        tx8_claim(&p,&e,&live,e.hash,i==5);
        assert(!(e.tx8_group&TX8_G2_KEY) && !ac.g2_used[0]);
        assert(live.ipv4.l2.meter==meter && live.ipv4.data==route);
        tx8_release(&p,&e,false);
    }
    live=rule(5,1);
    e=(struct airoha_flow_table_entry){.tx8_port=1,.hash=90};
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==193 && ac.g2_used[0]==1);
    struct airoha_flow_table_entry normal={.tx8_port=1,.hash=91};
    struct airoha_foe_entry fallback=rule(0,1);
    tx8_claim(&p,&normal,&fallback,normal.hash,false);
    assert(normal.tx8_group==1 && !*tx8_meter(&fallback));
    q[0].value[2][0][65]+=80;
    assert(!tx8_sample(&p,90,&live,NULL,&v,&r));
    q[0].value[2][1][65]++;
    assert(tx8_sample(&p,90,&live,NULL,&v,&r) && v.bytes==80 && v.packets==1);
    q[0].value[2][1][1]++;
    assert(!tx8_sample(&p,90,&live,NULL,&v,&r));
    assert(!strcmp(r.observed,"ambiguous") && ac.g2_ambiguous==1);
    tx8_release(&p,&e,false);
    assert(extra[0].slots[65].retired && ac.g2_used[0]==0);

    live=rule(5,1);
    tx8_claim(&p,&e,&live,90,false);
    assert(e.tx8_group==194);
    q[0].value[2][0][2]=0;
    assert(!tx8_sample(&p,90,&live,NULL,&v,&r));
    assert(!strcmp(r.observed,"reset") && extra[0].slots[66].retired);
    tx8_release(&p,&e,false);
    live=rule(0,1);
    tx8_claim(&p,&e,&live,90,false);
    assert(e.tx8_group==195);
    tx8_release(&p,&e,true);
    assert(extra[0].slots[67].retired && !ac.g2_used[0]);
    /* Failed second baseline cannot publish a partial pair. */
    q[0].fail_at=q[0].selects+7;
    live=rule(0,1);
    tx8_claim(&p,&e,&live,90,false);
    assert(!e.tx8_group && !ac.g2_used[0] && !ac.enabled[0] && !*tx8_meter(&live));
    assert(ac.timeouts==1 && ac.enabled[1]==7);
    spin_unlock_bh(NULL);
    tx8_stop(&p);
    /* A policy change during a read invalidates it. Never overwrite
     * someone else's configuration on teardown. */
    ac=(struct tx8_accounting){.g2={NULL,&extra[1]}};
    tx8_start(&p);
    assert(ac.enabled[0]==3 && ac.enabled[1]==7);
    spin_lock_bh(NULL);
    q[1].flip_at=q[1].selects+2;
    live=rule(0,2);
    e.tx8_port=2;
    tx8_claim(&p,&e,&live,90,false);
    assert(ac.policy_changes==1 && !ac.enabled[1] && !e.tx8_group);
    spin_unlock_bh(NULL);
    tx8_stop(&p);
    assert(q[1].cfg==(BIT(31)|BIT(1)));
    q[1].cfg=0;
    /* Active G2-only bindings must also block bank migration. */
    memset(extra,0,sizeof(extra));
    ac=(struct tx8_accounting){.g2={&extra[0],&extra[1]}};
    tx8_start(&p);
    spin_lock_bh(NULL);
    e=(struct airoha_flow_table_entry){.tx8_port=1,.hash=450};
    live=rule(0,1);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==193);
    tx8_release(&p,&e,false);
    assert(!ac.g2_used[0]);
    live=rule(0,1);
    tx8_claim(&p,&e,&live,e.hash,false);
    assert(e.tx8_group==193 && !tx8_sample(&p,e.hash,&live,NULL,&v,&r));
    spin_unlock_bh(NULL);
    airoha_tx8_migrate(&p);
    assert(ac.migrated);
    spin_lock_bh(NULL);
    assert(!tx8_sample(&p,e.hash,&live,NULL,&v,&r));
    spin_unlock_bh(NULL);
    tx8_stop(&p);
}
