/* Translate only the selected pure array comparison. Both owner checks,
 * original credit stores, native readbacks and mailbox return remain RV32. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unicorn/unicorn.h>
#include <unicorn/riscv.h>
#include "cold-txdone.h"
#include "scan-alias.inc"
#include "geometry.inc"

#define API __attribute__((visibility("default")))
enum { PRE=0x840d4e9a, POST=0x840d5104, READER=0x840d5124, OWNER=0x840d8674, PLAN=0x840ddb40, WORDS=20998 };
_Static_assert(sizeof(struct npu_cold_txdone_plan)==136 && sizeof(struct npu_cold_txdone_state)==13512,"RV32 layout");
_Static_assert(offsetof(struct npu_cold_txdone_state,occupied)==0x10c8,"RV32 occupied table");

struct bounds { uint32_t event,check,packet,temp,skb,stack_lo,stack_hi; };
struct stats { uint64_t attempted,native,translated,fallback,words,misses; uint32_t bad,pending; };
struct geomstat { uint64_t native,translated,refused;uint32_t pending,expected,sp,ra; };
struct region { uint32_t base,n; unsigned char *data; };
struct witness {
    struct bounds b;struct stats z;uc_hook hooks[3];uint32_t sp;uint64_t native_reads;
    struct npu_cold_txdone_state state;struct npu_cold_txdone_plan copy,held;
    struct region areas[11];uint64_t reads;unsigned last;uint32_t check;
    struct geomstat geometry;uc_hook ghooks[2];
    unsigned char bytes[8192+1024+4096+16384+16384+16];
};

static int word(uc_engine *u,uint32_t a,uint32_t *v) { return !uc_mem_read(u,a,v,4); }
static int reg(uc_engine *u,int id,uint32_t *v) { return !uc_reg_read(u,id,v); }
static int inside(uint32_t a,uint32_t n,uint32_t lo,uint32_t hi)
{ return a>=lo && a<hi && n<=hi-a; }

static int fetch(void *opaque,uint32_t a,uint32_t n,uint32_t *v)
{
    struct witness *w=opaque;
    if ((n!=1 && n!=2 && n!=4) || (a&(n-1)))return 0;
    for(unsigned j=0;j<11;j++){
        unsigned i=(j+w->last)%11;struct region *s=&w->areas[i];
        if(a<s->base || n>s->n || a-s->base>s->n-n)continue;
        *v=0;memcpy(v,s->data+(a-s->base),n);w->reads++;w->last=i;return 1;
    }
    return 0;
}
static int matches(npu_cold_txdone_read_fn fn,void *ctx,uint32_t a,uint32_t n,uint32_t expected)
{ uint32_t v;return fn(ctx,a,n,&v) && v==expected; }
static int compare(struct witness *w)
{
    const struct npu_cold_txdone_state *s=&w->state;
    const struct npu_cold_txdone_plan *p=&w->copy;
    npu_cold_txdone_read_fn read=fetch;void *opaque=w;
    uint32_t i,free_id=0,ring,check,packet;
#include "scan-body.inc"
    return w->reads==WORDS;
}

/* These are ordinary RAM views belonging to one stopped hart and stopped ARM
 * caller. Never pre-read a peripheral or fall back to a previously good image. */
static int snapshot(uc_engine *u,struct witness *w)
{
    uint32_t s5,s6,s7,s8,sp,opaque;
    if(!reg(u,UC_RISCV_REG_S5,&s5)||!reg(u,UC_RISCV_REG_S6,&s6)||!reg(u,UC_RISCV_REG_S7,&s7)||
       !reg(u,UC_RISCV_REG_S8,&s8)||!reg(u,UC_RISCV_REG_SP,&sp)||s5!=READER||s6!=1||s8!=OWNER||
       !inside(sp,84,w->b.stack_lo,w->b.stack_hi)||!word(u,sp+80,&opaque)||opaque!=OWNER||
       !(inside(s7,136,0x84000000,0x84110000)||inside(s7,136,w->b.stack_lo,w->b.stack_hi))||
       uc_mem_read(u,OWNER,&w->state,sizeof(w->state))||uc_mem_read(u,s7,&w->copy,136)||
       uc_mem_read(u,PLAN,&w->held,136)||memcmp(&w->copy,&w->held,136)||
       memcmp(&w->state.plan,&w->copy,136)||w->state.active||w->state.fault||w->state.epoch!=1||
       w->state.magic!=NPU_COLD_TXDONE_MAGIC)return 0;
    const struct npu_cold_txdone_plan *p=&w->copy;
    uint32_t bases[]={npu_cold_rx_event_value(p->prior.ring),p->ids_pool,p->temporary,
        npu_cold_rx_event_value(p->prior.prior.boot.region[NPU_BOOT_TXCHECK].base),p->skb_queue,
        0x3e902a7c,0x3e902cf4,0x3e901bb4,0x3e901b94,0x3e903974,0x3e9046fa};
    const unsigned widths[]={8192,1024,4096,16384,16384,2,4,2,2,4,1};
    if(bases[0]!=w->b.event||bases[1]!=NPU_COLD_TXDONE_IDS_POOL||bases[2]!=w->b.temp||
       bases[3]!=w->b.check||bases[4]!=w->b.skb||p->prior.prior.boot.region[NPU_BOOT_PKT].base!=w->b.packet||
       !inside(bases[2],4096,0x3e800000,0x3e878000)||!inside(bases[4],57344,0x3e800000,0x3e878000))return 0;
    size_t at=0;
    for(unsigned i=0;i<11;i++){
        if(at+widths[i]>sizeof w->bytes)return 0;
        w->areas[i]=(struct region){bases[i],widths[i],w->bytes+at};
        if(uc_mem_read(u,bases[i],w->bytes+at,widths[i]))return 0;
        at+=widths[i];
    }
    w->reads=0;w->last=0;w->sp=sp;w->check=bases[3];
    return compare(w);
}
static void stop(uc_engine *u,struct witness *w,uint32_t why)
{ w->z.bad=why;uc_emu_stop(u); }
static void observe(uc_engine *u,uint64_t pc,uint32_t size,void *opaque)
{
    (void)size;struct witness *w=opaque;uint32_t v,sp,owner;
    if(pc==READER){if(w->z.pending==1)w->native_reads++;return;}
    if(pc==POST){
        if(w->z.pending==1){
            if(w->native_reads!=WORDS||!reg(u,UC_RISCV_REG_SP,&sp)||sp!=w->sp||
               !word(u,sp,&v)||v!=w->check||!word(u,sp+4,&v)||v!=OWNER+0x10c8||
               !word(u,sp+24,&v)||v!=1){stop(u,w,1);return;}
            w->z.native++;
        }
        w->z.pending=0;return;
    }
    if(w->z.pending){stop(u,w,2);return;}
    w->z.attempted++;
    if(!snapshot(u,w)){w->z.fallback++;return;} /* native loop determines every mismatch */
    if(!w->z.native){w->native_reads=0;w->z.pending=1;return;}
    /* Recreate the three loop locals. The original successor reloads its
     * arguments and executes complete(); no response or return is assigned. */
    v=1;owner=OWNER+0x10c8;sp=w->sp;
    if(uc_mem_write(u,sp,&w->check,4)||uc_mem_write(u,sp+4,&owner,4)||uc_mem_write(u,sp+24,&v,4)){
        stop(u,w,3);return;
    }
    v=POST;w->z.pending=2;
    if(uc_reg_write(u,UC_RISCV_REG_PC,&v)){stop(u,w,4);return;}
    w->z.translated++;w->z.words+=w->reads;
}
API void *start_scan(uc_engine *u,const struct bounds *b)
{
    struct witness *w=calloc(1,sizeof(*w));if(!w)return NULL;w->b=*b;
    const uint32_t pcs[]={PRE,POST,READER};
    for(unsigned i=0;i<3;i++)if(uc_hook_add(u,&w->hooks[i],UC_HOOK_CODE,observe,w,pcs[i],pcs[i])){
        while(i)uc_hook_del(u,w->hooks[--i]);
        free(w);return NULL;
    }
    return w;
}
API void scan_stats(struct witness *w,struct stats *s){*s=w->z;}
/* This predicate reads only one plain 116-byte plan and a scalar. Recompute
 * from this call's bytes; a changed/invalid plan is never a cached success. */
static void geometry(uc_engine *u,uint64_t pc,uint32_t size,void *opaque)
{
    (void)size;struct witness *w=opaque;struct geomstat *g=&w->geometry;
    uint32_t p,n,sp,ra,answer,ret=0x84042d4a;struct npu_cold_txbuf_plan plan;
    if(pc==0x84042d4c){
        if(!g->pending)return;
        if(!reg(u,UC_RISCV_REG_SP,&sp)||!reg(u,UC_RISCV_REG_RA,&ra)||!reg(u,UC_RISCV_REG_A0,&answer)||
           sp!=g->sp||ra!=g->ra||answer!=g->expected){stop(u,w,5);return;}
        g->native++;g->pending=0;return;
    }
    if(w->z.pending==1)return; /* the native reference sweep stays fully native */
    if(g->pending){stop(u,w,6);return;}
    if(!reg(u,UC_RISCV_REG_A0,&p)||!reg(u,UC_RISCV_REG_A1,&n)||!reg(u,UC_RISCV_REG_SP,&sp)||
       !reg(u,UC_RISCV_REG_RA,&ra)||!(inside(p,sizeof plan,0x84000000,0x84110000)||
       inside(p,sizeof plan,w->b.stack_lo,w->b.stack_hi))||uc_mem_read(u,p,&plan,sizeof plan)){g->refused++;return;}
    answer=npu_cold_txbuf_dma_valid(&plan,n);
    if(!answer || !g->native){
        if(!answer)g->refused++;
        g->sp=sp;g->ra=ra;g->expected=answer;g->pending=1;return;
    }
    if(uc_reg_write(u,UC_RISCV_REG_A2,&answer)||uc_reg_write(u,UC_RISCV_REG_PC,&ret)){stop(u,w,7);return;}
    g->translated++;
}
API int watch_geometry(uc_engine *u,struct witness *w)
{
    const uint32_t pcs[]={0x84042c04,0x84042d4c};
    for(unsigned i=0;i<2;i++)if(uc_hook_add(u,&w->ghooks[i],UC_HOOK_CODE,geometry,w,pcs[i],pcs[i])){
        while(i){--i;uc_hook_del(u,w->ghooks[i]);w->ghooks[i]=0;}
        return -1;
    }
    return 0;
}
API void geometry_stats(struct witness *w,struct geomstat *s){*s=w->geometry;}
API int end_scan(uc_engine *u,struct witness *w)
{
    int bad=0;for(unsigned i=0;i<3;i++)if(uc_hook_del(u,w->hooks[i]))bad=1;
    for(unsigned i=0;i<2;i++)if(w->ghooks[i]&&uc_hook_del(u,w->ghooks[i]))bad=1;
    free(w);return bad;
}
