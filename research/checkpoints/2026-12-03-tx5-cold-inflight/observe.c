/* Bounded observer for the real RV32 RRO mailbox. Does not substitute guest instructions. */
#include <stdint.h>
#include <stdlib.h>
#include <unicorn/unicorn.h>
#include <unicorn/riscv.h>

struct span { uint32_t base, bytes; };
struct scope {
    uint32_t request, pool, adm, broker, veneer, binding, lo_sp, hi_sp;
    uint32_t table, pointer, base, bytes, retire;
    struct span executable[12], writable[12];
};
struct counts {
    uint64_t blocks, veneer, binding, request_reads, request_writes, table_reads, table_writes, dma_reads, dma_writes;
    uint64_t ack_writes, ack_reads, response_writes, plic_completions, retire;
    uint32_t fault, address, pc, min_sp;
};
struct observer {
    uc_engine *u;
    struct scope s;
    struct counts c;
    uc_hook hk[2];
};
static int in(uint64_t a, unsigned n, uint32_t b, uint32_t z)
{
    return z && a >= b && a+n <= (uint64_t)b+z;
}
static int any(uint64_t a, unsigned n, const struct span v[12])
{
    for (unsigned i=0;i<12 && v[i].bytes;i++) if (in(a,n,v[i].base,v[i].bytes)) return 1;
    return 0;
}
static void fault(struct observer *o,uint32_t kind,uint64_t a)
{
    if (!o->c.fault) {
        o->c.fault=kind; o->c.address=(uint32_t)a;
        uint64_t pc=0;
        uc_reg_read(o->u,UC_RISCV_REG_PC,&pc);
        o->c.pc=(uint32_t)pc;
    }
    uc_emu_stop(o->u);
}
static void block(uc_engine *u,uint64_t a,uint32_t n,void *ctx)
{
    struct observer *o=ctx;
    uint64_t sp=0;
    if (!any(a,n,o->s.executable) || in(0x8400fc2c,1,a,n) || in(0x8400e084,1,a,n))
        return fault(o,1,a);
    if (uc_reg_read(u,UC_RISCV_REG_SP,&sp) || sp<o->s.lo_sp || sp>o->s.hi_sp)
        return fault(o,2,a);
    if (sp<o->c.min_sp) o->c.min_sp=sp;
    o->c.blocks++;
    o->c.veneer+=in(o->s.veneer,1,a,n);
    o->c.binding+=in(o->s.binding,1,a,n);
    o->c.retire+=in(o->s.retire,1,a,n);
}
static void access_mem(uc_engine *u,uc_mem_type t,uint64_t a,int n,int64_t val,void *ctx)
{
    struct observer *o=ctx;
    int w=t==UC_MEM_WRITE;
    if (a==0x1ec0c000 && n==4) {
        if (w && val==1 && !o->c.ack_writes) { o->c.ack_writes++; return; }
        if (!w && o->c.ack_writes==1 && !o->c.ack_reads) {
            uint32_t cleared=0;
            if (uc_mem_write(u,a,&cleared,sizeof(cleared))) return fault(o,9,a);
            o->c.ack_reads++; return;
        }
        return fault(o,9,a);
    }
    if (in(a,n,o->s.request,256)) {
        if (w) o->c.request_writes++; else o->c.request_reads++;
        return;
    }
    int table=in(a,n,0x3e901fdc,128*4) || in(a,n,0x3e90458c,4);
    if (table || in(a,n,o->s.pool,16u<<20)) {
        uint64_t irq=8;
        uint32_t active=0,inflight=0;
        if (!o->s.bytes) return fault(o,3,a);
        if (uc_reg_read(u,UC_RISCV_REG_MSTATUS,&irq) || (irq&8) ||
            uc_mem_read(u,o->s.adm+4,&active,4) || active!=1 ||
            uc_mem_read(u,o->s.broker+8,&inflight,4) || inflight!=1) return fault(o,4,a);
        if (table) {
            if (n!=4 || a!=o->s.table || (w && (uint32_t)val!=o->s.pointer)) return fault(o,5,a);
            if (w) o->c.table_writes++; else o->c.table_reads++;
        } else {
            if (!in(a,n,o->s.base,o->s.bytes) || (n!=1 && n!=4) || a%(unsigned)n ||
                (n==1 && ((a-o->s.base)%8!=7 || (w && (uint8_t)val!=255))) ||
                (n==4 && w && (o->s.bytes!=65536 || val!=0))) return fault(o,6,a);
            if (w) o->c.dma_writes++; else o->c.dma_reads++;
        }
        return;
    }
    if (any(a,n,o->s.writable)) return;
    if (a==0x1ec0c03c && n==4 && (!w || val==7 || val==3)) {
        if (w) o->c.response_writes++;
        return;
    }
    /* The original common ISR completes PLIC source (mailbox index 8 + 1). */
    if (a==0x0c200004 && n==4 && w && val==9 && o->c.response_writes==1 &&
        !o->c.plic_completions) { o->c.plic_completions++; return; }
    if (!w && (in(a,n,0x84000000,0x201000) || in(a,n,0x3e900000,0x8000) ||
               in(a,n,0x1ec0c030,16))) return;
    fault(o,w?7:8,a);
}
int watch_begin(uc_engine *u,const struct scope *s,void **out)
{
    struct observer *o=calloc(1,sizeof(*o));
    if (!o) return -1;
    o->u=u; o->s=*s; o->c.min_sp=UINT32_MAX;
    if (uc_hook_add(u,&o->hk[0],UC_HOOK_BLOCK,block,o,1,0)) { free(o); return -2; }
    if (uc_hook_add(u,&o->hk[1],UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access_mem,o,1,0)) {
        uc_hook_del(u,o->hk[0]); free(o); return -3;
    }
    *out=o; return 0;
}
void watch_scope(void *ctx,const struct scope *s)
{
    struct observer *o=ctx;
    o->s=*s; o->c=(struct counts){.min_sp=UINT32_MAX};
}
void watch_read(void *ctx,struct counts *c) { *c=((struct observer *)ctx)->c; }
void watch_end(void *ctx)
{
    struct observer *o=ctx;
    uc_hook_del(o->u,o->hk[1]); uc_hook_del(o->u,o->hk[0]); free(o);
}
