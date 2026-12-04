/* Repeat the already-qualified constructor, observing each publication at its
 * real shared DMA pointer. Non-effect memory is page-protected for this IRQ. */
#include <stdlib.h>
#include <string.h>
#include "observe.c"

struct change { uint64_t a; size_t bytes; uint32_t old; };
struct run { struct scope *s; uint32_t xlo,xhi; };
struct window { struct scope *s; uint32_t base; unsigned char *buf; };

static void counted(uc_engine *u,uint64_t a,uint32_t n,void *ctx)
{
    struct run *r=ctx;struct scope *s=r->s;
    s->blocks++;s->halfwords+=n/2;
    if (!n || (a|n)&1 || s->halfwords>160000000) {fail(u,s,1,a,n);return;}
    if (r->xlo<=a && a+n<=r->xhi)return;
    for (unsigned i=0;i<s->count;i++) {
        struct span p=s->spans[i];
        if ((p.mode&X) && p.lo<=a && a+n<=p.hi) {r->xlo=p.lo;r->xhi=p.hi;return;}
    }
    fail(u,s,1,a,n);
}

static int event(uc_engine *u,struct window *w,uint64_t off,unsigned n,uint32_t v,int wr)
{
    struct scope *s=w->s;
    uint32_t k=s->cursor,b=s->base,clear=s->bytes==65536 ? 16384 : 0,sign=s->bytes/8;
    uint32_t a=w->base+(uint32_t)off, want,width,expected;int write;
    uint32_t end=2+2*clear+2*sign;
    if(k>end)goto bad;
    if(k==0||k==1||k==end){want=s->table;width=4;write=k==0;expected=b;}
    else if(k<2+clear){want=b+4*(k-2);width=4;write=1;expected=0;}
    else if(k<2+clear+2*sign){uint32_t j=k-2-clear;want=b+7+8*(j%sign);width=1;write=j<sign;expected=255;}
    else {uint32_t j=k-2-clear-2*sign;want=b+4*j;width=4;write=0;expected=j&1?0xff000000u:0;}
    if(a!=want||width!=n||wr!=write||v!=expected)goto bad;
    s->cursor++;return 1;
bad:
    fail(u,s,4,a,n);return 0;
}
static uint64_t get_effect(uc_engine *u,uint64_t off,unsigned n,void *ctx)
{
    struct window *w=ctx;uint32_t v=0;
    size_t limit=w->base==w->s->base?w->s->bytes:4096;
    if((n!=1&&n!=4)||off>limit-n){fail(u,w->s,2,w->base+off,n);return 0;}
    memcpy(&v,w->buf+off,n);event(u,w,off,n,v,0);return v;
}
static void put_effect(uc_engine *u,uint64_t off,unsigned n,uint64_t v,void *ctx)
{
    struct window *w=ctx;uint32_t val=v;
    if(event(u,w,off,n,val,1))memcpy(w->buf+off,&val,n);
}
static uint32_t page(const struct scope *s,uint64_t a,uint32_t old)
{
    uint32_t mode=0;
    for(unsigned i=0;i<s->count;i++)
        if(a<s->spans[i].hi && s->spans[i].lo<a+4096)mode|=s->spans[i].mode;
    return mode&old;
}
static void deny_store(uc_engine *u,uc_mem_type t,uint64_t a,int n,int64_t v,void *ctx)
{
    (void)t;(void)v;
    if(!allowed(ctx,a,n,W))fail(u,ctx,2,a,n);
}
int watch_publication(uc_engine *u,struct scope *s,uint32_t start,uint32_t until,void *direct,size_t bytes)
{
    if(!direct||bytes!=s->bytes||(bytes!=8192&&bytes!=65536)||s->base%4096||s->table%4||
       s->reset_delta_plus_one||s->count>32||!s->count||s->cursor||s->fault||s->blocks)return -1;
    uc_mem_region *regions=NULL;uint32_t count=0;
    if(uc_mem_regions(u,&regions,&count))return -2;
    size_t pages=0;
    for(unsigned i=0;i<count;i++)pages+=(regions[i].end-regions[i].begin+1)/4096;
    if(!pages||pages>65536){uc_free(regions);return -2;}
    struct change *changes=calloc(pages,sizeof(*changes));if(!changes){uc_free(regions);return -2;}
    size_t nc=0;unsigned nh=0;uc_hook hooks[128];int rc=-3,mapped=0;
    uint32_t table=s->table&~4095u;unsigned char saved[4096];
    struct window tab={s,table,saved},dma={s,s->base,direct};struct run flow={s,0,0};
    for(unsigned i=0;i<count;i++) {
        uc_mem_region r=regions[i];uint64_t lo=r.begin;uint32_t mode=page(s,lo,r.perms);
        for(uint64_t a=lo+4096;a<=r.end+1;a+=4096) {
            uint32_t next=a<=r.end?page(s,a,r.perms):8;
            if(next!=mode){
                if(mode!=r.perms){
                    if(uc_mem_protect(u,lo,a-lo,mode))goto done;
                    changes[nc++]=(struct change){lo,a-lo,r.perms};
                }
                lo=a;mode=next;
            }
        }
    }
    if(uc_mem_read(u,table,saved,4096)||uc_mem_unmap(u,table,4096))goto done;
    mapped=1;
    if(uc_mmio_map(u,table,4096,get_effect,&tab,put_effect,&tab))goto done;
    mapped=2;
    if(uc_mem_unmap(u,s->base,bytes))goto done;
    mapped=3;
    if(uc_mmio_map(u,s->base,bytes,get_effect,&dma,put_effect,&dma))goto done;
    mapped=4;
    if(uc_hook_add(u,&hooks[nh],UC_HOOK_BLOCK,counted,&flow,1,0))goto done;
    nh++;
    /* An ELF data/BSS boundary can share a page with code or constants.
     * Do not write a neighboring immutable interval even transiently. */
    for(unsigned i=0;i<s->count;i++){
        struct span v=s->spans[i];if(v.mode&W)continue;
        for(uint64_t p=v.lo&~4095u;p<v.hi;p+=4096){
            if(!(page(s,p,7)&W)||p==table)continue;
            uint64_t lo=p>v.lo?p:v.lo,hi=p+4096<v.hi?p+4096:v.hi;
            if(nh==128||uc_hook_add(u,&hooks[nh],UC_HOOK_MEM_WRITE,deny_store,s,lo,hi-1))goto done;
            nh++;
        }
    }
    uc_ctl_flush_tb(u);
    rc=uc_emu_start(u,start,until,25000000,0);
done:
    while(nh)if(uc_hook_del(u,hooks[--nh]))rc=-4;
    if(mapped==4&&uc_mem_unmap(u,s->base,bytes))rc=-5;
    if(mapped>=3&&uc_mem_map_ptr(u,s->base,bytes,UC_PROT_READ|UC_PROT_WRITE,direct))rc=-5;
    if(mapped>=2&&uc_mem_unmap(u,table,4096))rc=-5;
    if(mapped>=1&&(uc_mem_map(u,table,4096,UC_PROT_READ|UC_PROT_WRITE)||uc_mem_write(u,table,saved,4096)))rc=-5;
    while(nc){struct change v=changes[--nc];if(uc_mem_protect(u,v.a,v.bytes,v.old))rc=-6;}
    uc_ctl_flush_tb(u);free(changes);uc_free(regions);return rc;
}
