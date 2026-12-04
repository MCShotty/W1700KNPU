/* Observe the model's four storage-only TX window registers on the same CPU. */
#include <stdint.h>
#include <string.h>
#include <unicorn/unicorn.h>

struct sample { uint64_t count; uint32_t first, last; };

/* Entry counters only. No guest state, register or instruction is changed. */
struct site { uint64_t hits; uint32_t pc; uc_hook hook; };
static void entry_hit(uc_engine *u,uint64_t pc,uint32_t n,void *opaque)
{
    struct site *s=opaque;
    (void)u;(void)pc;(void)n;++s->hits;
}
int watch_entry(uc_engine *u,struct site *s)
{
    if(!s->pc || (s->pc&1) || s->hits || s->hook)return -1;
    return uc_hook_add(u,&s->hook,UC_HOOK_CODE,entry_hit,s,s->pc,s->pc);
}
int unwatch_entry(uc_engine *u,struct site *s)
{
    if(!s->hook)return -1;
    int r=uc_hook_del(u,s->hook);
    if(!r)s->hook=0;
    return r;
}
struct txn {
    uc_hook hooks[2];
    struct sample values[4][2];
    uint64_t digest;
    uint32_t bad, width;
};

static void sample(uc_engine *u, uc_mem_type kind, uint64_t address, int n, int64_t value, void *opaque)
{
    struct txn *s=opaque;
    unsigned i, wr=kind==UC_MEM_WRITE;
    uint32_t v=value;
    switch (address) {
    case 0x1fc08030: i=0; break;
    case 0x1fc08034: i=1; break;
    case 0x1fc48030: i=2; break;
    case 0x1fc48034: i=3; break;
    default: goto bad;
    }
    if (n!=4 || (!wr && uc_mem_read(u,address,&v,4)!=UC_ERR_OK)) goto bad;
    struct sample *r=&s->values[i][wr];
    if (!r->count) r->first=v;
    ++r->count; r->last=v;
    s->digest=(s->digest^(address<<32)^((uint64_t)wr<<31)^v)*1099511628211ull;
    return;
bad:
    s->bad=address; s->width=n; uc_emu_stop(u);
}

int start_register_watch(uc_engine *u,struct txn *s)
{
    s->digest=14695981039346656037ull;
    for (unsigned i=0;i<2;i++) {
        uint64_t base=i ? 0x1fc48000 : 0x1fc08000;
        int rc=uc_hook_add(u,&s->hooks[i],UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,sample,s,base,base+4095);
        if (rc) { if(i) uc_hook_del(u,s->hooks[0]); return rc; }
    }
    return UC_ERR_OK;
}

int end_register_watch(uc_engine *u,struct txn *s)
{
    int a=uc_hook_del(u,s->hooks[0]),b=uc_hook_del(u,s->hooks[1]);
    return a ? a : b;
}

/* MMIO-backed variant: normal RAM loads never enter a memory hook. */
struct port { uint32_t addr, mode; struct sample rw[2]; };
struct device;
struct page { struct device *owner; uint32_t base, active, words[1024]; };
struct device {
    struct port ports[32];
    struct page pages[5];
    uint32_t count,bad,width;
    uint64_t digest;
};

static struct port *port(uc_engine *cpu, struct page *p, uint64_t off, unsigned size, unsigned wr)
{
    struct device *d=p->owner;
    uint32_t a=p->base+(uint32_t)off;
    for (unsigned i=0;i<d->count;i++)
        if (d->ports[i].addr==a && size==4 && (d->ports[i].mode & (1u<<wr))) return &d->ports[i];
    d->bad=a;d->width=size;uc_emu_stop(cpu);return NULL;
}
static void mark(struct device *d,struct port *p,unsigned wr,uint32_t v)
{
    struct sample *r=&p->rw[wr];
    if (!r->count) r->first=v;
    ++r->count;r->last=v;
    d->digest=(d->digest^((uint64_t)p->addr<<32)^((uint64_t)wr<<31)^v)*1099511628211ull;
}
static uint64_t get(uc_engine *u,uint64_t off,unsigned n,void *user)
{
    struct page *p=user;struct port *r=port(u,p,off,n,0);if (!r) return 0;
    if (r->addr==0x1ec0c000) p->words[off/4]=0; /* original model's W1C readback */
    uint32_t v=p->words[off/4];mark(p->owner,r,0,v);return v;
}
static void put(uc_engine *u,uint64_t off,unsigned n,uint64_t v,void *user)
{
    struct page *p=user;struct port *r=port(u,p,off,n,1);if (!r) return;
    p->words[off/4]=(uint32_t)v;mark(p->owner,r,1,(uint32_t)v);
}
int unmap_devices(uc_engine *u,struct device *d)
{
    for(unsigned i=0;i<5;i++) {
        struct page *p=&d->pages[i];if(!p->active)continue;
        if (uc_mem_unmap(u,p->base,4096) || uc_mem_map(u,p->base,4096,UC_PROT_READ|UC_PROT_WRITE) ||
            uc_mem_write(u,p->base,p->words,4096))return -1;
        p->active=0;
    }
    return 0;
}
int map_devices(uc_engine *u,struct device *d)
{
    static const uint32_t bases[5]={0x1ec03000,0x1ec0c000,0x0c200000,0x1fc08000,0x1fc48000};
    if (!d->count || d->count>32)return -1;
    d->digest=14695981039346656037ull;
    for(unsigned i=0;i<5;i++) {
        struct page *p=&d->pages[i];p->owner=d;p->base=bases[i];
        if(uc_mem_read(u,p->base,p->words,4096)||uc_mem_unmap(u,p->base,4096)||
           uc_mmio_map(u,p->base,4096,get,p,put,p))return -1;
        p->active=1;
    }
    return 0;
}
