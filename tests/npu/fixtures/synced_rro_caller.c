/* Execute the unmodified MT7996 RRO initializer; framework, DMA placement and MMIO are modeled. */
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rro-wire.h"

typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint16_t __le16;
typedef uint64_t dma_addr_t;
typedef int spinlock_t;
struct work_struct { int dummy; };
struct list_head { void *next, *prev; };
#define GENMASK(h,l) ((UINT32_MAX << (l)) & (UINT32_MAX >> (31-(h))))
#define FIELD_PREP(mask,value) (((uint32_t)(value) << __builtin_ctz(mask)) & (mask))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define cpu_to_le32(x) htole32(x)
#define GFP_KERNEL 1
#include "caller-geometry.inc"

struct mtk_wed_device {
    bool active;
    struct { struct { dma_addr_t addr_elem_phys[MT7996_RRO_ADDR_ELEM_LEN]; } ind_cmd; } wlan;
};
struct mt76_dev {
    void *dma_dev;
    enum mt76_hwrro_mode hwrro_mode;
    struct { struct mtk_wed_device wed; } mmio;
    struct { bool hold; } npu_dma;
};
struct mt7996_dev {
    struct mt76_dev mt76;
#include "caller-members.inc"
};

static struct mt7996_dev board;
static struct npu_rro_plan plan;
static struct npu_rro_lifetime owner;
static uint32_t dmas[NPU_RRO_MAX_EXTENTS], seq, emitted, first_publish, allocated_at_first;
static void *backing[NPU_RRO_MAX_EXTENTS];
static uint32_t lengths[NPU_RRO_MAX_EXTENTS], pubs, hardware, dma_init, alloc_calls;
static const char *mode;
static unsigned fail_at;
static bool failed;

static bool mt7996_has_hwrro(struct mt7996_dev *dev) { assert(dev == &board); return true; }
static bool mt76_npu_device_active(struct mt76_dev *dev) { assert(dev == &board.mt76); return true; }
static bool mtk_wed_device_active(struct mtk_wed_device *w) { return w->active; }
static bool mtk_wed_get_rx_capa(struct mtk_wed_device *w) { return w->active; }
static bool is_mt7996(struct mt76_dev *dev) { assert(dev == &board.mt76); return true; }
static bool fault(const char *kind, unsigned ordinal) {
    if (!strcmp(mode,kind) && fail_at == ordinal) { failed = true; return true; }
    return false;
}
static void emit(struct npu_rro_wire_message *m, const void *prefill, uint32_t bytes) {
    struct npu_rro_wire_packet wire;
    m->sequence = ++seq;
    m->plan = plan;
    assert(!npu_rro_wire_encode(&wire,sizeof(wire),m));
    emitted++;
    if (!strcmp(mode,"trace")) {
        uint32_t hdr[] = {0x31435252,seq,m->operation,m->ordinal,bytes,sizeof(owner)};
        assert(fwrite(hdr,sizeof(hdr),1,stdout)==1 && fwrite(&wire,sizeof(wire),1,stdout)==1 &&
               fwrite(&owner,sizeof(owner),1,stdout)==1);
        if (bytes) assert(fwrite(prefill,bytes,1,stdout)==1);
    }
}
static int mt76_npu_rro_open(struct mt76_dev *dev,u32 profile,const dma_addr_t *tx,unsigned count) {
    assert(dev==&board.mt76 && profile==plan.profile && count==6 && !emitted);
    for (unsigned i=0;i<count;i++) assert(tx[i]==plan.tx[i].address);
    if (fault("open",0)) return -EOPNOTSUPP;
    assert(!npu_rro_open(&owner,&plan));
    struct npu_rro_wire_message m={.operation=NPU_RRO_WIRE_OPEN};
    emit(&m,NULL,0);
    return 0;
}
static int mt7996_npu_rro_reset_init(struct mt7996_dev *dev) {
    assert(dev->npu_rro_owned && emitted==1);
    return fault("worker",0) ? -ENOMEM : 0;
}
static int mt76_npu_rro_alloc(struct mt76_dev *dev,u32 role,u32 index,u32 bytes,void **buf,dma_addr_t *addr) {
    u32 slot=owner.allocated;
    struct npu_rro_wire_message m={.operation=NPU_RRO_WIRE_ENROLL,.ordinal=slot};
    assert(dev==&board.mt76 && board.npu_rro_owned && slot<NPU_RRO_MAX_EXTENTS && !failed);
    assert(!npu_rro_extent_geometry(plan.profile,slot,&m.extent));
    assert(m.extent.role==role && m.extent.index==index && m.extent.bytes==bytes);
    alloc_calls++;
    if (fault("alloc",slot)) return -ENOMEM;
    m.extent.cpu_lo=0x10000000u+slot*0x20000u;
    m.extent.cpu_hi=1;
    m.extent.dma_lo=dmas[slot];
    assert(!npu_rro_enroll(&owner,&plan,&m.extent));
    *buf=backing[slot]=calloc(1,bytes);
    assert(*buf);
    *addr=dmas[slot]; lengths[slot]=bytes;
    emit(&m,NULL,0);
    return 0;
}
static int mt76_npu_rro_publish(struct mt76_dev *dev,u32 ordinal) {
    struct npu_rro_wire_message m={.operation=NPU_RRO_WIRE_PUBLISH,.ordinal=ordinal};
    uint32_t slot=ordinal==NPU_RRO_BLOCKS ? npu_rro_extent_count(plan.profile)-1 :
                  ordinal+(plan.profile==NPU_RRO_V3 ? 2u : 0u);
    assert(dev==&board.mt76 && board.npu_rro_owned && ordinal==pubs && !failed &&
           slot<owner.allocated && backing[slot]);
    if (!pubs) { first_publish=seq+1; allocated_at_first=owner.allocated; }
    for (uint32_t i=0;i<lengths[slot];i++)
        assert(((uint8_t *)backing[slot])[i] == (i%8==7 ? 0xff : 0));
    if (fault("publish",ordinal)) return -EIO;
    assert(!npu_rro_publish_begin(&owner,&plan,ordinal,&m.ticket,&m.command));
    assert(!npu_rro_publish_complete(&owner,&plan,ordinal,m.ticket,0));
    emit(&m,backing[slot],lengths[slot]); pubs++;
    if (ordinal==NPU_RRO_BLOCKS) {
        memset(&m,0,sizeof(m)); m.operation=NPU_RRO_WIRE_HARDWARE;
        assert(!npu_rro_hardware_begin(&owner,&plan));
        emit(&m,NULL,0);
    }
    return 0;
}
static void *dmam_alloc_coherent(void *dev,size_t n,dma_addr_t *addr,int flags) {
    (void)dev; (void)n; (void)addr; (void)flags; abort();
}
static void mt76_npu_send_txrx_addr(struct mt76_dev *dev,u32 cmd,u32 i,dma_addr_t dma,u32 a,u32 b) {
    (void)dev;(void)cmd;(void)i;(void)dma;(void)a;(void)b;abort();
}
static void mt7996_rro_hw_init(struct mt7996_dev *dev) {
    assert(dev==&board && !failed && owner.hardware_exposed && pubs==NPU_RRO_PUBLICATIONS);
    hardware++;
}
static int mt7996_dma_rro_init(struct mt7996_dev *dev) {
    assert(dev==&board && hardware==1 && !failed);
    dma_init++;
    return 0;
}
#include "caller-production.inc"

int main(int argc,char **argv) {
    uint32_t n,start;
    assert(argc==3);
    mode=argv[1]; fail_at=(unsigned)strtoul(argv[2],NULL,10);
    assert(fread(&plan,sizeof(plan),1,stdin)==1 && fread(&start,sizeof(start),1,stdin)==1 &&
           fread(&n,sizeof(n),1,stdin)==1 && n && n<=NPU_RRO_MAX_EXTENTS &&
           n==npu_rro_extent_count(plan.profile) && fread(dmas,sizeof(*dmas),n,stdin)==n && getchar()==EOF);
    seq=start;
    board.mt76.npu_dma.hold=true;
    board.mt76.hwrro_mode=plan.profile==NPU_RRO_V3 ? MT76_HWRRO_V3 : MT76_HWRRO_V3_1;
    board.mt76.mmio.wed.active=plan.profile==NPU_RRO_V3_1_WED;
    for (unsigned i=0;i<ARRAY_SIZE(board.npu_txd_addr);i++) board.npu_txd_addr[i]=plan.tx[i].address;
    int rc=mt7996_wed_rro_init(&board);
    if (!strcmp(mode,"trace") || !strcmp(mode,"check")) {
        assert(!rc && !failed && owner.allocated==n && pubs==129 && hardware==1 && dma_init==1 &&
               emitted==1+n+129+1 && allocated_at_first==(plan.profile==NPU_RRO_V3 ? 3u : 1u));
    } else {
        assert(failed && rc<0 && hardware==0 && dma_init==0);
        if (!strcmp(mode,"open")) assert(rc==-EOPNOTSUPP && !board.npu_rro_owned && !emitted);
        if (!strcmp(mode,"worker")) assert(rc==-ENOMEM && board.npu_rro_owned && emitted==1);
        if (!strcmp(mode,"alloc")) assert(rc==-ENOMEM && alloc_calls==fail_at+1 && owner.allocated==fail_at);
        if (!strcmp(mode,"publish")) assert(rc==-EIO && pubs==fail_at);
    }
    if (strcmp(mode,"trace"))
        printf("{\"rc\":%d,\"enrolled\":%u,\"published\":%u,\"first_publish_sequence\":%u,"
               "\"allocated_at_first\":%u,\"hardware_calls\":%u,\"dma_init_calls\":%u,\"frames\":%u}\n",
               rc,owner.allocated,pubs,first_publish,allocated_at_first,hardware,dma_init,emitted);
    for (unsigned i=0;i<n;i++) free(backing[i]);
    return fflush(stdout)!=0;
}
