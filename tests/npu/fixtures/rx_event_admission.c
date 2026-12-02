/* Host fixture: provider functions and lifetime declarations come from the selected tree. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "cold-rx-event.h"
#include "cold-setup.h"
#include "control-client.h"

typedef uint32_t u32;
typedef uint64_t u64, dma_addr_t;
struct device { int tag; };
struct list_head { void *next, *prev; };
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define SZ_8M (8u << 20)
#define IS_ALIGNED(x, n) (!((x) & ((n) - 1)))
#define upper_32_bits(x) ((x) >> 32)
#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))
#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t, m)))
#define GFP_KERNEL 1
#include "fields.inc"

struct airoha_npu { struct device *dev; };
struct npu_linux_control_snapshot {
	struct { struct { u32 nonce_lo, nonce_hi, serial; } base; } client;
	u32 descriptor_gets, descriptor_arena, txbuf_enrolled, txbuf_steps, rx_event, rx_event_steps;
};
struct control { struct npu_linux_control_snapshot snap; };
struct airoha_npu_priv {
	struct airoha_npu npu;
	struct airoha_npu_dma_lifetime *dma_lifetime;
	struct control wlan_control;
	unsigned wlan_session_lock;
	int wlan_session_error;
	bool checked_pair, native_published;
	u64 boot_identity;
	u32 native_plan[NPU_EN7581_7996_PLAN_REGIONS][2];
};
static struct device endpoint, dma;
static struct airoha_npu_priv priv;
static struct airoha_npu_dma_lifetime life;
static char entry, ring, mailbox[NPU_NUM_CORES], sentinel;
static const dma_addr_t event_dma = 0x90000000;
static bool no_entry, no_dma, timeout_bind, wrong_echo, closed, entry_owned;
static unsigned entries, coherent, binds, statuses, frees, locks;
static struct airoha_npu_wlan_queue_mem out;

static void mutex_lock(unsigned *l) { assert(l == &priv.wlan_session_lock && !*l); ++*l; ++locks; }
static void mutex_unlock(unsigned *l) { assert(l == &priv.wlan_session_lock && *l == 1); --*l; }
#define lockdep_assert_held(l) assert(*(l) == 1)
static void held(void) { assert(priv.wlan_session_lock == 1); }
static void *kvzalloc(size_t n, int flags) {
	held(); assert(n && flags == GFP_KERNEL && !entry_owned); ++entries;
	entry_owned = !no_entry; return entry_owned ? &entry : NULL;
}
static void kvfree(void *p) { held(); assert(p == &entry && entry_owned); entry_owned = false; ++frees; }
static void *dma_alloc_coherent(struct device *dev, size_t n, dma_addr_t *addr, int flags) {
	held(); assert(dev == &dma && n && flags == GFP_KERNEL); ++coherent;
	if (no_dma) return NULL;
	*addr = event_dma; return &ring;
}
static int airoha_npu_wlan_session_snapshot(struct airoha_npu_priv *p, bool parked) {
	held(); assert(p == &priv && parked); return 0;
}
static void npu_linux_control_snapshot(struct control *c, struct npu_linux_control_snapshot *s) {
	held(); *s = c->snap;
}
static int npu_linux_control_exchange(struct control *c, enum npu_control_operation op) {
	held(); assert(op == NPU_CONTROL_STATUS); ++statuses; ++c->snap.client.base.serial; return 0;
}
static int npu_linux_control_cold_exchange(struct control *c, const struct npu_bootstrap_packet *cmd, u32 *value) {
	held(); assert(cmd->header == NPU_COLD_BIND_HEADER);
	if (binds < NPU_NUM_CORES) {
		assert(cmd->api == NPU_COLD_BIND_DMA_API + binds && cmd->value == life.buffers[binds].addr);
		++c->snap.txbuf_enrolled;
	} else {
		assert(binds == NPU_NUM_CORES && cmd->api == NPU_COLD_BIND_RX_EVENT_API && cmd->value == event_dma);
		if (timeout_bind) { ++binds; return -ETIMEDOUT; }
		c->snap.rx_event = cmd->value + (wrong_echo ? 16 : 0);
	}
	++binds; *value = cmd->value; ++c->snap.client.base.serial; return 0;
}
static void npu_linux_control_close(struct control *c) { held(); assert(c == &priv.wlan_control); closed = true; }
#include "provider.inc"

static const unsigned n = NPU_COLD_RX_EVENT_COUNT, stride = NPU_COLD_RX_EVENT_STRIDE, esize = 40;
static void reset(void) {
	priv = (struct airoha_npu_priv){ .npu.dev=&dma, .dma_lifetime=&life, .checked_pair=true,
		.native_published=true, .boot_identity=99 };
	life = (struct airoha_npu_dma_lifetime){ .dev=&dma, .endpoint=&endpoint, .endpoint_bound=true, .exposed=true,
		.boot_identity=99, .nonce_lo=7, .nonce_hi=11, .bound_serial=17, .endpoint_base=0x20000000,
		.endpoint_bytes=0x100000 };
	priv.wlan_control.snap.client.base.nonce_lo=7; priv.wlan_control.snap.client.base.nonce_hi=11;
	priv.wlan_control.snap.client.base.serial=17;
	for (unsigned i=0; i<NPU_NUM_CORES; i++) { life.buffers[i].buf=&mailbox[i]; life.buffers[i].addr=0x82000000u+4096*i; }
	for (unsigned i=0; i<NPU_EN7581_7996_PLAN_REGIONS; i++) { priv.native_plan[i][0]=0x84000000u+65536*i; priv.native_plan[i][1]=4096; }
	out=(struct airoha_npu_wlan_queue_mem){&sentinel, 123, &sentinel};
	no_entry=no_dma=timeout_bind=wrong_echo=closed=entry_owned=false;
	entries=coherent=binds=statuses=frees=locks=0;
}
static int alloc(bool event, unsigned count, size_t width) {
	int err=airoha_npu_wlan_alloc_queue_mem(&priv.npu,&endpoint,&dma,count,width,esize,event,&out);
	assert(!priv.wlan_session_lock);
	if (err) assert(out.desc == &sentinel && out.dma_addr == 123 && out.entry == &sentinel);
	return err;
}
static void recorded(unsigned at, size_t prior, bool event) {
	struct airoha_npu_retained_queue_mem *q=&life.queue_mem[at];
	assert(life.queue_mem_count == at+1 && life.queue_mem_bytes == prior+n*(stride+esize));
	assert(entry_owned && out.entry == &entry && out.desc == &ring && out.dma_addr == event_dma);
	assert(q->mem.entry == &entry && q->mem.desc == &ring && q->mem.dma_addr == event_dma);
	assert(q->entry_bytes == n*esize && q->desc_bytes == (event ? 0 : n*stride));
	assert(!closed && (!event || (life.rx_published && life.rx_serial && binds == NPU_NUM_CORES+1)));
}
static void event_entry_pressure(bool admitted) {
	reset(); no_entry=true; assert(alloc(true,n,stride) == -ENOMEM);
	assert(entries == 1 && !life.queue_mem_count && !life.queue_mem_bytes && !entry_owned && !closed);
	assert(life.rx_published == !admitted && life.rx_attempted == !admitted);
	assert(binds == (admitted ? 0 : NPU_NUM_CORES+1) && coherent == !admitted);
	no_entry=false;
	if (admitted) { assert(alloc(true,n,stride) == 0); recorded(0,0,true); assert(locks == 2); }
	else assert(alloc(true,n,stride) == -EBUSY);
}
static void budgets(bool admitted) {
	const size_t cost=n*(stride+esize);
	for (unsigned by_bytes=0; by_bytes<2; by_bytes++) {
		reset(); life.queue_mem_count=by_bytes ? 0 : NPU_WLAN_MAX_QUEUE_MEM;
		life.queue_mem_bytes=by_bytes ? NPU_WLAN_MAX_QUEUE_BYTES-cost+1 : 0;
		struct airoha_npu_dma_lifetime prior=life;
		assert(alloc(true,n,stride) == -ENOSPC && !entries && !closed);
		assert(!memcmp(prior.queue_mem,life.queue_mem,sizeof(life.queue_mem)));
		assert(life.queue_mem_count == prior.queue_mem_count && life.queue_mem_bytes == prior.queue_mem_bytes);
		assert(life.rx_published == !admitted && coherent == !admitted);
		if (admitted) assert(!binds && !statuses && !life.rx_attempted);
	}
	reset(); life.queue_mem_count=NPU_WLAN_MAX_QUEUE_MEM-1; life.queue_mem_bytes=NPU_WLAN_MAX_QUEUE_BYTES-cost;
	assert(!alloc(true,n,stride)); recorded(NPU_WLAN_MAX_QUEUE_MEM-1,NPU_WLAN_MAX_QUEUE_BYTES-cost,true);
}
static void bind_errors(bool admitted) {
	for (unsigned fault=0; fault<3; fault++) {
		reset(); no_dma=fault==0; timeout_bind=fault==1; wrong_echo=fault==2;
		int expected=no_dma ? -ENOMEM : timeout_bind ? -ETIMEDOUT : -EPROTO;
		assert(alloc(true,n,stride) == expected && closed && priv.wlan_session_error == expected);
		assert(entries == admitted && frees == admitted && !entry_owned && coherent == 1);
		assert(life.rx_attempted && !life.rx_published && !life.queue_mem_count && !life.queue_mem_bytes);
		assert(life.rx_event.buf == (no_dma ? NULL : &ring) && binds == (no_dma ? 0 : NPU_NUM_CORES+1));
		assert(alloc(true,n,stride) == expected && coherent == 1);
	}
}
int main(int argc, char **argv) {
	assert(argc == 2);
	bool admitted=!strcmp(argv[1],"admitted");
	event_entry_pressure(admitted); budgets(admitted); bind_errors(admitted);
	reset(); assert(alloc(true,32,stride) == -EINVAL && !coherent && !entries && !binds);
	reset(); assert(!alloc(false,n,stride)); recorded(0,0,false);
	reset(); no_dma=true; assert(alloc(false,n,stride) == -ENOMEM && frees == 1 && !entry_owned && !closed);
	reset(); priv.checked_pair=false; assert(alloc(true,n,stride) == AIROHA_NPU_WLAN_QUEUE_MANAGED && !locks);
	reset(); void *buf=NULL; dma_addr_t addr=0;
	assert(!airoha_npu_wlan_alloc_rx_event_session(&priv.npu,&endpoint,&dma,n,stride,&buf,&addr));
	assert(buf == &ring && addr == event_dma && life.rx_published && !entries && !life.queue_mem_count && locks == 1);
	assert(airoha_npu_wlan_alloc_rx_event_session(&priv.npu,&endpoint,&dma,n,stride,&buf,&addr) == -EBUSY);
	puts(admitted ? "admission before publication: passed" : "legacy late admission: observed");
}
