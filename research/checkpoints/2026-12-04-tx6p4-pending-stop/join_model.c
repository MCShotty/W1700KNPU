/* Native source concurrency test. Kernel services are modeled, not the NPU device. */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

typedef uint32_t u32;
enum mt76_txq_id { BE };
struct sk_buff { int unused; };
struct mt76_wcid { int unused; };
struct ieee80211_sta { int unused; };
struct mt76_queue_regs { u32 base, size, cpu_idx, dma_idx; };
struct mt76_npu_irq { unsigned long requested, blocked; int line[2], error; bool running, closing; };
struct airoha_npu { void *regmap; };
struct mt76_dev {
    struct { struct mt76_npu_irq npu_irq; struct airoha_npu *npu; pthread_mutex_t irq_lock; } mmio;
    struct { bool hold; } npu_dma;
    pthread_mutex_t mutex;
};
struct mt76_queue { u32 wed_regs, head, flags; uint16_t *emi_cpu_idx; };
struct mt76_phy { struct mt76_dev *dev; };
static struct mt76_dev dev;
static struct airoha_npu provider;
static struct mt76_queue queue = { .wed_regs = 0x30d0a0, .head = 1, .flags = 1 };
static struct mt76_phy phy = { &dev };
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int epoch, readers[2], irq_active, joins, graces, irq_wait, rcu_wait, ready, go, stop_done;
static int contention, published, attempts, returned, mode, write_result, enables, ordinary;
static _Thread_local int depth, entered, in_irq_lock, in_dev_mutex, stopper;

#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BIT(n) (1ul << (n))
#define READ_ONCE(a) (a)
#define wmb() atomic_thread_fence(memory_order_seq_cst)
#define rcu_dereference(a) (a)
#define rcu_dereference_protected(a,b) (a)
static void lockdep_assert_held(pthread_mutex_t *l) { assert(l==&dev.mutex && in_dev_mutex); }
#define mt76_queue_is_npu_tx(q) ((q)->flags==1)
#define mt76_queue_is_emi(q) ((q)->flags==2)
#define cpu_to_le16(v) (v)
#define Q_WRITE(q,field,v) ((void)(q),(void)(v),++ordinary)
#define signal_all() assert(!pthread_cond_broadcast(&cv))
#define take() assert(!pthread_mutex_lock(&m))
#define drop() assert(!pthread_mutex_unlock(&m))
#define until(x) do { while (!(x)) assert(!pthread_cond_wait(&cv,&m)); } while(0)

static void irq_lock(pthread_mutex_t *l)
{
    assert(!in_irq_lock);
    int ret=pthread_mutex_trylock(l);
    if (ret) {
        assert(ret==EBUSY);
        if (stopper) { take(); contention=1; signal_all(); drop(); }
        assert(!pthread_mutex_lock(l));
    }
    in_irq_lock=1;
}
#define spin_lock_irqsave(l,f) do { (f)=0; irq_lock(l); } while(0)
#define spin_unlock_irqrestore(l,f) do { assert(in_irq_lock && !(f)); in_irq_lock=0; assert(!pthread_mutex_unlock(l)); } while(0)

static void rcu_read_lock(void)
{
    if (depth++) return;
    take(); entered=epoch; readers[entered]++; drop();
}
static void rcu_read_unlock(void)
{
    assert(depth>0);
    if (--depth) return;
    take(); assert(readers[entered]>0); readers[entered]--; signal_all(); drop();
}
static void synchronize_rcu(void)
{
    assert(!in_irq_lock && !depth && in_dev_mutex);
    take(); int old=epoch;epoch^=1;graces++;
    if (readers[old]) { rcu_wait=1; signal_all(); }
    until(!readers[old]); drop();
}
static void synchronize_irq(int irq)
{
    assert(!in_irq_lock && !depth && in_dev_mutex && irq==70+joins);
    take(); joins++;
    if (irq==71 && irq_active) { irq_wait=1;signal_all();until(!irq_active); }
    drop();
}
static void disable_irq_nosync(int irq) { assert(in_irq_lock && irq>=70 && irq<=71); }
static int airoha_npu_wlan_irq_mask(struct airoha_npu *p,unsigned q)
{ assert(p==&provider && in_irq_lock && q<2); enables&=~(1<<q);return 0; }
static int airoha_npu_wlan_irq_read(struct airoha_npu *p,unsigned q,u32 *v)
{ assert(p==&provider && in_irq_lock && q<2);*v=0;return 0; }
static int airoha_npu_wlan_irq_ack(struct airoha_npu *p,unsigned q,u32 v)
{ assert(p==&provider && in_irq_lock && q<2 && !v);return 0; }
static int regmap_write(void *p,u32 reg,u32 v)
{
    assert(p==&provider && reg==queue.wed_regs+8 && v==1 && in_irq_lock && depth);
    take();attempts++;
    if (mode==2) { ready=1;signal_all();until(go); }
    drop();return write_result;
}

int mt76_npu_io_admit(struct mt76_dev *);
static int __mt76_dma_tx_queue_skb(struct mt76_phy *p,struct mt76_queue *q,enum mt76_txq_id id,
                                   struct sk_buff *b,struct mt76_wcid *w,struct ieee80211_sta *s)
{
    (void)id;(void)b;(void)w;(void)s;assert(p==&phy && q==&queue);
    int err=mt76_npu_io_admit(p->dev);
    if (err) return err;
    take();if (mode==1) { ready=1;signal_all();until(go); } published++;drop();return 0;
}

#include "selected.inc"

static void *produce(void *unused)
{
    (void)unused;
    if (mode==1) {
        assert(!mt76_dma_tx_queue_skb(&phy,&queue,BE,NULL,NULL,NULL));
        take();until(stop_done);drop();
    }
    mt76_dma_kick_queue(&dev,&queue);return NULL;
}
static void *stop_cpu(void *unused)
{
    (void)unused;stopper=1;
    assert(!pthread_mutex_lock(&dev.mutex));in_dev_mutex=1;
    returned=mt76_npu_disable_irqs(&dev);
    in_dev_mutex=0;assert(!pthread_mutex_unlock(&dev.mutex));
    take();stop_done=1;signal_all();drop();return NULL;
}
int main(int argc,char **argv)
{
    assert(argc==2);mode=atoi(argv[1]);assert(mode>=1 && mode<=3);
    assert(!pthread_mutex_init(&dev.mutex,NULL) && !pthread_mutex_init(&dev.mmio.irq_lock,NULL));
    dev.mmio.npu=&provider;provider.regmap=&provider;dev.npu_dma.hold=true;enables=3;
    struct mt76_npu_irq *q=&dev.mmio.npu_irq;q->requested=3;q->running=true;q->line[0]=70;q->line[1]=71;
    if (mode==3) {
        write_result=-EIO;mt76_dma_kick_queue(&dev,&queue);mt76_dma_kick_queue(&dev,&queue);
        assert(!q->running && q->error==-EIO && attempts==1 && !enables && mt76_npu_io_admit(&dev)==-EIO);
        puts("uncertain-write-held");return 0;
    }
    pthread_t tx,stop;irq_active=mode==1;assert(!pthread_create(&tx,NULL,produce,NULL));
    take();until(ready);drop();assert(!pthread_create(&stop,NULL,stop_cpu,NULL));
    take();
    if (mode==1) {
        until(irq_wait || rcu_wait || stop_done);assert(irq_wait && !stop_done && !published);
        irq_active=0;signal_all();until(rcu_wait || stop_done);assert(rcu_wait && !stop_done && !published);
    } else {
        until(contention || stop_done);assert(contention && !stop_done && attempts==1);
    }
    go=1;signal_all();drop();assert(!pthread_join(tx,NULL) && !pthread_join(stop,NULL));
    assert(stop_done && !returned && !enables && joins==2 && graces==1 && !q->running && q->blocked==3);
    assert(mt76_dma_tx_queue_skb(&phy,&queue,BE,NULL,NULL,NULL)==-ESHUTDOWN);
    mt76_dma_kick_queue(&dev,&queue);
    assert(attempts==(mode==2) && published==(mode==1) && !ordinary && !depth && !readers[0] && !readers[1]);
    puts(mode==1?"admitted-publisher-joined":"earlier-doorbell-ordered");return 0;
}
