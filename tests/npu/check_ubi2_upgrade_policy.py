"""Exercise the ported last-user and token-timeout gates with modeled hardware/kernel calls."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_cold_probe_lifetime import function


PREFIX = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
#define READ_ONCE(x) (x)
#define WARN_ON(x) (x)
#define test_bit(b,s) (*(s) & (1u << (b)))
#define DEV_STATE_QDMA_DETACH 0
#define AIROHA_QDMA_HOST_EN 3u
#define AIROHA_QDMA_HOST_BUSY 12u
#define GLOBAL_CFG_TX_WB_DONE_MASK 16u
#define REG_QDMA_GLOBAL_CFG 0
#define USEC_PER_MSEC 1000
#define dev_warn(...) ((void)0)
struct airoha_eth { unsigned long state; bool owns_qdma; };
struct airoha_qdma { struct airoha_eth *eth; unsigned int open_users; bool blocked; };
static unsigned int hw, started, stopped, reaped, parked;
#define airoha_qdma_set(q,r,v) (++started)
#define airoha_qdma_clear(q,r,v) (++stopped)
#define read_poll_timeout(op,val,cond,...) ((val)=hw, (cond) ? 0 : -1)
static void airoha_qdma_park(struct airoha_qdma *q) { q->blocked=true; ++parked; }
static void airoha_qdma_reap_tx(struct airoha_qdma *q, bool final) { assert(!final && !q->blocked); ++reaped; }

struct list_head { int n; };
struct sk_buff { int dummy; };
struct mt76_txwi_cache { struct list_head list; };
struct mt7996_dev { struct { struct { bool hold; } npu_dma; int tx_worker; } mt76; };
#define LIST_HEAD(n) struct list_head n = {0}
#define MT7996_TOKEN_SKB_TIMEOUT 1
static unsigned int token_sweeps;
#define mt76_tx_token_reclaim(d,list,t) (++token_sweeps, false)
#define list_empty(p) (!(p)->n)
#define list_for_each_entry_safe(pos,tmp,head,member) for ((void)(head),(pos)=NULL,(tmp)=NULL;(pos);(pos)=(tmp))
#define list_del_init(p) ((void)0)
#define mt7996_txwi_free(...) ((void)0)
#define mt76_set_tx_blocked(...) ((void)0)
#define mt76_worker_schedule(...) ((void)0)
#define skb_list_del_init(...) ((void)0)
#define consume_skb(...) ((void)0)
'''
CHECKS = r'''
int main(void) {
    struct airoha_eth eth={.owns_qdma=true};
    struct airoha_qdma q={.eth=&eth};
    struct mt7996_dev radio={0};
    hw=GLOBAL_CFG_TX_WB_DONE_MASK;
    airoha_qdma_start(&q); airoha_qdma_start(&q);
    assert(q.open_users==2 && started==2);
    airoha_qdma_stop(&q);
    assert(q.open_users==1 && !stopped && !reaped);
    airoha_qdma_stop(&q);
    assert(!q.open_users && stopped==1 && reaped==1 && !parked);
    airoha_qdma_stop(&q);
    assert(!q.open_users && stopped==1 && reaped==1);
    unsigned int bad[]={0, AIROHA_QDMA_HOST_BUSY|GLOBAL_CFG_TX_WB_DONE_MASK,
                          AIROHA_QDMA_HOST_EN|GLOBAL_CFG_TX_WB_DONE_MASK};
    for (size_t i=0;i<sizeof(bad)/sizeof(*bad);++i) {
        q.blocked=false; hw=bad[i]; airoha_qdma_start(&q); airoha_qdma_stop(&q);
        assert(q.blocked && reaped==1 && parked==i+1);
    }
    q.blocked=false; q.open_users=1; eth.state=1; airoha_qdma_stop(&q);
    assert(!q.open_users && parked==3 && reaped==1 && stopped==4);
    radio.mt76.npu_dma.hold=true; mt7996_mac_token_check(&radio); assert(!token_sweeps);
    radio.mt76.npu_dma.hold=false; mt7996_mac_token_check(&radio); assert(token_sweeps==1);
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--mt76', type=Path, required=True)
    args = parser.parse_args()
    eth = (args.kernel / 'drivers/net/ethernet/airoha/airoha_eth.c').read_text()
    mac = (args.mt76 / 'mt7996/mac.c').read_text()
    code = '\n'.join(function(eth, n) for n in
                     ('airoha_qdma_admit', 'airoha_qdma_start', 'airoha_qdma_host_idle', 'airoha_qdma_stop'))
    code += '\n' + function(mac, 'mt7996_mac_token_check')
    with tempfile.TemporaryDirectory() as tmp:
        runner = Path(tmp) / 'checks'
        subprocess.run(['cc', '-x', 'c', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-o', runner, '-'], input=PREFIX + code + CHECKS, text=True, check=True)
        subprocess.run([runner], check=True, timeout=5)
    print('Passed: shared and last close, zero users, three non-idle states, detach, checked/legacy token sweep.')


if __name__ == '__main__':
    main()
