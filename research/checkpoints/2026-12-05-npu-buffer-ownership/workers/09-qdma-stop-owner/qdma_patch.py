"""Narrow unified-diff and postimage checker for the November Ethernet patch.

This checks visible C tokens and order in named hunks, not a reconstructed
kernel tree or a general C control-flow graph. The CLI verifies the byte pin
before calling check_postimage().
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
import re


class CheckError(ValueError):
    pass


def require(ok, message: str) -> None:
    if not ok:
        raise CheckError(message)


C_FILE = "drivers/net/ethernet/airoha/airoha_eth.c"
H_FILE = "drivers/net/ethernet/airoha/airoha_eth.h"
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: (.*))?")
TOKEN = re.compile(
    r"""/\*.*?(?:\*/|\Z)|//[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|->|==|!=|<=|>=|&&|\|\||--|\+\+|[^\s]""",
    re.S,
)


def lex(text: str):
    return [m for m in TOKEN.finditer(text) if not m[0].startswith(("/*", "//"))]


@dataclass(frozen=True)
class Hunk:
    path: str
    heading: str
    words: tuple[str, ...]
    lines: tuple[int, ...]  # physical s3 lines, including when deletions intervened


def _hunk(path, heading, rows):
    starts, offset = [], 0
    for _, text in rows:
        starts.append(offset)
        offset += len(text) + 1
    matches = lex("\n".join(text for _, text in rows))
    return Hunk(path, heading, tuple(m[0] for m in matches),
                tuple(rows[bisect_right(starts, m.start()) - 1][0] for m in matches))


def parse_diff(text: str) -> tuple[Hunk, ...]:
    lines = text.splitlines()
    parsed = []
    i = 0
    for path in (C_FILE, H_FILE):
        require(i + 3 < len(lines) and lines[i] == f"diff --git a/{path} b/{path}"
                and re.fullmatch(r"index [0-9a-f]{7,40}\.\.[0-9a-f]{7,40} 100644", lines[i + 1])
                and lines[i + 2:i + 4] == [f"--- a/{path}", f"+++ b/{path}"],
                f"s3:L{i + 1}: expected diff header for {path}")
        i += 4
        require(i < len(lines) and lines[i].startswith("@@"), f"s3: missing hunks for {path}")
        old_end = new_end = 0
        while i < len(lines) and lines[i].startswith("@@"):
            header = HUNK.fullmatch(lines[i])
            require(header is not None, f"s3:L{i + 1}: malformed hunk header")
            old, new = int(header[1]), int(header[3])
            left, right = int(header[2] or 1), int(header[4] or 1)
            require(old >= old_end and new >= new_end, f"s3:L{i + 1}: overlapping hunks")
            old_end, new_end = old + left, new + right
            i += 1
            rows = []
            while left or right:
                require(i < len(lines), "s3: truncated hunk")
                line = lines[i]
                kind = line[:1] or " "  # allow blank context inside a counted hunk
                require(kind in (" ", "+", "-"), f"s3:L{i + 1}: missing hunk line marker")
                left -= kind != "+"
                right -= kind != "-"
                require(left >= 0 and right >= 0, f"s3:L{i + 1}: hunk line count exceeded")
                if kind != "-":
                    rows.append((i + 1, line[1:]))
                i += 1
            parsed.append(_hunk(path, header[5] or "", rows))
    require(i == len(lines), f"s3:L{i + 1}: unexpected material after the two files")
    return tuple(parsed)


# The register names come from the patch; no numerical masks/addresses are
# inferred from diff context. These are five source sites, not five writes.
BASES = ("REG_RX_RING_BASE", "REG_TX_RING_BASE", "REG_TX_IRQ_BASE",
         "REG_FWD_BUF_BASE", "REG_FWD_DSCP_BASE")


def check_postimage(text: str) -> dict[str, str]:
    hunks = parse_diff(text)
    spans: dict[str, tuple[int, int]] = {}

    def need(name, *fragments, scope=None, path=C_FILE):
        needles = [tuple(m[0] for m in lex(part)) for part in fragments]
        hits = []
        for h in hunks:
            if h.path != path or (scope and not re.search(r"\b" + scope + r"\s*\(", h.heading)):
                continue
            pos, first = 0, None
            for n in needles:
                p = next((j for j in range(pos, len(h.words) - len(n) + 1)
                          if h.words[j:j + len(n)] == n), None)
                if p is None:
                    break
                if first is None:
                    first = h.lines[p]
                pos = p + len(n)
            else:
                hits.append((first, h.lines[pos - 1]))
        require(len(hits) == 1, f"s3 {name}: expected one ordered postimage match, found {len(hits)}")
        spans[name] = hits[0]

    def before(a, b):
        require(spans[a][1] < spans[b][0], f"s3 {a} must precede {b} in the visible initializer")

    need("probe-reserve", """
        eth = airoha_alloc_eth(&pdev->dev);
        if (IS_ERR(eth)) return dev_err_probe(&pdev->dev, PTR_ERR(eth),
                                              "cannot reserve Ethernet DMA owner\\n");
        eth->soc = of_device_get_match_data(&pdev->dev);
        """, scope="airoha_probe")
    need("owner-guard", """
        if (!of_machine_is_compatible("gemtek,w1700k-ubi")) {
            eth = devm_kzalloc(dev, sizeof(*eth), GFP_KERNEL);
            return eth ?: ERR_PTR(-ENOMEM);
        }
        if (device_iommu_mapped(dev) || get_dma_ops(dev)) return ERR_PTR(-EOPNOTSUPP);
        #ifdef CONFIG_DMA_DECLARE_COHERENT
        if (dev->dma_mem) return ERR_PTR(-EOPNOTSUPP);
        #endif
        """, """
        mutex_lock(&airoha_qdma_owner_lock);
        if (w1700k_qdma_owner) { err = -EBUSY; goto unlock; }
        if (!try_module_get(THIS_MODULE)) { err = -ENODEV; goto unlock; }
        eth->dev = get_device(dev);
        eth->owns_qdma = true;
        for (i = 0; i < ARRAY_SIZE(eth->qdma); i++) INIT_LIST_HEAD(&eth->qdma[i].dma_tables);
        w1700k_qdma_owner = eth;
        mutex_unlock(&airoha_qdma_owner_lock);
        err = devm_add_action_or_reset(dev, airoha_qdma_release_owner, eth);
        return err ? ERR_PTR(err) : eth;
        """)
    need("backing-alloc", """
        if (!eth->owns_qdma) return dmam_alloc_coherent(eth->dev, bytes, dma, GFP_KERNEL);
        """, """
        table->va = dma_alloc_coherent(eth->dev, bytes, &table->dma, GFP_KERNEL);
        if (!table->va) { kfree(table); return NULL; }
        table->bytes = bytes;
        list_add_tail(&table->list, &qdma->dma_tables);
        *dma = table->dma;
        return table->va;
        """, """
        if (qdma->eth->owns_qdma) return kcalloc(ndesc, size, GFP_KERNEL);
        return devm_kcalloc(qdma->eth->dev, ndesc, size, GFP_KERNEL);
        """)
    need("mark-before-write", """
        static void airoha_qdma_publish_base(struct airoha_qdma *qdma, u32 reg, dma_addr_t addr)
        {
            if (qdma->eth->owns_qdma) qdma->dma_exposed = true;
            airoha_qdma_wr(qdma, reg, addr);
        }
        """)
    need("rx-alloc", """
        q->entry = airoha_qdma_alloc_entries(qdma, ndesc);
        if (!q->entry) return -ENOMEM;
        q->desc = airoha_qdma_alloc_table(qdma, ndesc * sizeof(*q->desc), &dma_addr);
        if (!q->desc) return -ENOMEM;
        """, scope="airoha_qdma_init_rx_queue")
    need("rx-base", """
        q->ndesc = ndesc;
        netif_napi_add(eth->napi_dev, &q->napi, airoha_qdma_rx_napi_poll);
        airoha_qdma_publish_base(qdma, REG_RX_RING_BASE(qid), dma_addr);
        airoha_qdma_rmw(qdma, REG_RX_RING_SIZE(qid), RX_RING_SIZE_MASK,
                        FIELD_PREP(RX_RING_SIZE_MASK, ndesc));
        """, scope="airoha_qdma_init_rx_queue")
    need("tx-alloc", """
        q->entry = airoha_qdma_alloc_entries(qdma, size);
        if (!q->entry) return -ENOMEM;
        q->desc = airoha_qdma_alloc_table(qdma, size * sizeof(*q->desc), &dma_addr);
        if (!q->desc) return -ENOMEM;
        """, scope="airoha_qdma_init_tx_queue")
    need("tx-base", """
        airoha_qdma_publish_base(qdma, REG_TX_RING_BASE(qid), dma_addr);
        airoha_qdma_rmw(qdma, REG_TX_CPU_IDX(qid), TX_RING_CPU_IDX_MASK, FIELD_PREP(TX_RING_CPU_IDX_MASK, 0));
        """, scope="airoha_qdma_init_tx_queue")
    need("tx-irq-alloc", """
        irq_q->q = airoha_qdma_alloc_table(qdma, size * sizeof(u32), &dma_addr);
        if (!irq_q->q) return -ENOMEM;
        """, scope="airoha_qdma_tx_irq_init")
    need("tx-irq-base", """
        netif_napi_add_tx(eth->napi_dev, &irq_q->napi, airoha_qdma_tx_napi_poll);
        airoha_qdma_publish_base(qdma, REG_TX_IRQ_BASE(id), dma_addr);
        airoha_qdma_rmw(qdma, REG_TX_IRQ_CFG(id), TX_IRQ_DEPTH_MASK, FIELD_PREP(TX_IRQ_DEPTH_MASK, size));
        """, scope="airoha_qdma_tx_irq_init")
    need("fwd-payload", """
        num_desc = div_u64(rmem->size, buf_size);
        } else {
            size = buf_size * num_desc;
            if (!airoha_qdma_alloc_table(qdma, size, &dma_addr)) return -ENOMEM;
        }
        airoha_qdma_publish_base(qdma, REG_FWD_BUF_BASE, dma_addr);
        """, scope="airoha_qdma_init_hfwd_queues")
    need("fwd-desc", """
        size = num_desc * sizeof(struct airoha_qdma_fwd_desc);
        if (!airoha_qdma_alloc_table(qdma, size, &dma_addr)) return -ENOMEM;
        airoha_qdma_publish_base(qdma, REG_FWD_DSCP_BASE, dma_addr);
        """, scope="airoha_qdma_init_hfwd_queues")
    for first, second in [("rx-alloc", "rx-base"), ("tx-alloc", "tx-base"),
                          ("tx-irq-alloc", "tx-irq-base"), ("fwd-payload", "fwd-desc")]:
        before(first, second)
    words = [word for h in hunks if h.path == C_FILE for word in h.words]
    require(Counter(w for w in words if w in BASES) == Counter(BASES),
            "s3: unexpected base-register reference in visible postimage")
    require(words.count("airoha_qdma_publish_base") == len(BASES) + 1,
            "s3: unexpected publication wrapper use in visible postimage")
    require(list(zip(words, words[1:])).count(("dma_exposed", "=")) == 1,
            "s3: unexpected exposure assignment in visible postimage")

    need("host-masks", r"""
        #define AIROHA_QDMA_HOST_EN (GLOBAL_CFG_TX_DMA_EN_MASK | \ GLOBAL_CFG_RX_DMA_EN_MASK)
        #define AIROHA_QDMA_HOST_BUSY (GLOBAL_CFG_TX_DMA_BUSY_MASK | \ GLOBAL_CFG_RX_DMA_BUSY_MASK)
        """)
    need("admit", """
        static int airoha_qdma_admit(struct airoha_qdma *qdma) {
            if (test_bit(DEV_STATE_QDMA_DETACH, &qdma->eth->state)) return -ENODEV;
            if (READ_ONCE(qdma->blocked)) return -EIO;
            return 0;
        }
        """)
    need("start", """
        static void airoha_qdma_start(struct airoha_qdma *qdma) {
            airoha_qdma_set(qdma, REG_QDMA_GLOBAL_CFG, AIROHA_QDMA_HOST_EN);
            qdma->users++;
        }
        """)
    need("open-admit", """
        err = airoha_qdma_admit(qdma);
        if (err) return err;
        err = phylink_of_phy_connect(dev->phylink, netdev->dev.of_node, 0);
        """, scope="airoha_dev_open")
    need("open-tx", """
        WRITE_ONCE(dev->tx_quiescing, false);
        netif_tx_start_all_queues(netdev);
        return 0;
        """, scope="airoha_dev_open")
    need("xmit-admit", """
        rcu_read_lock();
        qdma = rcu_dereference(dev->qdma);
        if (unlikely(READ_ONCE(dev->tx_quiescing) || airoha_qdma_admit(qdma))) goto error;
        qid = airoha_qdma_get_txq(qdma, skb_get_queue_mapping(skb));
        """, scope="airoha_dev_xmit")
    need("exclusive-header", """
        if (dev->eth->owns_qdma && unlikely(skb_shared(skb))) {
            skb = skb_share_check(skb, GFP_ATOMIC);
            if (!skb) goto error_unlock;
            nr_frags = 1 + skb_shinfo(skb)->nr_frags;
            if (q->queued + nr_frags >= q->ndesc) goto error_unlock;
        }
        len = skb_headlen(skb);
        """, scope="airoha_dev_xmit")
    need("enqueue-owner", """
        e->skb = i == nr_frags - 1 ? skb : NULL;
        e->tx_dev = e->skb ? netdev : NULL;
        e->dma_addr = addr;
        """, scope="airoha_dev_xmit")
    need("completion-mapping", """
        e = &q->entry[index];
        if (!e->dma_addr) goto unlock;
        skb = e->skb;
        dma_unmap_single(eth->dev, e->dma_addr, e->dma_len, DMA_TO_DEVICE);
        e->dma_addr = 0;
        e->skb = NULL;
        """, scope="airoha_qdma_tx_napi_poll")
    need("completion-bql", """
        if (skb) {
            if (e->tx_dev) {
                struct netdev_queue *txq;
                txq = skb_get_tx_queue(e->tx_dev, skb);
                netdev_tx_completed_queue(txq, 1, skb->len);
            }
            dev_kfree_skb_any(skb);
        }
        e->tx_dev = NULL;
        """, scope="airoha_qdma_tx_napi_poll")
    need("wake-guard", """
        if (eth->owns_qdma && (!netif_running(netdev) || READ_ONCE(dev->tx_quiescing))) continue;
        """, scope="airoha_qdma_wake_netdev_txqs")
    need("metadata-only", """
        static void airoha_qdma_detach_tx_dev(struct airoha_qdma *qdma, struct net_device *netdev) {
            int i, j;
            for (i = 0; i < ARRAY_SIZE(qdma->q_tx); i++) {
                struct airoha_queue *q = &qdma->q_tx[i];
                if (!q->ndesc) continue;
                spin_lock_bh(&q->lock);
                for (j = 0; j < q->ndesc; j++) {
                    struct airoha_queue_entry *e = &q->entry[j];
                    struct sk_buff *skb = e->skb;
                    if (!e->dma_addr || !skb || e->tx_dev != netdev) continue;
                    skb_orphan(skb);
                    skb_scrub_packet(skb, true);
                    skb->dev = NULL;
                    e->tx_dev = NULL;
                }
                spin_unlock_bh(&q->lock);
            }
        }
        """)
    need("close-bql", """
        if (dev->eth->owns_qdma) WRITE_ONCE(dev->tx_quiescing, true);
        netif_tx_disable(netdev);
        airoha_set_vip_for_gdm_port(dev, false);
        if (dev->eth->owns_qdma)
            for (i = 0; i < ARRAY_SIZE(dev->eth->qdma); i++)
                airoha_qdma_detach_tx_dev(&dev->eth->qdma[i], netdev);
        for (i = 0; i < netdev->num_tx_queues; i++) netdev_tx_reset_subqueue(netdev, i);
        """, scope="airoha_dev_stop")
    need("migration-target", """
        qdma = &eth->qdma[wan];
        err = airoha_qdma_admit(qdma);
        if (err) return err;
        cur_qdma = airoha_qdma_deref(dev);
        if (eth->owns_qdma && running && cur_qdma && cur_qdma != qdma) {
            WRITE_ONCE(dev->tx_quiescing, true);
            netif_tx_disable(netdev);
        }
        if (running) airoha_qdma_start(qdma);
        """, "rcu_assign_pointer(dev->qdma, qdma);")
    need("migration-join", """
        airoha_ppe_set_cpu_port(dev, ppe_id, airoha_get_fe_port(dev));
        if (!cur_qdma) return 0;
        synchronize_rcu();
        if (eth->owns_qdma && running && cur_qdma != qdma) {
            airoha_qdma_detach_tx_dev(cur_qdma, netdev);
            for (int i = 0; i < netdev->num_tx_queues; i++) netdev_tx_reset_subqueue(netdev, i);
            WRITE_ONCE(dev->tx_quiescing, false);
        }
        if (running || !eth->owns_qdma) netif_tx_wake_all_queues(netdev);
        if (running) airoha_qdma_stop(cur_qdma);
        """, scope="airoha_dev_set_qdma")
    before("migration-target", "migration-join")
    need("initial-target", "err = airoha_dev_set_qdma(dev, !airoha_is_lan_gdm_dev(dev)); if (err) return err;",
         scope="airoha_dev_init")
    need("qos-lan", "err = airoha_qdma_admit(&dev->eth->qdma[0]); if (err) return err;",
         "err = airoha_dev_set_qdma(dev, false); if (err) return err;", scope="airoha_disable_qos_for_gdm34")
    need("qos-wan", "err = airoha_qdma_admit(&eth->qdma[1]); if (err) goto error_unlock;",
         "err = airoha_dev_set_qdma(dev, true); if (err) goto error_unlock;", scope="airoha_enable_qos_for_gdm34")
    need("qos-rollback", 'error_disable_wan: if (airoha_dev_set_qdma(dev, false)) '
         'netdev_warn(netdev, "cannot move TX back to the LAN QDMA\\n");', scope="airoha_enable_qos_for_gdm34")
    need("host-idle", """
        static bool airoha_qdma_host_idle(struct airoha_qdma *qdma, u32 status) {
            if (status & AIROHA_QDMA_HOST_BUSY) return false;
            return !qdma->eth->owns_qdma || (!(status & AIROHA_QDMA_HOST_EN) &&
                                             (status & GLOBAL_CFG_TX_WB_DONE_MASK));
        }
        """)
    need("last-user-poll", r"""
        static void airoha_qdma_stop(struct airoha_qdma *qdma) {
            u32 status;
            if (--qdma->users) return;
            if (airoha_qdma_admit(qdma)) return;
            airoha_qdma_clear(qdma, REG_QDMA_GLOBAL_CFG, AIROHA_QDMA_HOST_EN);
            if (read_poll_timeout(airoha_qdma_rr, status, airoha_qdma_host_idle(qdma, status),
                                  USEC_PER_MSEC, 50 * USEC_PER_MSEC, true, qdma, REG_QDMA_GLOBAL_CFG)) {
                dev_warn(qdma->eth->dev, "QDMA host idle timeout (%#x)\n", status);
                if (qdma->eth->owns_qdma) { airoha_qdma_park(qdma); return; }
            }
            for (int i = 0; i < ARRAY_SIZE(qdma->q_tx); i++) {
                if (!qdma->q_tx[i].ndesc)
        """)
    need("host-tx-cleanup-entry", "dev_kfree_skb_any(e->skb); e->dma_addr = 0; e->skb = NULL; e->tx_dev = NULL;",
         scope="airoha_qdma_cleanup_tx_queue")

    need("irq-gate", """
        if (READ_ONCE(qdma->blocked) || test_bit(DEV_STATE_QDMA_DETACH, &qdma->eth->state)) return IRQ_NONE;
        for (i = 0; i < ARRAY_SIZE(intr); i++) { intr[i] = airoha_qdma_rr(qdma, REG_INT_STATUS(i));
        """, scope="airoha_irq_handler")
    need("irq-requested", "irq_bank); if (err) return err; irq_bank->requested = true;",
         scope="airoha_qdma_init_irq_banks")
    need("irq-requested-field", "int irq; bool requested;", path=H_FILE)
    need("napi-start", "napi_enable(&qdma->q_rx[i].napi); } qdma->napi_started = true;",
         scope="airoha_qdma_start_napi")
    need("napi-disable-tx", """
        if (!qdma->napi_started) return;
        for (i = 0; i < ARRAY_SIZE(qdma->q_tx_irq); i++) napi_disable(&qdma->q_tx_irq[i].napi);
        """, scope="airoha_qdma_start_napi")
    need("napi-disable-rx", "napi_disable(&qdma->q_rx[i].napi); } qdma->napi_started = false;",
         scope="airoha_qdma_stop_napi")
    need("park-join", """
        static void airoha_qdma_park(struct airoha_qdma *qdma) {
            int i, j;
            if (qdma->parked) return;
            WRITE_ONCE(qdma->blocked, true);
            airoha_qdma_stop_napi(qdma);
            if (qdma->dma_exposed) {
                airoha_qdma_clear(qdma, REG_QDMA_GLOBAL_CFG, AIROHA_QDMA_HOST_EN);
                airoha_qdma_rr(qdma, REG_QDMA_GLOBAL_CFG);
            }
            for (i = 0; i < ARRAY_SIZE(qdma->irq_banks); i++) {
                struct airoha_irq_bank *bank = &qdma->irq_banks[i];
                if (!bank->requested) continue;
                for (j = 0; j < ARRAY_SIZE(bank->irqmask); j++) airoha_qdma_irq_disable(bank, j, U32_MAX);
                synchronize_irq(bank->irq);
            }
            qdma->parked = true;
        }
        """)
    need("full-detach", """
        if (eth->owns_qdma) {
            rtnl_lock();
            mutex_lock(&flow_offload_mutex);
            set_bit(DEV_STATE_QDMA_DETACH, &eth->state);
            mutex_unlock(&flow_offload_mutex);
            rtnl_unlock();
            synchronize_rcu();
        }
        for (i = 0; i < ARRAY_SIZE(eth->qdma); i++) {
            if (eth->owns_qdma) airoha_qdma_park(&eth->qdma[i]);
            else airoha_qdma_stop_napi(&eth->qdma[i]);
        }
        """)
    need("late-probe-error", "error_napi_stop: airoha_hw_stop_napi(eth); for (i = 0; i < ARRAY_SIZE(eth->ports); i++)",
         scope="airoha_probe")
    need("probe-cleanup", "airoha_hw_cleanup(eth); error_netdev_free: free_netdev(eth->napi_dev); eth->napi_dev = NULL;")
    need("remove-stop", "airoha_hw_stop_napi(eth); for (i = 0; i < ARRAY_SIZE(eth->ports); i++)",
         scope="airoha_remove")
    need("remove-cleanup", "airoha_hw_cleanup(eth); free_netdev(eth->napi_dev); eth->napi_dev = NULL;",
         scope="airoha_remove")
    need("cleanup-rx", """
        if (qdma->eth && qdma->eth->owns_qdma) airoha_qdma_park(qdma);
        for (i = 0; i < ARRAY_SIZE(qdma->q_rx); i++) {
            if (!qdma->q_rx[i].ndesc) continue;
            if (qdma->dma_exposed) page_pool_disable_direct_recycling(qdma->q_rx[i].page_pool);
            netif_napi_del(&qdma->q_rx[i].napi);
            if (qdma->dma_exposed) continue;
            airoha_qdma_cleanup_rx_queue(&qdma->q_rx[i]);
            if (qdma->q_rx[i].page_pool) { page_pool_destroy(qdma->q_rx[i].page_pool);
        """)
    need("cleanup-tx", """
        netif_napi_del(&qdma->q_tx_irq[i].napi);
        }
        if (qdma->dma_exposed) return;
        for (i = 0; i < ARRAY_SIZE(qdma->q_tx); i++) { if (!qdma->q_tx[i].ndesc) continue;
        """, scope="airoha_qdma_cleanup")
    need("free-unexposed", """
        list_for_each_entry_safe(table, next, &qdma->dma_tables, list) {
            dma_free_coherent(dev, table->bytes, table->va, table->dma);
            list_del(&table->list);
            kfree(table);
        }
        for (i = 0; i < ARRAY_SIZE(qdma->q_rx); i++) {
            kfree(qdma->q_rx[i].entry); qdma->q_rx[i].entry = NULL;
        }
        for (i = 0; i < ARRAY_SIZE(qdma->q_tx); i++) {
            kfree(qdma->q_tx[i].entry); qdma->q_tx[i].entry = NULL;
        }
        """)
    need("release-owner", r"""
        for (i = 0; i < ARRAY_SIZE(eth->qdma); i++) {
            if (eth->qdma[i].dma_exposed) retain = true;
            else airoha_qdma_free_unexposed(&eth->qdma[i], eth->dev);
        }
        if (retain) {
            dev_warn(eth->dev, "QDMA retirement unverified; retaining DMA memory\n");
            return;
        }
        mutex_lock(&airoha_qdma_owner_lock);
        w1700k_qdma_owner = NULL;
        mutex_unlock(&airoha_qdma_owner_lock);
        put_device(eth->dev);
        kfree(eth);
        module_put(THIS_MODULE);
        """)
    return {name: f"s3:L{lo}-L{hi}" for name, (lo, hi) in spans.items()}
