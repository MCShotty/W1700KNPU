/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-side provider extracts. Addresses identify modeled allocations and
 * are never dereferenced. Start from the actual pre-hardware journal. */
#include "provider.inc"

static struct airoha_npu_priv priv;
static struct airoha_npu_dma_lifetime life, captured;
static struct airoha_npu_rro_owner owner;
static int (*transport)(void *, unsigned);

int airoha_npu_wlan_control(struct airoha_npu *npu, void *data, int len)
{
    return npu == &priv.npu ? transport(data, len) : -EINVAL;
}

static struct device *device(u32 lo, u32 hi)
{
    return (struct device *)(((uintptr_t)hi << 32) | lo);
}

int start_control(const struct npu_rro_plan *plan, const struct npu_rro_lifetime *journal,
                  const struct npu_control_v2_client *client, u32 sequence,
                  int (*send)(void *, unsigned))
{
    struct npu_linux_control *c = &priv.wlan_control;
    const struct npu_rro_identity *id = &plan->identity;
    if (journal->phase != NPU_RRO_LIVE || client->base.phase != NPU_CLIENT_PARKED ||
        client->base.nonce_lo != id->nonce_lo || client->base.nonce_hi != id->nonce_hi ||
        client->boot_lo != id->boot_lo || client->boot_hi != id->boot_hi ||
        client->base.pending || client->base.error || memcmp(plan, &journal->plan, sizeof(*plan)))
        return -EINVAL;
    transport = send;
    priv.dma_lifetime = &life;
    priv.wlan_lease_capture = &captured;
    priv.checked_pair = priv.native_published = priv.wlan_session_attempted = true;
    priv.npu.dev = life.dev = device(id->provider_lo, id->provider_hi);
    life.endpoint = device(id->endpoint_lo, id->endpoint_hi);
    priv.boot_identity = life.boot_identity = ((u64)id->boot_hi << 32) | id->boot_lo;
    life.nonce_lo = id->nonce_lo;
    life.nonce_hi = id->nonce_hi;
    life.endpoint_bound = life.exposed = true;
    life.endpoint_base = plan->bar.address;
    life.endpoint_bytes = plan->bar.bytes;
    life.tx_attempted = life.tx_published = life.rx_attempted = life.rx_published = true;
    life.rx_serial = 17;
    life.tx_serial = 25;
    life.rro = &owner;
    owner.origin_serial = life.tx_serial;
    owner.control_serial = sequence;
    owner.wire_steps = 1 + NPU_RRO_MAX_EXTENTS + NPU_RRO_PUBLICATIONS + 1;
    if (sequence != owner.origin_serial + owner.wire_steps)
        return -EINVAL;
    owner.journal = *journal;
    owner.plan = *plan;
    for (unsigned i = 0; i < 8; i++) {
        life.buffers[i].buf = owner.protected_cpu[i] = &life.buffers[i];
        life.buffers[i].addr = plan->mailbox[i].address;
    }
    for (unsigned i = 0; i < 6; i++) {
        life.tx_buffers[i].buf = owner.protected_cpu[8+i] = &life.tx_buffers[i];
        life.tx_buffers[i].bytes = plan->tx[i].bytes;
        life.tx_buffers[i].addr = plan->tx[i].address;
    }
    memcpy(priv.native_plan, plan->native, sizeof(priv.native_plan));
    life.rx_event.buf = owner.protected_cpu[14] = &life.rx_event;
    life.rx_event.addr = plan->rx_event.address;
    life.rx_event.bytes = plan->rx_event.bytes;
    mutex_init(&priv.wlan_session_lock);
    int rc = npu_linux_control_init(c, &priv.npu, id->nonce_lo, id->nonce_hi);
    if (rc)
        return rc;
    c->client = *client;
    c->client.base.serial = sequence;
    c->txbuf_enrolled = NPU_COLD_TXBUF_RECORDS;
    c->rx_event = life.rx_event.addr;
    return 0;
}

int cold_command(u32 header, u32 api, u32 data)
{
    return airoha_npu_wlan_cold_command(&priv.npu, header, api, &data, sizeof(data));
}

int reset_slot(u32 id, u32 generation, u32 *ticket)
{
    return airoha_npu_wlan_rro_reset_npu_session(&priv.npu, life.endpoint, id, generation, ticket);
}
int mcu_begin(u32 id, u32 generation, u32 ticket)
{
    return airoha_npu_wlan_rro_reset_mcu_begin_session(&priv.npu, life.endpoint, id, generation, ticket);
}
int mcu_complete(u32 id, u32 generation, u32 ticket, int error)
{
    return airoha_npu_wlan_rro_reset_mcu_complete_session(&priv.npu, life.endpoint, id, generation, ticket, error);
}
int close_session(void)
{
    return airoha_npu_wlan_rro_close_session(&priv.npu, life.endpoint);
}
u32 serial(void) { return owner.control_serial; }
const void *journal_bytes(void) { return &owner.journal; }
