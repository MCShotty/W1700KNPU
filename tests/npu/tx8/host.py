"""Compile the patched Linux PPE requests and the actual status decoder with a modeled regmap."""

import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
import test_host_queue_publication as extract


# Only the register, lock, allocation and timing services are modeled.
# Both the outgoing PPE request and the interpretation of the return flags use
# the extracted Linux functions. The emulator runs the loaded RV32 handler.
def build_host(tmp, src):
    text = src.read_text()
    macros = (
        "AIROHA_NPU_MBOX_SIZE NPU_MBOX_BASE_ADDR REG_CR_MBQ0_CTRL MBOX_MSG_FUNC_ID "
        "MBOX_MSG_STATUS MBOX_MSG_DONE MBOX_MSG_WAIT_RSP PPE_TYPE_L2B_IPV4_IPV6"
    )
    c = extract.PRELUDE.split("#define ETH_ALEN")[0]
    c += "\n".join(extract.macro(text, k) for k in macros.split()) + "\n"
    c += text[text.index("enum {\n\tNPU_OP_SET") : text.index("struct airoha_npu_fw {")]
    c += extract.declaration(text, "struct", "ppe_mbox_data") + "\n"
    core = Path(__file__).resolve().parents[3] / "firmware/npu"
    for header, name in (("rro-wire.h", "NPU_RRO_WIRE_API"), ("cold-setup.h", "NPU_COLD_API")):
        c += extract.macro((core / header).read_text(), name) + "\n"
    c += r"""
#define MSEC_PER_SEC 1000
#define spin_lock_bh(p) do { assert(!*(p)); *(p) = 1; } while (0)
#define spin_unlock_bh(p) do { assert(*(p)); *(p) = 0; } while (0)
#define NSEC_PER_USEC 1000
static u64 now;
static unsigned int warns, logs, envelope;
#define ktime_get_ns() (now * NSEC_PER_USEC)
static u32 get_unaligned_le32(const void *p) { u32 w; memcpy(&w,p,4); return w; }
#define dev_dbg(dev,fmt,api,seq,op,us) do { \
    assert((seq)==333 && (op)==24 && (api)==envelope); logs++; \
} while (0)
#define dev_warn_ratelimited(dev,fmt,api,seq,op,us,rc) do { \
    dev_dbg(dev,fmt,api,seq,op,us); warns++; \
} while (0)
#define kzalloc(size,flags) calloc(1, size)
#define kfree(p) free(p)
struct airoha_npu_core { u32 addr, buf[64]; int lock; bool mbox_pending, mbox_waiting; };
struct airoha_npu { struct airoha_npu_core cores[1]; u32 regmap[4]; };
typedef u32 (*dispatch_fn)(u32, u32, u32, u32 *);
static dispatch_fn dispatch;
static int regmap_read(u32 *regs, u32 r, u32 *v) {
    *v=regs[(r-REG_CR_MBQ0_CTRL(0))/4];
    return 0;
}
static int regmap_write(u32 *regs, u32 r, u32 v) {
    regs[(r-REG_CR_MBQ0_CTRL(0))/4]=v;
    return 0;
}
static u32 latency, collisions;
static int __airoha_npu_send_msg(struct airoha_npu *, int, const void *, int, void *, u16, bool);
static int wait_model(struct airoha_npu *n, bool sleeping, u32 interval, u32 timeout, u32 *v)
{
    struct airoha_npu_core *c=&n->cores[0];
    u32 *r=n->regmap;
    assert(timeout==500000 && interval==100 && c->mbox_pending);
    assert(c->mbox_waiting==sleeping && c->lock==!sleeping);
    if (!sleeping) {
        r[3]=dispatch(r[0],r[1],r[3],c->buf);
    } else {
        now+=latency>timeout?timeout:latency;
        if (latency<=timeout) r[3]|=MBOX_MSG_DONE|(1<<2);
        /* Also race after DONE but before the original caller takes its reply. */
        u32 other=123, old=r[2];
        assert(__airoha_npu_send_msg(n,NPU_FUNC_PPE,&other,4,&other,4,false)==-EBUSY);
        assert(c->buf[0]==0x3f && r[2]==old);
        collisions++;
    }
    return regmap_read(r,REG_CR_MBQ0_CTRL(3),v);
}
#define regmap_read_poll_timeout(map,addr,val,condition,delay,limit) \
    ({ wait_model(npu,true,delay,limit,&val); (condition) ? 0 : -ETIMEDOUT; })
#define regmap_read_poll_timeout_atomic(map,addr,val,condition,delay,limit) \
    ({ wait_model(npu,false,delay,limit,&val); (condition) ? 0 : -ETIMEDOUT; })
"""
    for name in (
        "__airoha_npu_send_msg",
        "airoha_npu_send_msg",
        "airoha_npu_ppe_init",
        "airoha_npu_ppe_deinit",
    ):
        c += extract.function(text, name) + "\n"
    c += r"""
int deadline_controls(void) {
    const u32 delays[]={0,399900,400000,499900,500000,500100};
    for (unsigned i=0;i<ARRAY_SIZE(delays);i++) {
        struct airoha_npu n={0};
        u32 message[64]={0x3f}, reply[64]={0};
        envelope=message[1]=i%3;
        int size=envelope==2 ? 256 : 80;
        message[envelope==2 ? 5 : envelope==1 ? 6 : 16]=333;
        message[envelope==2 ? 6 : envelope==1 ? 12 : 5]=24;
        latency=delays[i];
        logs=warns=collisions=0;
        int rc=__airoha_npu_send_msg(&n,NPU_FUNC_WIFI,message,size,reply,size,true);
        assert(!n.cores[0].lock && !n.cores[0].mbox_waiting && collisions==1);
        assert(logs==1 && warns==(latency>=400000));
        if (latency<=500000) {
            assert(!rc && !n.cores[0].mbox_pending && reply[0]==message[0]);
        } else {
            assert(rc==-ETIMEDOUT && n.cores[0].mbox_pending && !reply[0]);
            assert(__airoha_npu_send_msg(&n,NPU_FUNC_WIFI,reply,80,reply,80,true)==-EBUSY);
            assert(n.regmap[2]==1 && n.cores[0].buf[0]==message[0]);
            n.regmap[3]|=MBOX_MSG_DONE;
            latency=0;
            assert(!__airoha_npu_send_msg(&n,NPU_FUNC_WIFI,message,size,reply,size,true));
            assert(n.regmap[2]==2);
        }
    }
    return ARRAY_SIZE(delays);
}
int probe(u32 request, int ppe, dispatch_fn fn) {
    struct airoha_npu n = {0};
    u32 version[3] = {0x30, 10, 0};
    n.cores[0].addr = request;
    dispatch = fn;
    if (ppe == 1) return airoha_npu_ppe_init(&n);
    if (ppe == 2) return airoha_npu_ppe_deinit(&n);
    return airoha_npu_send_msg(&n, NPU_FUNC_WIFI, version, sizeof(version));
}
"""
    (tmp / "ppe.c").write_text(c)
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Werror",
            "-shared",
            "-fPIC",
            tmp / "ppe.c",
            "-o",
            tmp / "ppe.so",
        ],
        check=True,
    )
    return C.CDLL(str(tmp / "ppe.so"))


callback = C.CFUNCTYPE(C.c_uint32, C.c_uint32, C.c_uint32, C.c_uint32, C.POINTER(C.c_uint32))


def exchange(lib, h, request, kind):
    result = {"command": kind}
    errors = []

    @callback
    def dispatch(addr, length, flags, buf):
        try:
            assert addr == request and length % 4 == 0 and 0 < length <= 256
            words = list(buf[: length // 4])
            reply = h.message(words, address=addr, length=length, flags=flags)
            for i, word in enumerate(reply["words"]):
                buf[i] = word
            result.update(
                bytes=length,
                flags=hex(flags),
                request=words,
                reply=hex(reply["flags"]),
                read_count=len(reply["reads"]),
                reply_words=reply["words"],
            )
            return reply["flags"]
        except BaseException as e:
            errors.append(e)
            return 0

    lib.probe.argtypes = (C.c_uint32, C.c_int, callback)
    lib.probe.restype = C.c_int
    result["linux_rc"] = lib.probe(
        request, ("WLAN_VERSION", "PPE_HW_NAT_INIT", "PPE_DEINIT").index(kind), dispatch
    )
    if errors:
        raise errors[0]
    print(json.dumps(result), file=sys.stderr, flush=True)
    return result
