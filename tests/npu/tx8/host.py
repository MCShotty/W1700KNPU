"""Compile the patched Linux PPE requests and the actual status decoder with a modeled regmap."""

import ctypes as C
import json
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
    c += r"""
#define MSEC_PER_SEC 1000
#define spin_lock_bh(p) ((void)(p))
#define spin_unlock_bh(p) ((void)(p))
#define kzalloc(size,flags) calloc(1, size)
#define kfree(p) free(p)
struct airoha_npu_core { u32 addr, buf[64]; int lock; bool mbox_pending; };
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
#define regmap_read_poll_timeout_atomic(map,addr,val,condition,delay,limit) \
    ({ u32 *mb=(map); mb[3]=dispatch(mb[0], mb[1], mb[3], core->buf); \
       regmap_read(mb, addr, &(val)); (condition) ? 0 : -ETIMEDOUT; })
"""
    for name in (
        "__airoha_npu_send_msg",
        "airoha_npu_send_msg",
        "airoha_npu_ppe_init",
        "airoha_npu_ppe_deinit",
    ):
        c += extract.function(text, name) + "\n"
    c += r"""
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
