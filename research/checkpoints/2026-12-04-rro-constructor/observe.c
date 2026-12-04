/* Observe the existing Unicorn CPU. No callback emulates a guest instruction. */
#include <stdbool.h>
#include <stdint.h>
#include <unicorn/unicorn.h>

struct span { uint32_t lo, hi, mode; };
struct scope {
    struct span spans[32];
    uint32_t count, table, base, bytes, cursor, fault, bad_addr, bad_size, reset_delta_plus_one;
    uint64_t halfwords, blocks;
};

enum { R = 1, W = 2, X = 4 };

static bool allowed(const struct scope *s, uint64_t a, unsigned n, unsigned mode)
{
    for (unsigned i = 0; i < s->count; ++i) {
        const struct span *p = s->spans + i;
        if ((p->mode & mode) && a >= p->lo && a + n <= p->hi)
            return true;
    }
    return false;
}

static void fail(uc_engine *cpu, struct scope *s, unsigned reason, uint64_t a, unsigned n)
{
    if (!s->fault) { s->fault = reason; s->bad_addr = a; s->bad_size = n; }
    uc_emu_stop(cpu);
}

static void block(uc_engine *cpu, uint64_t a, uint32_t n, void *user)
{
    struct scope *s = user;
    /* Each instruction occupies at least one halfword; this is an upper bound. */
    s->halfwords += n / 2; ++s->blocks;
    if (!n || (n | a) & 1 || s->halfwords > 160000000 || !allowed(s,a,n,X))
        fail(cpu,s,1,a,n);
}

static void memory(uc_engine *cpu, uc_mem_type type, uint64_t a, int n, int64_t v, void *user)
{
    struct scope *s = user;
    bool write = type == UC_MEM_WRITE, want_write;
    uint32_t k = s->cursor, b = s->base, addr, width, value, observed = 0;
    if ((n != 1 && n != 2 && n != 4 && n != 8) || !allowed(s,a,n,write ? W : R)) {
        fail(cpu,s,2,a,n); return;
    }
    if (!s->bytes || !((a >= b && a < (uint64_t)b + s->bytes) ||
                        (a >= s->table && a < (uint64_t)s->table + 4)))
        return;
    bool elem = s->bytes == 65536;
    unsigned clear = elem ? 16384 : 0, sig = s->bytes / 8, words = elem ? 16384 : 0;
    unsigned end = s->reset_delta_plus_one ? 2*sig+1 : 2 + clear + 2 * sig + words;
    if (k > end) { fail(cpu,s,3,a,n); return; }
    if (s->reset_delta_plus_one) {
        if (!k || k == end) {
            addr = s->table; width = 4; want_write = false;
            value = b - (s->reset_delta_plus_one - 1);
        } else {
            addr = b + 7 + 8*((k-1)%sig); width = 1; want_write = k <= sig; value = 255;
        }
    } else if (k == 0 || k == 1 || k == end) {
        addr = s->table; width = 4; want_write = !k; value = b;
    } else if (k < 2 + clear) {
        addr = b + 4 * (k - 2); width = 4; want_write = true; value = 0;
    } else if (k < 2 + clear + 2*sig) {
        unsigned i = k - 2 - clear;
        addr = b + 7 + 8 * (i % sig); width = 1; want_write = i < sig; value = 255;
    } else {
        unsigned i = k - 2 - clear - 2*sig;
        addr = b + 4 * i; width = 4; want_write = false; value = i & 1 ? 0xff000000u : 0;
    }
    if (a != addr || (unsigned)n != width || write != want_write ||
        (!write && uc_mem_read(cpu,a,&observed,width) != UC_ERR_OK) ||
        (write ? (uint32_t)v : observed) != value) { fail(cpu,s,4,a,n); return; }
    ++s->cursor;
}

int watch_run(uc_engine *cpu, struct scope *s, uint32_t start, uint32_t until)
{
    uc_hook b, m;
    if (!s->count || s->count > 32 || s->cursor || s->fault || s->halfwords ||
        (s->bytes && s->bytes != 8192 && s->bytes != 65536) ||
        (s->reset_delta_plus_one && (s->bytes != 8192 || s->reset_delta_plus_one > 57345 ||
                                      (s->reset_delta_plus_one-1) % 8192))) return -1;
    int rc = uc_hook_add(cpu,&b,UC_HOOK_BLOCK,block,s,1,0);
    if (rc) return rc;
    rc = uc_hook_add(cpu,&m,UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,s,1,0);
    if (!rc) {
        rc = uc_emu_start(cpu,start,until,25000000,0);
        if (uc_hook_del(cpu,m) != UC_ERR_OK) rc = -2;
    }
    if (uc_hook_del(cpu,b) != UC_ERR_OK) rc = -3;
    return rc;
}
