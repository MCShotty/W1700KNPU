#if !defined(W19_HOSTED) || defined(NDEBUG)
#error "Build test.c with W19_HOSTED and assertions enabled."
#endif

#include "routine.h"
#include "w19.h"

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* Host fixture only; this is not a proposed firmware object layout. */
struct argument_fixture {
    uint32_t selector;
    uint32_t canary;
};
_Static_assert(offsetof(struct argument_fixture, selector) == 0,
               "the selector must be the first word");

struct vector {
    const char *name;
    uint32_t selector, hart;
    uint32_t command_addr, command_word;
    uint32_t status_addr, status_word;
    int32_t rc;
};

static struct argument_fixture input;
static const struct vector *active;
static unsigned step;
static bool show_trace, publish_selector;

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    assert(active != NULL && step == 0u);
    assert(address == 0x84004212u && argc == 0u);
    assert((a0 | a1 | a2 | a3) == 0u);
    ++step;
    if (show_trace)
        printf(" C%u[0x%08" PRIx32 "]->0x%08" PRIx32,
               argc, address, active->hart);
    if (publish_selector) {
        /* Host sequencing probe: publish a local word before returning. */
        input.selector = active->selector;
        if (show_trace)
            printf(" {stub sel=0x%08" PRIx32 "}", input.selector);
    }
    return active->hart;
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    assert(active != NULL && step == 1u && active->command_addr != 0u);
    assert(address == active->command_addr && width == 4u);
    assert(value == active->command_word);
    ++step;
    if (show_trace)
        printf(" W%u[0x%08" PRIx32 "]=0x%08" PRIx32, width, address, value);
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    assert(active != NULL && step == 2u);
    assert(address == active->status_addr && width == 4u);
    ++step;
    if (show_trace)
        printf(" R%u[0x%08" PRIx32 "]->0x%08" PRIx32,
               width, address, active->status_word);
    return active->status_word; /* Independent of the command word. */
}

void w19_fence(void)
{
    assert(0 && "unexpected fence in 65be");
}

static void run_case(const struct vector *v, uint32_t before, bool trace)
{
    active = v;
    step = 0u;
    show_trace = trace;
    publish_selector = before != v->selector;
    input.selector = before;
    input.canary = 0x89abcdefu;

    if (show_trace)
        printf("%s sel=0x%08" PRIx32 ":", v->name, before);
    const int32_t rc = w19_sem_configure_65be(&input.selector);
    assert(rc == v->rc);
    assert(step == (v->command_addr == 0u ? 1u : 3u));
    assert(input.selector == v->selector && input.canary == 0x89abcdefu);
    if (show_trace)
        printf(" rc=%" PRId32 " (0x%08" PRIx32 ")\n", rc, (uint32_t)rc);
    active = NULL;
}

int main(void)
{
    /* Literal trace vectors: selector, hart, command address/word,
     * status address/word, result. Zero command address means no MMIO. */
    static const struct vector cases[] = {
        {"slot-zero", 0u, 0u,
         0x1ec03100u, 0x00000040u, 0x1ec03000u, 0x00010000u, 0},
        {"slot-31", 31u, 0xffu,
         0x1ec0317cu, 0x0000ff40u, 0x1ec0307cu, 0x8003ff05u, 0},
        {"missing-bit16", 7u, 2u,
         0x1ec0311cu, 0x00000240u, 0x1ec0301cu, 0x80020240u, -8},
        {"owner-mismatch", 4u, 1u,
         0x1ec03110u, 0x00000140u, 0x1ec03010u, 0x00010540u, -8},
        {"full-hart", 1u, 0x103u,
         0x1ec03104u, 0x00000340u, 0x1ec03004u, 0x00010340u, -8},
        {"first-invalid", 32u, 2u, 0u, 0u, 0u, 0u, -1},
        {"wide-selector", 0x00010007u, 3u, 0u, 0u, 0u, 0u, -1},
        {"unsigned-range", 0x80000000u, 0u, 0u, 0u, 0u, 0u, -1},
        {"max-selector", UINT32_MAX, 1u, 0u, 0u, 0u, 0u, -1},
    };
    static const struct vector after_helper = {
        "helper-before-load", 2u, 3u,
        0x1ec03108u, 0x00000340u, 0x1ec03008u, 0x00010300u, 0
    };

    const size_t n = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < n; ++i)
        run_case(&cases[i], cases[i].selector, true);
    run_case(&after_helper, 32u, true);

    /* Check each legal slot for each possible low-two-bit hart value. */
    unsigned grid_count = 0u;
    for (uint32_t hart = 0u; hart < 4u; ++hart) {
        for (uint32_t selector = 0u; selector < 32u; ++selector) {
            const struct vector v = {
                .name = "grid",
                .selector = selector,
                .hart = hart,
                .command_addr = 0x1ec03100u + 4u * selector,
                .command_word = 64u + 256u * hart,
                .status_addr = 0x1ec03000u + 4u * selector,
                .status_word = 0x10000u + 256u * hart,
                .rc = 0,
            };
            run_case(&v, selector, false);
            ++grid_count;
        }
    }
    printf("ok: %zu focused cases and %u selector/hart grid cases\n",
           n + 1u, grid_count);
    return 0;
}
