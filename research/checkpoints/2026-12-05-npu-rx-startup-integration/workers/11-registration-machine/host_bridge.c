/* Hosted-only primitive bridge. It never dereferences a guest address. */
#include "w19.h"
#ifndef W19_HOSTED
#error "The test bridge requires W19_HOSTED"
#endif

typedef uint32_t (*read_fn)(uint32_t, unsigned);
typedef void (*write_fn)(uint32_t, unsigned, uint32_t);
typedef uint32_t (*call_fn)(uint32_t, unsigned, uint32_t, uint32_t, uint32_t, uint32_t);
typedef void (*fence_fn)(void);

static read_fn reader;
static write_fn writer;
static call_fn caller;
static fence_fn fence;

void w19_bind(read_fn r, write_fn w, call_fn c, fence_fn f)
{
    reader = r;
    writer = w;
    caller = c;
    fence = f;
}

uint32_t w19_read(uint32_t address, unsigned width)
{
    return reader(address, width);
}

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    writer(address, width, value);
}

uint32_t w19_call(uint32_t address, unsigned argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3)
{
    return caller(address, argc, a0, a1, a2, a3);
}

void w19_fence(void)
{
    fence();
}
