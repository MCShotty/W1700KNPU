/* Hosted test sink only. This unit is never linked into an NPU image. */
#include "w19.h"
#include <stdlib.h>

typedef void (*sink_fn)(uint32_t, unsigned, uint32_t);
static sink_fn sink;

void w28_host_set_store(sink_fn observer) { sink = observer; }

void w19_write(uint32_t address, unsigned width, uint32_t value)
{
    if (!sink || (width != 2 && width != 4))
        abort();
    sink(address, width, width == 2 ? (uint16_t)value : value);
}
