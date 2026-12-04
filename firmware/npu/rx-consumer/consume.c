#include "stage.h"

void rxs_consume(void)
{
    struct rxs_batch batch;
    rxs_gather(&batch);
    if (batch.commit)
        rxs_retire(&batch);
}
