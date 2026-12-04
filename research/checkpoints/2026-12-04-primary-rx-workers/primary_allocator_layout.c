/* Layout witness for the real napi_build_skb shared-info initialization. */
#include "mt7996.h"

const u32 primary_shared_info[] = {
    offsetof(struct skb_shared_info, nr_frags),
    offsetof(struct skb_shared_info, dataref),
    sizeof(struct skb_shared_info),
};
