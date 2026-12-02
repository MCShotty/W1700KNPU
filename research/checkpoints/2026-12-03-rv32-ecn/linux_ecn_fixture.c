/* Compile the selected Linux bodies against byte-accurate host header views. */
#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define __force
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
typedef uint8_t __u8;
typedef uint16_t u16, __be16, __sum16;
typedef uint32_t u32, __be32, __wsum;
struct iphdr { uint8_t vihl, tos, before[8]; __sum16 check; uint8_t rest[8]; };
struct ipv6hdr { uint32_t words[10]; };
struct sk_buff { unsigned int ip_summed; __wsum csum; };
enum { CHECKSUM_COMPLETE = 2 };
_Static_assert(sizeof(struct iphdr) == 20 && offsetof(struct iphdr, check) == 10, "IPv4 layout");
_Static_assert(sizeof(struct ipv6hdr) == 40, "IPv6 layout");
#include "selected.inc"

int mark_ce(unsigned int ip, unsigned char *bytes, unsigned int size,
            unsigned int complete, uint32_t *sum)
{
    union { struct iphdr v4; struct ipv6hdr v6; } hdr = {0};
    struct sk_buff skb = {complete ? CHECKSUM_COMPLETE : 0, *sum};
    int ret;
    if (!((ip == 4 && size == sizeof(hdr.v4)) || (ip == 6 && size == sizeof(hdr.v6))))
        return -1;
    memcpy(&hdr, bytes, size);
    ret = ip == 4 ? IP_ECN_set_ce(&hdr.v4) : IP6_ECN_set_ce(&skb, &hdr.v6);
    memcpy(bytes, &hdr, size);
    *sum = skb.csum;
    return ret;
}
