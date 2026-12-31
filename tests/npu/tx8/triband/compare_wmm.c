/* SPDX-License-Identifier: BSD-3-Clause */
/* Minimal state for the pinned hostapd WMM routines. */
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t le16;
#define WMM_AC_NUM 4
#define NUM_TX_QUEUES 4
#define WLAN_EID_VENDOR_SPECIFIC 221
#define WPA_DRIVER_FLAGS_AP_UAPSD 1
#define STRUCT_PACKED __attribute__((packed))
#define host_to_le16(x) (x)
#define os_memset memset
#define os_memcpy memcpy
#define os_memcmp memcmp
#define os_strcmp strcmp
#define os_strncmp strncmp
#define os_strchr strchr
#define wpa_printf(...) ((void)0)
#define MIN(a,b) ((a)<(b)?(a):(b))
#define MAX(a,b) ((a)>(b)?(a):(b))
#include "types.inc"

struct hostapd_config {
#ifndef PER_BSS_WMM
    struct hostapd_wmm_ac_params wmm_ac_params[4];
#endif
    struct hostapd_tx_queue_params tx_queue[4];
} settings;
struct hostapd_channel_data {
    int freq, wmm_rules_valid;
    struct hostapd_wmm_rule wmm_rules[4];
};
struct hostapd_hw_modes { int num_channels; struct hostapd_channel_data *channels; };
struct hostapd_iface {
    int freq, drv_flags;
    struct hostapd_hw_modes *current_mode;
    struct hostapd_wmm_ac_params prev_wmm[4];
};
struct hostapd_bss_config {
    int wmm_enabled, wmm_uapsd;
#ifdef PER_BSS_WMM
    struct hostapd_wmm_ac_params wmm_ac_params[4];
#endif
};
struct hostapd_data {
    struct hostapd_config *iconf;
    struct hostapd_bss_config *conf;
    struct hostapd_iface *iface;
    int parameter_set_count;
#ifdef PER_BSS_WMM
    struct hostapd_wmm_ac_params prev_wmm[4];
#endif
};
#include "selected.inc"

int main(int argc,char **argv)
{
    struct hostapd_bss_config bss={.wmm_enabled=1};
    struct hostapd_iface iface={0};
    struct hostapd_data hapd={.iconf=&settings, .conf=&bss, .iface=&iface};
    u8 ie[26], probe[26];
    assert(argc==2);
    defaults(&bss);
#ifdef PER_BSS_WMM
    struct hostapd_wmm_ac_params *ac = bss.wmm_ac_params;
    struct hostapd_bss_config other_bss = bss;
    struct hostapd_data other = {.iconf=&settings, .conf=&other_bss, .iface=&iface};
    assert(hostapd_wmm_params_update(&hapd));
    assert(hostapd_wmm_params_update(&other));
    assert(!hostapd_wmm_params_update(&hapd));
    assert(!hostapd_wmm_params_update(&other));
#else
    struct hostapd_wmm_ac_params *ac = settings.wmm_ac_params;
#endif
    if(strcmp(argv[1],"-"))
        assert(!hostapd_config_tx_queue(settings.tx_queue,"tx_queue_data2_burst",argv[1]));
    assert(hostapd_eid_wmm(&hapd,ie)==ie+26);
    printf("{\"wmm_ac_hex\":\"");
    for(int i=10;i<26;i++) printf("%02x",ie[i]);
    printf("\",\"ap\":[");
    for(int i=0;i<4;i++) {
        struct hostapd_tx_queue_params *q=&settings.tx_queue[(int[]){2,3,1,0}[i]];
        printf("%s[%d,%d,%d,%d]",i?",":"",q->aifs,__builtin_ffs(q->cwmin+1)-1,
               __builtin_ffs(q->cwmax+1)-1,txop(q->burst));
        ac[i].admission_control_mandatory=1;
#ifdef PER_BSS_WMM
        assert(hostapd_wmm_params_update(&hapd));
        assert(!hostapd_wmm_params_update(&other));
        assert(hostapd_eid_wmm(&other,probe)==probe+26);
        assert(!memcmp(ie,probe,26));
#endif
        assert(hostapd_eid_wmm(&hapd,probe)==probe+26);
        for(int j=10;j<26;j++) assert((ie[j]^probe[j])==(j==10+4*i ? 16 : 0));
#ifdef PER_BSS_WMM
        u8 edca[20];
        assert(hostapd_eid_edca_param_set(edca,ac)==edca+20);
        assert(!memcmp(probe+10,edca+4,16));
#endif
        ac[i].admission_control_mandatory=0;
#ifdef PER_BSS_WMM
        assert(hostapd_wmm_params_update(&hapd));
        assert(hapd.parameter_set_count==3+i*2 && other.parameter_set_count==1);
#endif
    }
    struct hostapd_channel_data chan={.wmm_rules_valid=1};
    struct hostapd_hw_modes mode={1,&chan};
    iface.current_mode=&mode;
    chan.wmm_rules[2].max_txop=10;
    hostapd_eid_wmm(&hapd,probe);
    assert(probe[20]==10 && probe[21]==0);
    bss.wmm_enabled=0;
    assert(hostapd_eid_wmm(&hapd,probe)==probe);
    puts("]}");
}
