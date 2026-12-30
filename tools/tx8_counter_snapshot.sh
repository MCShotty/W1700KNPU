#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# One read-only sample for an already running r6 router. An alternate
# debugfs root allows replay against fixtures without any router access.
set -eu
root=${1:-/sys/kernel/debug}
if [ "$#" -gt 1 ]; then
    echo "Usage: sh tx8_counter_snapshot.sh [debugfs-root]" >&2
    exit 2
fi
found=0
for radio in "$root"/ieee80211/phy*/mt76/npu_state; do
    [ -r "$radio" ] || continue
    # Some builds share one radio device across all the bands. Keep each
    # block separate and never add readings from different debugfs paths.
    awk '
        /^(provider_attached|ppe_attached|tx8_dual|tx8_shared_ppe|tx8_wmm_guard): [01]$/ { print; next }
        /^tx8_ppe_mlo: enabled=[01] preferred=[0-9]+ alternate=[0-9]+$/ { print; next }
        /^tx8_survey[012]: busy_pct=([0-9]|[1-9][0-9]|100) age_ticks=[0-9]+$/ { print; next }
        /^tx8_(mcu|mlo|latency|air|fallback|(band|mib|air|ac|wmm|probe)[012]): / {
            printf "%s", $1
            for (i=2; i<=NF; i++)
                if ($i ~ /^[a-z_]+=[0-9]+$/) printf " %s", $i
            print ""
        }
    ' "$radio"
    found=1
done
# Reading bind can complete or reject a G2 check. Sample status afterward,
# buffering only the redacted rows so the reported state reflects this read.
summary=
if [ -r "$root/ppe/bind" ]; then
    # Never echo raw entries. Keep packet and byte values as decimal strings
    # so awk on a 32-bit target cannot round a 64-bit counter.
    summary=$(awk '
        $2 == "BND" && length($1)==5 && $1 ~ /^[[:xdigit:]]+$/ {
            total++
            # The driver has already checked the live owner. This label
            # is independent of CDM4 enrollment, including after slot 512.
            if (index($0, " mlo_band=")) {
                tags=0
                for (j=3;j<=NF;j++) if ($j ~ /^mlo_band=/) {
                    tags++
                    if ($j !~ /^mlo_band=[012]$/) bad_radio=1
                    radio=substr($j,10,1)
                }
                key=tolower($1)
                if (tags!=1 || key in labelled || key !~ /^0[0-7]/) bad_radio=1
                if (!bad_radio) {
                    labelled[key]=1
                    on_band[radio]++
                    active_mlo++
                }
            }
            info=""
            if (NF>=10 && $(NF-6) ~ /^path=(wired-to-wifi|wifi-to-wifi)$/ &&
                $(NF-5) ~ /^kind=(routed|bridge)$/ && $(NF-4) ~ /^slot=[0-9]+$/ &&
                substr($(NF-4),6)+0 < 512 && $(NF-3) ~ /^lease=[1-9][0-9]*$/) {
                slot=substr($(NF-4),6)+0
                if (slot in seen) next
                if (NF>=11 && $(NF-7) ~ /^place=/) {
                    if ($(NF-7) !~ /^place=([0-9]|1[0-5])$/) next
                    info=" " $(NF-7)
                }
                info=info " " $(NF-6) " " $(NF-5) " " $(NF-4) " " $(NF-3)
                if ($NF=="source=npu-cdm4" && $(NF-2) ~ /^packets=[1-9][0-9]*$/ &&
                    $(NF-1) ~ /^bytes=[1-9][0-9]*$/) {
                    seen[slot]=1
                    if ($(NF-6)=="path=wifi-to-wifi") w2w++
                    else down++
                    print "ppe_slot=" $1 info, $(NF-2), $(NF-1), $NF
                } else if ($NF=="source=unavailable" && $(NF-2)=="packets=n/a" && $(NF-1)=="bytes=n/a") {
                    seen[slot]=1
                    print "ppe_slot=" $1 info, $NF
                }
                next
            }
            if (NF>=10 && $(NF-6) ~ /^path=(wired|wifi-in|wifi-out)$/ &&
                $(NF-5) ~ /^bank=(lan|wan|pending)$/ && $(NF-4) ~ /^family=[01]$/ &&
                $(NF-3) ~ /^id=[0-9]+$/)
                info=" " $(NF-6) " " $(NF-5) " " $(NF-4) " " $(NF-3)
            if (info ~ /path=wired / && NF>=11 && $(NF-7) ~ /^g2_check=(1|66|63|64|126)$/)
                info=" " $(NF-7) info
            # Direct counters carry the exact seven-bit ID. A check or paired
            # probe must never be reclassified as a direct measurement.
            if (NF>=11 && $(NF-7)=="path=wired" && $(NF-6) ~ /^bank=(lan|wan)$/ &&
                $(NF-5)=="family=2" && $(NF-4) ~ /^id=([1-9]|[1-9][0-9]|1[01][0-9]|12[0-6])$/ &&
                $(NF-3) ~ /^observed=(direct|low|high|pending|ambiguous|reset|unavailable)$/) {
                info=" " $(NF-7) " " $(NF-6) " " $(NF-5) " " $(NF-4) " " $(NF-3)
                if ($(NF-2) ~ /^packets=[1-9][0-9]*$/ && $(NF-1) ~ /^bytes=[1-9][0-9]*$/) {
                    if ($NF=="source=qdma-g2" && $(NF-3)=="observed=direct") {
                        measured++
                        direct++
                    } else if ($NF=="source=qdma-g2-probe" && $(NF-3) ~ /^observed=(low|high)$/ &&
                               substr($(NF-4),4)+0 >= 65)
                        g2++
                    else next
                    print "ppe_slot=" $1 info, $(NF-2), $(NF-1), $NF
                } else if ($NF=="source=unavailable" && $(NF-3)!="observed=direct")
                    print "ppe_slot=" $1 info, $NF
                next
            }
            if (NF>=5 && $(NF-2) ~ /^packets=[0-9]+$/ && $(NF-1) ~ /^bytes=[0-9]+$/) {
                if ($NF == "source=qdma" && info !~ /path=wifi-out/) measured++
                else if ($NF == "source=qdma-probe" && info ~ /path=wifi-out bank=(lan|wan) /) probes++
                else next
                print "ppe_slot=" $1 info, $(NF-2), $(NF-1), $NF
            } else if ($NF == "source=unavailable" && info != "")
                print "ppe_slot=" $1 info, $NF
        }
        END {
            if (bad_radio) print "ppe_mlo_active=invalid"
            else if (active_mlo)
                printf "ppe_mlo_active=%d band0=%d band1=%d band2=%d\n", active_mlo, on_band[0], on_band[1], on_band[2]
            printf "ppe_bound=%d qdma_measured=%d unavailable=%d", total, measured, total-measured-probes-g2-down-w2w
            if (down || w2w) printf " wired_to_wifi=%d wifi_to_wifi=%d", down, w2w
            if (direct) printf " g2_direct=%d", direct
            if (probes) printf " qdma_probes=%d", probes
            if (g2) printf " g2_probes=%d", g2
            print ""
        }
    ' "$root/ppe/bind")
    found=1
fi
if [ -r "$root/ppe/accounting" ]; then
    awk '
    /^cdm4=(off|abi|init|stale|limit|active|readback|read|stopped|exhausted|ownership) mode=[012] capacity=(128|512) active=[0-9]+ wifi=[0-9]+ bridge=[0-9]+ full=[0-9]+ errors=[0-9]+ rejects=[0-9]+ retry=[0-9]+$/ {
        print "ppe", $0
    }
    /^mlo_binds=[0-9]+ mlo_rejected=[0-9]+ band0=[0-9]+ band1=[0-9]+ band2=[0-9]+$/ {
        print "ppe", $0
    }
    /^cdm4_limit=[0-9]+ limited=[0-9]+$/ { print "ppe", $0 }
    /^cdm4_layout=[34] alternate=[0-9]+ spill=[0-9]+ allow_spill=[01] exclusive=[0-9]+ index_first=[01]$/ { print "ppe", $0 }
    /^cdm4_seen=[0-9]+ invalid=[0-9]+ unmatched=[0-9]+ changed=[0-9]+ failed=[0-9]+$/ {
        print "ppe", $0
    }
    /^qdma=off$/ || /^lan=[01] wan=[01] active=[0-9]+ retired=[0-9]+ full=[0-9]+ errors=[0-9]+ invalid=[0-9]+$/ {
        print "ppe", $0
    }
    /^lan_slots=[0-9]+ wan_slots=[0-9]+ lan_capacity=[0-9]+ wan_capacity=[0-9]+ wifi=[01] wifi_in=[0-9]+ paired=[0-9]+ probe_limit=[0-9]+ probe_full=[0-9]+ ambiguous=[0-9]+ migrated=[01]$/ {
        print "ppe", $0
    }
    /^g2_limit=[0-9]+ g2_first=[01] g2_lan=[0-9]+ g2_wan=[0-9]+ g2_lan_capacity=[0-9]+ g2_wan_capacity=[0-9]+ g2_ambiguous=[0-9]+ policy_changes=[0-9]+$/ {
        print "ppe", $0
    }
    /^g2_bank=(lan|wan) state=(off|invalid|blocked|testing|ready|failed) reason=(none|options|memory|migration|policy|read|alias|reset|mismatch|ownership|foreign|readback) tests=[0-5] required=5 first_mask=[0-9]+ live_mask=[0-9]+ used=[0-9]+ capacity=[0-9]+ reserved=[0-9]+ retired=[0-9]+$/ {
        print "ppe", $0
    }' "$root/ppe/accounting"
    found=1
fi
if [ -n "$summary" ]; then
    printf '%s\n' "$summary"
fi
if [ "$found" = 0 ]; then
    echo "No readable mt76 or PPE debugfs counters" >&2
    exit 1
fi
