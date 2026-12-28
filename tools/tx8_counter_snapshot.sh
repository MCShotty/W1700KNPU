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
        /^(provider_attached|ppe_attached|tx8_dual|tx8_wmm_guard): [01]$/ { print; next }
        /^tx8_(mcu|fallback|(band|mib|air|ac|wmm)[012]): / {
            printf "%s", $1
            for (i=2; i<=NF; i++)
                if ($i ~ /^[a-z_]+=[0-9]+$/) printf " %s", $i
            print ""
        }
    ' "$radio"
    found=1
done
if [ -r "$root/ppe/accounting" ]; then
    awk '/^qdma=off$/ || /^lan=[01] wan=[01] active=[0-9]+ retired=[0-9]+ full=[0-9]+ errors=[0-9]+ invalid=[0-9]+$/ {
        print "ppe", $0
    }
    /^lan_slots=[0-9]+ wan_slots=[0-9]+ lan_capacity=[0-9]+ wan_capacity=[0-9]+ wifi=[01] wifi_in=[0-9]+ paired=[0-9]+ probe_limit=[0-9]+ probe_full=[0-9]+ ambiguous=[0-9]+ migrated=[01]$/ {
        print "ppe", $0
    }
    /^g2_limit=[0-9]+ g2_first=[01] g2_lan=[0-9]+ g2_wan=[0-9]+ g2_lan_capacity=[0-9]+ g2_wan_capacity=[0-9]+ g2_ambiguous=[0-9]+ policy_changes=[0-9]+$/ {
        print "ppe", $0
    }' "$root/ppe/accounting"
    found=1
fi
if [ -r "$root/ppe/bind" ]; then
    # Never echo raw entries. Keep packet and byte values as decimal strings
    # so awk on a 32-bit target cannot round a 64-bit counter.
    awk '
        $2 == "BND" && length($1)==5 && $1 ~ /^[[:xdigit:]]+$/ {
            total++
            info=""
            if (NF>=10 && $(NF-6) ~ /^path=(wired|wifi-in|wifi-out)$/ &&
                $(NF-5) ~ /^bank=(lan|wan|pending)$/ && $(NF-4) ~ /^family=[01]$/ &&
                $(NF-3) ~ /^id=[0-9]+$/)
                info=" " $(NF-6) " " $(NF-5) " " $(NF-4) " " $(NF-3)
            # G2 IDs are the programmed tag. observed identifies the
            # active member of the paired reads. Keep these out of TC totals.
            if (NF>=11 && $(NF-7)=="path=wired" && $(NF-6) ~ /^bank=(lan|wan)$/ &&
                $(NF-5)=="family=2" && $(NF-4) ~ /^id=(6[5-9]|[7-9][0-9]|1[01][0-9]|12[0-6])$/ &&
                $(NF-3) ~ /^observed=(low|high|pending|ambiguous|reset|unavailable)$/) {
                info=" " $(NF-7) " " $(NF-6) " " $(NF-5) " " $(NF-4) " " $(NF-3)
                if ($NF=="source=qdma-g2-probe" && $(NF-3) ~ /^observed=(low|high)$/ &&
                    $(NF-2) ~ /^packets=[1-9][0-9]*$/ && $(NF-1) ~ /^bytes=[1-9][0-9]*$/) {
                    print "ppe_slot=" $1 info, $(NF-2), $(NF-1), $NF
                    g2++
                } else if ($NF=="source=unavailable")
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
            printf "ppe_bound=%d qdma_measured=%d unavailable=%d", total, measured, total-measured-probes-g2
            if (probes) printf " qdma_probes=%d", probes
            if (g2) printf " g2_probes=%d", g2
            print ""
        }
    ' "$root/ppe/bind"
    found=1
fi
if [ "$found" = 0 ]; then
    echo "No readable mt76 or PPE debugfs counters" >&2
    exit 1
fi
