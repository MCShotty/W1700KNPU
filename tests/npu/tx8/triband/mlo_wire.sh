#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Check the patched OpenWrt package sources natively or under qemu-aarch64.
# In cross mode use the build's staged compiler, musl and libnl-tiny.
set -eu
[ "$#" -eq 2 ] || { echo "usage: $0 HOSTAPD_SOURCE BACKPORTS_SOURCE" >&2; exit 2; }
ap=$1
bp=$2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${QEMU_AARCH64:-}" ]; then
	: "${TOOLCHAIN_DIR:?Set the OpenWrt toolchain directory}"
	: "${STAGING_DIR:?Set the OpenWrt target staging directory}"
	cc=$TOOLCHAIN_DIR/bin/aarch64-openwrt-linux-musl-gcc
	run_guest() {
		"$QEMU_AARCH64" -cpu cortex-a53 -L "$TOOLCHAIN_DIR" \
			-E "LD_LIBRARY_PATH=$STAGING_DIR/usr/lib:$TOOLCHAIN_DIR/lib" "$@"
	}
	set -- -DCONFIG_LIBNL20 "-I$STAGING_DIR/usr/include/libnl-tiny" \
		"-L$STAGING_DIR/usr/lib" -lnl-tiny
else
	cc=${HOSTCC:-cc}
	run_guest() { "$@"; }
	flags=$(pkg-config --cflags --libs libnl-3.0)
	# shellcheck disable=SC2086
	set -- $flags
fi

"$cc" -x c -include "$bp/include/uapi/linux/nl80211.h" -o "$tmp/abi" - <<'SRC'
#include <stdio.h>
int main(void)
{
	printf("#define KERNEL_NSTR_ATTR %d\n", NL80211_ATTR_W1700K_NSTR);
	printf("#define KERNEL_NSTR_FEATURE %d\n", NL80211_EXT_FEATURE_W1700K_NSTR);
}
SRC
run_guest "$tmp/abi" > "$tmp/wire-abi.h"
sed -n '/if (cmd == NL80211_CMD_ADD_LINK_STA &&$/,/goto fail;/p
        /if (cmd == NL80211_CMD_ADD_LINK_STA && params->w1700k_nstr/,/goto fail;/p' \
	"$ap/src/drivers/driver_nl80211.c" > "$tmp/encode.inc"
test -s "$tmp/encode.inc"
# libnl provides message allocation and attribute encoding. The station
# lookup and send hook use in-memory fixtures.
"$cc" -O1 -ffunction-sections -fdata-sections -Wl,--gc-sections -D_GNU_SOURCE \
	-DHOSTAPD -DCONFIG_IEEE80211BE -DCONFIG_IEEE80211AX -DCONFIG_IEEE80211AC \
	-DCONFIG_IEEE80211N -I"$tmp" -I"$ap/src" -I"$ap/src/utils" -I"$ap/src/ap" \
	"$(dirname "$0")/mlo_wire.c" "$@" -o "$tmp/wire"
run_guest "$tmp/wire"
