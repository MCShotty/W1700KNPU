#!/bin/sh
set -eu
umask 022
script=$1
work=$2
pin=$3
lockfd=$4
shift 4
# Preserve the lock in this shell; the native configure child needs none of the Python verifier's memory.
"$@" </dev/null >"$work/native-configure.log" 2>&1
exec /usr/bin/python3 -B "$script" "${work##*/}" --finish "$pin" "$lockfd"
