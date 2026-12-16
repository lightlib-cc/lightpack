#!/bin/sh
# lightpack — CRC-32 against gzip
#
# Checks the CRC-32 of <lightpack/crc32.h> against the host's gzip, on
# every length of bytes from 0 to 130, which puts the start and the end of
# the data at every offset of the eight bytes lpk_crc32_add takes at a
# time, many times over, and on four lengths around 1 MiB: 1 MiB less a
# byte, 1 MiB, 1 MiB and a byte, and 1 MiB and 56 bytes. The bytes are the
# first ones of the fixed pattern that build/crc32-check -p writes.
#
#   - build/crc32-check (tools/crc32-check.c) takes the CRC-32 of each
#     length in one piece and in pieces of odd lengths, five ways, and
#     fails unless every way gives the CRC-32 of the one piece, and that is
#     also the CRC-32 of a byte-at-a-time loop of its own. It prints each.
#   - Each CRC-32 must be the one in the trailer of gzip's output for the
#     same bytes: its last eight bytes are the CRC-32 and the length modulo
#     2^32, each least significant byte first. The length must match too.
#
# Usage, from any directory: sh ci/crc32-check.sh [BUILDDIR]
# BUILDDIR is the build directory of the tree, build by default. Build the
# program first, for the arch it is to run on:
#   ./configure release && ninja crc32-check
# The data, the outputs and a log of each difference go to
# BUILDDIR/crc32/data/.
#
# CRC32_RUN, when set, is a command put before the program, split at
# spaces: CRC32_RUN=qemu-aarch64 runs an aarch64 build's under qemu-user.
# In GitHub Actions (GITHUB_ACTIONS=true) a failure is also an error
# annotation.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=${1:-$root/build}
case $build in
    /*) ;;
    *) build=$(pwd)/$build ;;
esac
run=${CRC32_RUN:-}

fail() {
    echo "crc32-check.sh: $*" >&2
    [ "${GITHUB_ACTIONS:-}" = true ] && echo "::error title=crc32-check::$*"
    exit 1
}

for tool in gzip od tail head awk; do
    command -v "$tool" >/dev/null 2>&1 || fail "no $tool on PATH"
done
[ -x "$build/crc32-check" ] || fail "no $build/crc32-check: run ninja crc32-check first"

dir=$build/crc32/data
rm -rf "$dir"
mkdir -p "$dir"

# --- The bytes ---

longest=1048632
lengths=$(awk 'BEGIN { for (n = 0; n <= 130; n++) print n; print 1048575; print 1048576; print 1048577; print 1048632 }')
$run "$build/crc32-check" -p "$longest" > "$dir/pattern" || fail "crc32-check -p $longest failed"
size=$(wc -c < "$dir/pattern" | tr -d ' ')
[ "$size" -eq "$longest" ] || fail "crc32-check -p $longest wrote $size bytes"
files=""
for n in $lengths; do
    head -c "$n" "$dir/pattern" > "$dir/$n.bin"
    files="$files $dir/$n.bin"
done

# --- lightpack's CRC-32, in one piece and in pieces of odd lengths ---

# Unquoted, so that the names split at the spaces: no path has a space.
# shellcheck disable=SC2086
if ! $run "$build/crc32-check" $files > "$dir/lightpack.txt" 2> "$dir/lightpack.err"; then
    cat "$dir/lightpack.err" >&2
    fail "build/crc32-check found pieces that disagree with the one piece: $dir/lightpack.err has each"
fi

# --- gzip's: the CRC-32 and length of its trailer ---

: > "$dir/gzip.txt"
for n in $lengths; do
    # od prints the eight bytes in hex, separated by spaces.
    trailer=$(gzip -c -n < "$dir/$n.bin" | tail -c 8 | od -An -tx1 -v | tr -s ' \n' '  ')
    echo "$trailer $dir/$n.bin" >> "$dir/gzip.txt"
done

# --- The comparison ---

# lightpack.txt: "CRC32 LENGTH PATH"; gzip.txt: "B0 B1 B2 B3 S0 S1 S2 S3
# PATH", the CRC-32 and the length modulo 2^32, least significant byte
# first. Every path must be in each.
if ! awk -v files="$files" '
    function hex8(v,    s, i, d) {
        s = ""
        for (i = 0; i < 8; i++) {
            d = v % 16
            s = substr("0123456789abcdef", d + 1, 1) s
            v = (v - d) / 16
        }
        return s
    }
    FILENAME ~ /lightpack\.txt$/ { crc[$3] = $1; len[$3] = $2; next }
    FILENAME ~ /gzip\.txt$/ {
        host_crc[$9] = $4 $3 $2 $1
        host_len[$9] = $8 $7 $6 $5
        next
    }
    END {
        n = split(files, list, " ")
        checked = 0
        for (i = 1; i <= n; i++) {
            p = list[i]
            if (!(p in crc)) { print p ": build/crc32-check printed no line"; bad++; continue }
            if (!(p in host_crc)) { print p ": no gzip trailer"; bad++; continue }
            if (crc[p] != host_crc[p]) {
                print p ": CRC-32 " crc[p] ", gzip " host_crc[p]
                bad++
            }
            if (hex8(len[p] % 4294967296) != host_len[p]) {
                print p ": " len[p] " bytes, gzip " host_len[p] " in hex modulo 2^32"
                bad++
            }
            checked++
        }
        if (bad) exit 1
        if (checked != n || n == 0) { print "checked " checked " of " n " lengths"; exit 1 }
    }' "$dir/lightpack.txt" "$dir/gzip.txt" > "$dir/differences.txt"; then
    cat "$dir/differences.txt" >&2
    fail "$(grep -c . "$dir/differences.txt") differences from gzip: $dir/differences.txt has each"
fi
count=$(echo "$lengths" | grep -c .)

echo "crc32-check.sh: $count lengths, 0 to 130 bytes and 4 around 1 MiB, each in one piece and in pieces of odd lengths: every CRC-32 and length is gzip's"
