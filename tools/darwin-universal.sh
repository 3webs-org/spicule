#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later
#
# darwin-universal.sh PREFIX [JOBS] -- build spicule for macOS on both
# arm64 and x86_64 and install one universal tree under PREFIX: fat
# libc.a and crt1.o, so `clang -arch arm64 -arch x86_64` builds universal
# programs against it, and fat utilities and sh.
#
# Each architecture has its own source selection (arch/<arch>/, the
# src/*/darwin/<arch>/ files), so one compiler invocation cannot cover
# both: each is configured and built out of tree, installed into its own
# staging directory, and the two trees are merged. A file identical in
# both is installed once; a Mach-O object, archive or program is combined
# with lipo; a header that differs (page size, long double, fenv, jmp_buf
# live in include/bits/) is installed per architecture under
# include/bits/<arch>/ with a wrapper at its usual path that includes the
# compiling architecture's copy. Any other difference is an error.

set -eu

[ $# -ge 1 ] || { echo "usage: $0 PREFIX [JOBS]" >&2; exit 2; }
prefix=$1
jobs=${2:-$(sysctl -n hw.ncpu 2>/dev/null || echo 4)}
# `CDPATH=` is an assignment prefixing the `cd`, not a botched assignment.
# shellcheck disable=SC1007
srcdir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/spicule-universal.XXXXXX")
trap 'rm -rf "$work"' EXIT

for arch in aarch64 x86_64; do
	mkdir "$work/build-$arch" "$work/stage-$arch"
	(
		cd "$work/build-$arch"
		"$srcdir/configure" --platform=darwin --host="$arch-darwin" --prefix=/ CC="${CC:-clang}" > configure.log
		make -j"$jobs" all > build.log 2>&1 || { tail -40 build.log >&2; exit 1; }
		make install DESTDIR="$work/stage-$arch" > install.log 2>&1 || { tail -40 install.log >&2; exit 1; }
	)
done

a="$work/stage-aarch64"
x="$work/stage-x86_64"
mkdir -p "$prefix"
(cd "$a" && find . -type f | sort) > "$work/files-aarch64"
(cd "$x" && find . -type f | sort) > "$work/files-x86_64"
if ! cmp -s "$work/files-aarch64" "$work/files-x86_64"; then
	echo "$0: the two architectures installed different file sets:" >&2
	diff "$work/files-aarch64" "$work/files-x86_64" >&2 || true
	exit 1
fi

while IFS= read -r f; do
	f=${f#./}
	out="$prefix/$f"
	mkdir -p "$(dirname "$out")"
	if cmp -s "$a/$f" "$x/$f"; then
		cp -p "$a/$f" "$out"
	elif lipo -info "$a/$f" > /dev/null 2>&1; then
		lipo -create "$a/$f" "$x/$f" -output "$out"
	else
		case $f in
		include/bits/*)
			name=${f#include/bits/}
			mkdir -p "$prefix/include/bits/aarch64" "$prefix/include/bits/x86_64"
			cp -p "$a/$f" "$prefix/include/bits/aarch64/$name"
			cp -p "$x/$f" "$prefix/include/bits/x86_64/$name"
			cat > "$out" <<EOF
/* Universal macOS install (tools/darwin-universal.sh): this header
 * differs between the architectures; include the compiling one's. */
#if defined(__aarch64__)
#include <bits/aarch64/$name>
#elif defined(__x86_64__)
#include <bits/x86_64/$name>
#else
#error "spicule: no build of bits/$name for this architecture"
#endif
EOF
			;;
		*)
			echo "$0: $f differs between the architectures and cannot be merged" >&2
			exit 1
			;;
		esac
	fi
done < "$work/files-aarch64"

echo "universal spicule installed under $prefix"
