#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

# Run one generated bootstrap and assert all its output files exist.
# Set KAEM, CC, bin_mkdir, bin_cp and bin_catm to absolute tool paths.
set -eu

if [ "$#" -ne 2 ]; then
	printf 'usage: %s {i386|x86_64|aarch64} empty-output-directory\n' "$0" >&2
	exit 2
fi
arch=$1
case $arch in
	i386|x86_64|aarch64) ;;
	*) printf 'unknown NT architecture: %s\n' "$arch" >&2; exit 2 ;;
esac

: "${KAEM:?set KAEM to the kaem executable}"
: "${CC:?set CC to the target TinyCC executable}"
: "${bin_mkdir:?set bin_mkdir to the helper executable}"
: "${bin_cp:?set bin_cp to the helper executable}"
: "${bin_catm:?set bin_catm to the helper executable}"

srcdir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
recipe="$srcdir/boot/kaem/build-nt-$arch.kaem"
mkdir -p -- "$2"
cd -- "$2"
if [ -n "$(ls -A)" ]; then
	printf 'bootstrap output directory must start empty: %s\n' "$PWD" >&2
	exit 2
fi

srcdir="$srcdir" CC="$CC" bin_mkdir="$bin_mkdir" bin_cp="$bin_cp" \
	bin_catm="$bin_catm" "$KAEM" --strict --file "$recipe"

require_output() {
	if [ ! -s "$1" ]; then
		printf 'missing or empty bootstrap output: %s\n' "$1" >&2
		exit 1
	fi
}
require_output lib/libc.a
require_output lib/crt1.o
require_output lib/ntdll.def
require_output obj/sh/sh.exe
for source in "$srcdir"/bin/*.c; do
	name=${source##*/}
	require_output "obj/bin/${name%.c}.exe"
done
printf 'NT %s bootstrap produced libc, CRT, shell and all utilities\n' "$arch"
