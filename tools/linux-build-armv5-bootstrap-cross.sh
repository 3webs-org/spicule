#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

# Build the experimental ARMv5TE Linux executable as an initramfs entry.
# Pass an output directory, then optionally a compiler command and its
# arguments. Use Clang with LLD, or an ARM EABI cross-GCC.
set -eu

if [ "$#" -eq 0 ]; then
	printf '%s\n' "usage: $0 output-directory [compiler [compiler-argument ...]]" >&2
	exit 2
fi

out=$1
shift
if [ "$#" -eq 0 ]; then
	set -- "${SPICULE_ARMV5_CLANG:-clang}" --target=arm-linux-gnueabi -fuse-ld=lld
fi
src=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$out/include/bits" "$out/rootfs"
cat "$src/arch/arm/bits/alltypes.h.gen" "$src/include/alltypes.h.gen" > "$out/include/bits/alltypes.h"

"$@" -march=armv5te -marm -mfloat-abi=soft -std=gnu99 -nostdlib -nostdinc -static \
	-fno-stack-protector -fno-builtin -Wl,--gc-sections \
	-I"$src/arch/arm" -I"$src/arch/generic" -I"$src/include" \
	-I"$out/include" -I"$src/src/internal" -o "$out/rootfs/probe-init" \
	"$src/crt/linux/arm/start.S" "$src/src/setjmp/arm/setjmp.S" \
	"$src/src/internal/linux/arm/tls.c" "$src/src/internal/linux/arm/read_tp.S" \
	"$src/test/armv5-bootstrap-src/main.c"
