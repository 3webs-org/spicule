#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

# Check both the exports and the C call targets of the i386 assembly
# against the selected ABI. This needs no CRT or compiler runtime.
set -eu

prefix=$1
nm=$2
shift 2
srcdir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

for source in arch/i386/src/alloca.S arch/i386/src/cancel_trampoline.S \
              arch/i386/src/chkstk.S src/setjmp/i386/setjmp.S \
              src/setjmp/i386/longjmp.S src/signal/i386/altstack.S; do
	"$@" -c "$srcdir/$source" -o "$workdir/$(basename "$source" .S).o"
done
"$nm" -g "$workdir/"*.o > "$workdir/symbols"
for label in alloca __alloca __pthread_cancel_trampoline __chkstk \
             setjmp _setjmp sigsetjmp longjmp _longjmp siglongjmp \
             __sig_call_on_altstack; do
	grep -q " T $prefix$label$" "$workdir/symbols" || {
		printf 'missing i386 assembly export %s\n' "$prefix$label" >&2
		exit 1
	}
done
for label in __pthread_cancel_redirected __sigsetjmp_save __siglongjmp_restore; do
	grep -q " U $prefix$label$" "$workdir/symbols" || {
		printf 'missing i386 assembly C call target %s\n' "$prefix$label" >&2
		exit 1
	}
done
