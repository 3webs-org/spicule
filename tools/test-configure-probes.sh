#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
srcdir=$(cd "$(dirname "$0")/.." && pwd)
probes=$(mktemp -d)
trap 'rm -rf "$probes"' EXIT
trap 'exit 1' HUP INT QUIT TERM
SPICULE_PROBE_CC=$(command -v "${1:?pass the Windows cross compiler}")
SPICULE_PROBE_OUTPUTS="$probes/outputs"
export SPICULE_PROBE_CC SPICULE_PROBE_OUTPUTS
cat > "$probes/probe-cc" <<'WRAPPER'
#!/bin/sh
previous=
for arg do
    if [ "$previous" = -o ]; then
        printf '%s\n' "$arg" >> "$SPICULE_PROBE_OUTPUTS"
        case "$arg" in
            ./conf*.c.o|./conf*.c.exe) ;;
            *) printf 'Unsafe compiler probe output: %s\n' "$arg" >&2; exit 1 ;;
        esac
    fi
    previous=$arg
done
exec "$SPICULE_PROBE_CC" "$@"
WRAPPER
chmod +x "$probes/probe-cc"
mkdir "$probes/build"
cd "$probes/build"
PATH="$probes:$PATH" "$srcdir/configure" --host=x86_64-win32 CC=probe-cc --disable-kernel32

# Compilers may replace their output paths, including on a failed probe.
# Check each observed path even when configure tolerates the probe failure.
test -s "$SPICULE_PROBE_OUTPUTS"
while IFS= read -r output; do
    case "$output" in
        ./conf*.c.o|./conf*.c.exe) test ! -e "$output" ;;
        *) printf 'Unexpected compiler probe output: %s\n' "$output" >&2; exit 1 ;;
    esac
done < "$SPICULE_PROBE_OUTPUTS"
