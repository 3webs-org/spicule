#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
profile="$work/profile with spaces"
stage=ownership
export CI_LINT_TEST_LOG="$work/calls"

cat > "$work/nix" <<'MOCK'
#!/bin/sh
set -eu
{
	printf '%s|' "$@"
	printf '\n'
} >> "$CI_LINT_TEST_LOG"
[ "$1" = develop ] || exit 97
case "$2:$3" in
	--fallback:--profile) exit "$CI_LINT_TEST_SETUP" ;;
	--fallback:--option) exit "$CI_LINT_TEST_RETRY" ;;
	*:--command) exit "$CI_LINT_TEST_STAGE" ;;
	*) exit 98 ;;
esac
MOCK
chmod +x "$work/nix"

setup="develop|--fallback|--profile|$profile|--command|true|"
retry="develop|--fallback|--option|substituters|https://cache.nixos.org|--profile|$profile|--command|true|"
lint="develop|$profile|--command|tools/lint.sh|$stage|"

check() {
	name=$1
	expect=$2
	export CI_LINT_TEST_SETUP="$3" CI_LINT_TEST_RETRY="$4" CI_LINT_TEST_STAGE="$5"
	shift 5
	printf '%s\n' "$@" > "$work/expected"
	: > "$CI_LINT_TEST_LOG"
	rc=0
	PATH="$work:$PATH" tools/ci-lint-nix.sh "$profile" "$stage" > "$work/output" 2>&1 || rc=$?
	if [ "$rc" -ne "$expect" ]; then
		printf '%s: expected exit %s, got %s\n' "$name" "$expect" "$rc" >&2
		cat "$work/output" >&2
		exit 1
	fi
	if ! diff -u "$work/expected" "$CI_LINT_TEST_LOG"; then
		printf '%s: unexpected Nix invocations\n' "$name" >&2
		exit 1
	fi
}

check 'cache hit' 0 0 17 0 "$setup" "$lint"
check 'lint failure on cache hit' 23 0 17 23 "$setup" "$lint"
check 'cache fallback' 0 19 0 0 "$setup" "$retry" "$lint"
check 'lint failure after cache fallback' 23 19 0 23 "$setup" "$retry" "$lint"
check 'both setup attempts fail' 17 19 17 0 "$setup" "$retry"
printf 'Nix lint setup selftest passed\n'
