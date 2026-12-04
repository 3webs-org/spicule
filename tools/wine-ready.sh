#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

# A version query works before Wine initializes its prefix. Require a Windows
# process to execute in the same prefix that the tests will use.
set -eu

wine=${1:-wine}
deadline=${2:-240}
marker=spicule-wine-ready

if output=$(timeout -k 5 "$deadline" "$wine" cmd /d /c "echo $marker"); then
	if printf '%s\n' "$output" | tr -d '\r' | grep -Fxq "$marker"; then
		printf '%s\n' 'Wine ran a Windows command in the test prefix.'
		exit 0
	fi
	printf '%s\n' 'Wine readiness command did not return its expected output.' >&2
else
	status=$?
	printf 'Wine readiness failed (exit %s, time limit %s seconds).\n' "$status" "$deadline" >&2
fi
printf '%s\n' "$output" >&2
exit 1
