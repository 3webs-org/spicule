#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu

profile=$1
stage=$2

# Set up the shell separately so a failed lint check never triggers a retry.
if ! nix develop --fallback --profile "$profile" --command true; then
	echo "::warning::Could not prepare the lint shell with the Actions cache. Retrying with cache.nixos.org."
	nix develop --fallback --option substituters https://cache.nixos.org \
		--profile "$profile" --command true
fi

exec nix develop "$profile" --command tools/lint.sh "$stage"
