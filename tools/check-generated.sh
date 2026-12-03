#!/bin/sh
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

# Verify that the committed bootstrap inputs match this configuration.
set -eu

make generated
git diff --exit-code -- 'arch/*/bits/*.h.gen' 'include/*.h.gen' boot/kaem/
