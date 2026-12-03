#!/usr/bin/env python3
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

"""Assert the startup verdicts from an isolated NT CRT test process."""

from pathlib import Path
import subprocess
import sys


def main():
    executable = Path(sys.argv[1]).resolve(strict=True)
    for mode, expected in (
        ("--accept-boundary", 0),
        ("--reject-truncated", 0xC000007B),
    ):
        result = subprocess.run([str(executable), mode], timeout=30, check=False)
        status = result.returncode & 0xFFFFFFFF
        if status != expected:
            sys.exit(f"{mode}: expected status {expected:#010x}, got {status:#010x}")
        print(f"{mode}: observed status {status:#010x}")


if __name__ == "__main__":
    main()
