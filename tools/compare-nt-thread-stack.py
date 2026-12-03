#!/usr/bin/env python3
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

import re
import sys
from pathlib import Path

ROW = re.compile(
    r"^request-commit=([0-9a-f]+) request-reserve=([0-9a-f]+) status=([0-9a-f]+)"
    r"(?: commit=(\d+) reserve=(\d+) state=([0-9a-f]+)"
    r" below-commit=([0-9a-f]+)/([0-9a-f]+))?$"
)


def read_layouts(path):
    layouts = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("request-commit="):
            continue
        match = ROW.fullmatch(line)
        if match is None:
            raise ValueError(f"{path}: incomplete observation: {line}")
        commit_request, reserve_request, status, commit, reserve, state, _, protect = match.groups()
        key = int(commit_request, 16), int(reserve_request, 16)
        if key in layouts:
            raise ValueError(f"{path}: duplicate request {key}")
        if commit is None:
            layouts[key] = (int(status, 16),)
            continue
        committed, reserved = int(commit), int(reserve)
        guard = committed < reserved and bool(int(protect, 16) & 0x100)
        layouts[key] = (int(status, 16), committed, reserved, int(state, 16), guard)
    if not layouts:
        raise ValueError(f"{path}: no stack observations")
    return layouts


def main(expected, observed):
    windows = read_layouts(Path(expected))
    wine = read_layouts(Path(observed))
    failures = 0
    for request in sorted(windows.keys() | wine.keys()):
        if windows.get(request) == wine.get(request):
            continue
        print(f"{request}: Windows {windows.get(request)}, Wine {wine.get(request)}")
        failures += 1
    print(f"{len(windows)} Windows measurements, {failures} differences")
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
