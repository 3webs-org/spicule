#!/usr/bin/env python3
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

"""Compare native Windows thread stack observations with the expected layouts."""

import argparse
import re
from pathlib import Path

IMAGE = re.compile(r"image-commit=(\d+) image-reserve=(\d+)")
SUSPENDED = r"request-commit=([0-9a-f]+) request-reserve=([0-9a-f]+)"
RUNNING = r"size=(\d+)"
LAYOUT = (
    r" status=([0-9a-f]+) commit=(\d+) reserve=(\d+) state=([0-9a-f]+)"
    r" below-commit=([0-9a-f]+)/([0-9a-f]+)"
)
IMAGE_DEFAULTS = {
    "suspended-x64": (4096, 1048576),
    "suspended-wow64": (4096, 1048576),
    "suspended-image-2m": (4096, 2097152),
}


def read_observations(path, mode):
    rows = {}
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    if mode != "running-x64":
        image = IMAGE.fullmatch(lines[0]) if lines else None
        defaults = tuple(map(int, image.groups())) if image else None
        if defaults != IMAGE_DEFAULTS[mode]:
            raise ValueError(f"image defaults {defaults}, expected {IMAGE_DEFAULTS[mode]}")
        lines = lines[1:]

    running = mode == "running-x64"
    pattern = re.compile((RUNNING if running else SUSPENDED) + LAYOUT)
    for line in lines:
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError(f"incomplete or unexpected observation {line!r}")
        fields = match.groups()
        if running:
            request = (int(fields[0]), int(fields[0]))
        else:
            request = (int(fields[0], 16), int(fields[1], 16))
        status, commit, reserve, state, below_state, below_protect = fields[-6:]
        if request in rows:
            raise ValueError(f"duplicate request {request}")
        committed, reserved = int(commit), int(reserve)
        # A query below a fully committed stack can describe an unrelated
        # mapping. Require a committed guard page only within the stack.
        below = int(below_state, 16) if committed < reserved else 0
        guard = below == 0x1000 and bool(int(below_protect, 16) & 0x100)
        rows[request] = (int(status, 16), committed, reserved, int(state, 16), below, int(guard))
    return rows


def read_expected(mode):
    expected = {}
    path = Path(__file__).with_name("expected.tsv")
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        case, *numbers = line.split("\t")
        if case == mode:
            first, second, *layout = map(int, numbers)
            request = first, second
            if request in expected:
                raise ValueError(f"duplicate expected request {request}")
            expected[request] = tuple(layout)
    if not expected:
        raise ValueError(f"no expected observations for {mode}")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("running-x64", *IMAGE_DEFAULTS))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        expected = read_expected(args.mode)
        observed = read_observations(args.output, args.mode)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{args.mode}: {error}\n")
    failures = 0
    for request in sorted(expected.keys() | observed.keys()):
        want = expected.get(request)
        got = observed.get(request)
        if want == got:
            continue
        # The default running thread can already have grown by one page
        # before it samples its own stack. Suspended probes still require
        # the exact initial commit, and the other layout fields must match.
        if (args.mode == "running-x64" and request == (0, 0)
                and want and got and want[1] == 8192 and got[1] == 4096
                and got[:1] == want[:1] and got[2:] == want[2:]):
            continue
        print(f"{args.mode} {request}: expected {want}, observed {got}")
        failures += 1
    print(f"{args.mode}: {len(expected)} expected stack layouts, {failures} mismatches")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
