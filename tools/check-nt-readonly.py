#!/usr/bin/env python3
# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

"""Assert the native file metadata access contract measured in probe #86."""

import argparse
import re
from pathlib import Path


ACCESS_DENIED = 0xC0000022
READONLY = 0x1
INVALID_ATTRIBUTES = 0xFFFFFFFF
EXPECTED_STATUS = {
    "dos_path": 0,
    "create_readonly": 0,
    "open_data_write_before_clear": ACCESS_DENIED,
    "open_read_attributes_only": 0,
    "query_via_read_attributes_only": 0,
    "set_via_read_attributes_only": ACCESS_DENIED,
    "open_read_write_attributes": 0,
    "query_via_read_write_attributes": 0,
    "clear_via_read_write_attributes": 0,
    "open_data_write_after_clear_attempt": 0,
}
EXPECTED_READONLY = {
    "attributes_initial": True,
    "attributes_via_read_write_attributes": True,
    "attributes_after_clear_attempt": False,
}
OBSERVATION = re.compile(r"([a-z_]+)=0x([0-9a-fA-F]{8})")


def verify(path):
    observations = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        match = OBSERVATION.fullmatch(line)
        if match is None:
            raise ValueError(f"malformed observation: {line!r}")
        key, value = match.groups()
        if key in observations:
            raise ValueError(f"duplicate observation: {key}")
        observations[key] = int(value, 16)

    errors = []
    for key in sorted((EXPECTED_STATUS.keys() | EXPECTED_READONLY.keys()) - observations.keys()):
        errors.append(f"missing observation: {key}")
    for key in sorted(observations.keys() - EXPECTED_STATUS.keys() - EXPECTED_READONLY.keys()):
        errors.append(f"unexpected observation: {key}=0x{observations[key]:08x}")
    for key, expected in EXPECTED_STATUS.items():
        actual = observations.get(key)
        if actual is not None and actual != expected:
            errors.append(f"{key}: expected 0x{expected:08x}, got 0x{actual:08x}")
    for key, expected in EXPECTED_READONLY.items():
        actual = observations.get(key)
        if actual is not None and (
            actual == INVALID_ATTRIBUTES or bool(actual & READONLY) != expected
        ):
            state = "set" if expected else "clear"
            errors.append(f"{key}: expected valid attributes with readonly {state}, got 0x{actual:08x}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    args = parser.parse_args()
    try:
        errors = verify(args.observations)
    except (OSError, UnicodeError, ValueError) as exc:
        errors = [str(exc)]
    if errors:
        for error in errors:
            print(f"NT readonly contract: {error}")
        return 1
    print("NT readonly metadata access contract passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
