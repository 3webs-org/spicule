# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def check(build):
    source = Path(__file__).resolve().parents[1]
    stub = (source / "tools/libSystem.tbd").read_text()
    imports_allowed = set(re.search(r"^\s+symbols: \[ (.+) \]", stub, re.M)[1].split(", "))
    install_name = re.search(r"^install-name: '(.+)'$", stub, re.M)[1]
    shell = build / "obj/sh/sh.exe"
    utilities = build / "obj/bin"
    programs = [shell, *(utilities / (p.stem + ".exe") for p in sorted((source / "bin").glob("*.c")))]

    for path in (build / "lib/libc.a", build / "lib/crt1.o"):
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"{path}: missing or empty bootstrap output")

    # The public errno accessor may run on a thread's first signal.
    # Keep compiler-generated TLV and emutls calls out of its object too.
    errno_object = build / "obj/src/internal/errno.o"
    imports = subprocess.check_output(["nm", "-u", errno_object], text=True).split()
    if imports:
        raise ValueError(f"{errno_object}: unexpected imports {imports}")

    for program in programs:
        listing = subprocess.check_output(["nm", "-u", program], text=True)
        imports = {line.split()[-1] for line in listing.splitlines() if line.strip()}
        if imports - imports_allowed:
            raise ValueError(f"{program}: unexpected imports {sorted(imports - imports_allowed)}")
        listing = subprocess.check_output(["otool", "-L", program], text=True)
        dependencies = [line.split(" (", 1)[0].strip() for line in listing.splitlines()[1:]]
        if dependencies != [install_name]:
            raise ValueError(f"{program}: unexpected dylib dependencies {dependencies}")

    pipeline = '"$1" "$3" | "$2"'
    with TemporaryDirectory(dir=build / "obj") as directory:
        sample = Path(directory) / "input.txt"
        sample.write_text("pear\napple\n")
        result = subprocess.check_output(
            [shell, "-c", pipeline, "bootstrap", utilities / "cat.exe", utilities / "sort.exe", sample],
            timeout=10,
        )
    if result != b"apple\npear\n":
        raise ValueError(f"shell pipeline produced {result!r}")
    print(f"Verified {len(programs)} Darwin bootstrap programs")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
