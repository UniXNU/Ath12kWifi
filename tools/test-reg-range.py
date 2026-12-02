#!/usr/bin/env python3
"""Host ASan/UBSan test for ath12k-reg-ranges-per-radio.patch."""
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
subprocess.run(["bash", str(root / "tools/prepare.sh")], check=True)

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "reg-range-test"
    cmd = [
        "cc", "-std=gnu11", "-O1", "-g", "-fsanitize=address,undefined",
        "-Wno-incompatible-pointer-types", "-w",
        "-include", "lx_pci.h",
        "-I", str(root / "shim/include"),
        "-I", str(root / "include"),
        "-I", str(root / "out/pinned"),
        "-I", str(root / "src"),
        "-I", str(root / "out"),
        "-I", str(root / "out/ath12k-src"),
        "-I", str(root / "out/ath12k-src/wifi7"),
        str(root / "tests/reg_range_test.c"),
        "-o", str(exe),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit("FAIL: reg_range_test build")
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stderr.write(run.stderr)
    if run.returncode != 0:
        raise SystemExit("FAIL: reg_range_test run")
    print(run.stdout.strip())
