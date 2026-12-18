#!/usr/bin/env python3
"""Host ASan/UBSan test suite for M-C1 multi-VDEV, ROC, and Apple AWDL Action frame TX/RX."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / "out/p2p-awdl-test"
out.mkdir(parents=True, exist_ok=True)
(out / "report.json").unlink(missing_ok=True)

# 1. Verify prepare.sh applies ath12k-awdl-mgmt-rx-hook.patch cleanly and wmi.c syntax-checks.
subprocess.run(["bash", str(root / "tools/prepare.sh")], check=True)

compiler = shutil.which("clang") or "cc"
resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True).strip() + "/include"
wmi_check = [
    compiler, "-fsyntax-only", "-ffreestanding", "-std=gnu11", "-w", "-DCONFIG_ATH12K_DEBUG",
    "-nostdinc", "-isystem", str(root / "shim/libc"), "-isystem", resource,
    "-include", "lx_pci.h",
    "-I", str(root / "shim/include"),
    "-I", str(root / "include"),
    "-I", str(root / "out/pinned"),
    "-I", str(root / "out/ath12k-src"),
    "-I", str(root / "out/ath12k-src/wifi7"),
    str(root / "out/ath12k-src/wmi.c"),
]
r = subprocess.run(wmi_check, capture_output=True, text=True)
if r.returncode != 0:
    sys.stderr.write(r.stderr)
    raise SystemExit("FAIL: patched out/ath12k-src/wmi.c syntax check failed")

# 2. Build and run strict -Wall -Wextra -Werror ASan/UBSan M-C1 unit suite.
exe = out / "p2p-awdl-test"
sources = [root / "src/nw_p2p_awdl.c", root / "tests/p2p_awdl_test.c"]
cmd = [
    compiler, "-std=gnu11", "-O1", "-g",
    "-Wall", "-Wextra", "-Werror",
    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
    "-I", str(root / "include"),
    *[str(s) for s in sources],
    "-o", str(exe),
]
r = subprocess.run(cmd, capture_output=True, text=True)
(out / "build.log").write_text(r.stdout + r.stderr)
if r.returncode != 0:
    sys.stderr.write(r.stderr)
    raise SystemExit(f"FAIL: p2p_awdl_test build failed; see {out / 'build.log'}")

run = subprocess.run(
    [str(exe)],
    capture_output=True,
    text=True,
    timeout=30,
    env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1", "ASAN_OPTIONS": "detect_leaks=0"},
)
sys.stderr.write(run.stderr)
if run.returncode != 0:
    raise SystemExit(f"FAIL: p2p_awdl_test exited with {run.returncode}")
print(run.stdout, end="")

# 3. Verify freestanding kernel-mode compilation of src/nw_p2p_awdl.c (matching build-ath12k-wifi.py flags).
resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True).strip() + "/include"
fs_obj = out / "nw_p2p_awdl.freestanding.o"
fs_cmd = [
    compiler, "-c", "-O2", "-ffreestanding", "-fno-builtin", "-fno-common",
    "-fno-strict-aliasing", "-fwrapv", "-fno-stack-protector", "-std=gnu11",
    "-Wall", "-Wextra", "-Werror",
    "-nostdinc", "-isystem", str(root / "shim/libc"), "-isystem", resource,
    "-I", str(root / "include"),
    str(root / "src/nw_p2p_awdl.c"),
    "-o", str(fs_obj),
]
r = subprocess.run(fs_cmd, capture_output=True, text=True)
if r.returncode != 0:
    sys.stderr.write(r.stderr)
    raise SystemExit("FAIL: freestanding compile check of src/nw_p2p_awdl.c failed")

(out / "report.json").write_text(json.dumps({
    "passed": True,
    "hardware_verified": False,
    "sanitizers": ["address", "undefined"],
    "freestanding_checked": True,
    "wmi_hook_syntax_checked": True,
    "output": run.stdout.strip(),
    "source_sha256": {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in [
            root / "include/nw_p2p_awdl.h",
            root / "src/nw_p2p_awdl.c",
            root / "tests/p2p_awdl_test.c",
            root / "tools/patches/ath12k-awdl-mgmt-rx-hook.patch",
        ]
    },
}, indent=2) + "\n")
