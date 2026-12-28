#!/usr/bin/env python3
"""Run the prepared Wi-Fi 7 MPDU handler with deterministic peer lookups."""
from pathlib import Path
import subprocess
from source_fragments import function

root = Path(__file__).resolve().parents[1]
subprocess.run(["bash", "tools/prepare.sh"], cwd=root, check=True)
out = root / "out"
rx = (out / "ath12k-src/wifi7/dp_rx.c").read_text()
code = '#include "lx_pci.h"\n#include "core.h"\n#include "wifi7/dp_rx.h"\n#include "dp_peer.h"\n#include "wifi7/hal_rx.h"\n'
for name in ("ath12k_wifi7_dp_rx_h_csum_offload", "ath12k_wifi7_dp_rx_h_mpdu"):
    code += function(rx, name)
code += '#include "group_peer_test.c"\n'
source = out / "group-peer-test.c"
source.write_text(code)
flags = ["-std=gnu11", "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
         "-Wno-incompatible-pointer-types", "-Wno-macro-redefined"]
for path in ("shim/include", "include", "out/pinned", "out/ath12k-src", "out/ath12k-src/wifi7", "tests"):
    flags += ["-I", path]
subprocess.run(["clang", *flags, source, "-o", out / "group-peer-test"], cwd=root, check=True)
subprocess.run([out / "group-peer-test"], check=True)
