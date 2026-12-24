#!/usr/bin/env python3
"""Apply reviewed patches to generated ath12k copies and record their identity."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
tree = root / "out/ath12k-src"
subprocess.run(["python3", str(root / "tools/fetch-sources.py"), "--check"], check=True)
records = []
patches = [("ath12k-vht-rx-mcs.patch", ["dp_rx.c"]),
           ("ath12k-encrypted-eapol.patch", ["dp_tx.c", "dp_tx.h", "wifi7/dp_tx.c"]),
           ("ath12k-dp-bank-profile-null.patch", ["dp.c"]),
           ("ath12k-reg-ranges-per-radio.patch", ["core.h", "mac.c", "reg.c"]),
           ("ath12k-bdf-fallback.patch", ["qmi.c"]),
           ("ath12k-awdl-mgmt-rx-hook.patch", ["wmi.c"]),
           ("ath12k-awdl-live-bridge.patch", ["wmi.c", "dp_rx.c", "mac.c", "wifi7/hw.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-awdl-mon-diag.patch", ["wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-awdl-monitor-vdev.patch", ["mac.c"]),
           ("ath12k-awdl-offchan-data-compl.patch", ["wmi.c"]),
           ("ath12k-awdl-offchan-data-tx.patch", ["wmi.c"]),
           ("ath12k-awdl-roc-variants.patch", ["mac.c"]),
           ("ath12k-awdl-roc-nonblocking.patch", ["mac.c"]),
           ("ath12k-dp-peer-id-zero.patch", ["dp_peer.c"]),
           ("ath12k-awdl-reinject-dedup-and-mon-drain.patch", ["wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-he-rx-tx-mcs-clamp.patch", ["dp_rx.c", "dp_htt.c", "wifi7/dp_tx.c"]),
           ("ath12k-fast-scan-no-11d.patch", ["mac.c", "wmi.c", "core.c"]),
           ("ath12k-awdl-mon-dot11-offset.patch", ["wifi7/dp_mon.c"]),
           ("ath12k-awdl-hw-datapath.patch",
            ["core.h", "dp.c", "dp_tx.c", "peer.c", "wifi7/dp_tx.c",
             "dp_rx.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c", "wmi.c", "mac.c"]),
           ("ath12k-wifi7-group-peer.patch", ["wifi7/dp_rx.c"])]
for name, targets in patches:
    patch = root / "tools/patches" / name
    inputs = {}
    for target in targets:
        destination = tree / target
        inputs[target] = destination.read_bytes()
        if destination.is_symlink():
            destination.unlink()
            destination.write_bytes(inputs[target])
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch)], cwd=tree, check=True)
    for target in targets:
        original = root / "deps/linux/drivers/net/wireless/ath/ath12k" / target
        records.append({"patch": name, "target": target,
                        "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
                        "upstream_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
                        "input_sha256": hashlib.sha256(inputs[target]).hexdigest(),
                        "output_sha256": hashlib.sha256((tree / target).read_bytes()).hexdigest()})
(root / "out/ath12k-patches.json").write_text(json.dumps(records, indent=2) + "\n")
