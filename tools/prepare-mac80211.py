#!/usr/bin/env python3
"""Stage locked mac80211 sources (unmodified except the patches listed below) and remove tracing instrumentation."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import subprocess

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--subsystem", choices=("mac80211", "cfg80211"), default="mac80211")
args = parser.parse_args()
subprocess.run(["python3", str(root / "tools/fetch-sources.py"), "--check"], check=True)
subprocess.run(["bash", str(root / "tools/pin-headers.sh")], check=True)
source = root / "deps/linux"
source_tree = "net/mac80211" if args.subsystem == "mac80211" else "net/wireless"
output = root / "out" / args.subsystem
output.mkdir(parents=True, exist_ok=True)
# Generated patched copies: AWDL sends data frames from the P2P device (no associated station) and needs
# the P2P device vif to carry awdl0's own MAC address so firmware ACKs unicast frames addressed to awdl0.
patches = {
    "iface.c": "tools/patches/mac80211-awdl-p2p-device-macaddr.patch",
    "tx.c": "tools/patches/mac80211-awdl-p2p-device-data.patch",
} if args.subsystem == "mac80211" else {}
paths = sorted((source / source_tree).glob("*.[ch]"))
trace_names = set()
patched = []
for path in paths:
    if path.name in ("trace.h", "trace_msg.h"):
        continue
    destination = output / path.name
    if destination.is_symlink() or (path.name in patches and destination.exists()):
        destination.unlink()
    elif destination.exists():
        raise SystemExit(f"preserve non-generated source: {destination}")
    if path.name in patches:
        contents = path.read_bytes()
        destination.write_bytes(contents)
        patch = root / patches[path.name]
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch", "-p1", "-i", str(patch)],
                       cwd=output, check=True, stdout=subprocess.DEVNULL)
        patched.append({"source": str(path.relative_to(source)), "patch": patches[path.name],
                        "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
                        "input_sha256": hashlib.sha256(contents).hexdigest(),
                        "output_sha256": hashlib.sha256(destination.read_bytes()).hexdigest()})
    else:
        destination.symlink_to(path)
    trace_names.update(re.findall(r"\b(trace_[a-zA-Z0-9_]+)\s*\(", path.read_text()))
trace = "/* Tracing is disabled; protocol sources are unchanged. */\n"
trace += "\n".join(f"#define {name}(...) ((void)0)" for name in sorted(trace_names)) + "\n"
(output / "trace.h").write_text(trace)
(output / "trace_msg.h").write_text(trace)
(output / "source.json").write_text(json.dumps({
    "linux_commit": json.loads((root / "tools/source-lock.json").read_text())["linux"]["commit"],
    "source_files": [str(path.relative_to(source)) for path in paths],
    "instrumentation_only": ["trace.h", "trace_msg.h"],
    "patched": patched,
}, indent=2) + "\n")
print(f"staged {len(paths)} {args.subsystem} source/header files: {output}")
