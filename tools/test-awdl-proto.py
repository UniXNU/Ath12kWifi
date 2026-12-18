#!/usr/bin/env python3
"""Host ASan/UBSan test suite for M-C2 software AWDL protocol engine and ath12k live bridge patches."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
out = root / "out/awdl-proto-test"
out.mkdir(parents=True, exist_ok=True)
(out / "report.json").unlink(missing_ok=True)

# 1. Verify prepare.sh applies all patches (including ath12k-awdl-live-bridge.patch) cleanly.
subprocess.run(["bash", str(root / "tools/prepare.sh")], check=True)

compiler = shutil.which("clang") or "cc"
resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True).strip() + "/include"
for target in ("wmi.c", "dp.c", "dp_tx.c", "dp_rx.c", "dp_peer.c", "peer.c", "mac.c", "wifi7/hw.c", "wifi7/dp_tx.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c"):
    chk = [
        compiler, "-fsyntax-only", "-ffreestanding", "-std=gnu11", "-w", "-DCONFIG_ATH12K_DEBUG",
        "-nostdinc", "-isystem", str(root / "shim/libc"), "-isystem", resource,
        "-include", "lx_pci.h",
        "-I", str(root / "shim/include"),
        "-I", str(root / "include"),
        "-I", str(root / "out/pinned"),
        "-I", str(root / "out/ath12k-src"),
        "-I", str(root / "out/ath12k-src/wifi7"),
        str(root / "out/ath12k-src" / target),
    ]
    r = subprocess.run(chk, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit(f"FAIL: patched out/ath12k-src/{target} syntax check failed")

# 2. Build and run strict -Wall -Wextra -Werror ASan/UBSan M-C2 protocol suite.
exe = out / "awdl-proto-test"
sources = [
    root / "src/nw_p2p_awdl.c",
    root / "src/nw_awdl_proto.c",
    root / "tests/awdl_proto_test.c",
]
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
    raise SystemExit(f"FAIL: awdl_proto_test build failed; see {out / 'build.log'}")

run = subprocess.run(
    [str(exe)],
    capture_output=True,
    text=True,
    timeout=30,
    env={**os.environ, "UBSAN_OPTIONS": "halt_on_error=1", "ASAN_OPTIONS": "detect_leaks=0"},
)
sys.stderr.write(run.stderr)
if run.returncode != 0:
    raise SystemExit(f"FAIL: awdl_proto_test exited with {run.returncode}")
print(run.stdout, end="")

# 3. Verify freestanding kernel-mode compilation of src/nw_awdl_proto.c.
resource = subprocess.check_output([compiler, "-print-resource-dir"], text=True).strip() + "/include"
fs_obj = out / "nw_awdl_proto.freestanding.o"
fs_cmd = [
    compiler, "-c", "-O2", "-ffreestanding", "-fno-builtin", "-fno-common",
    "-fno-strict-aliasing", "-fwrapv", "-fno-stack-protector", "-std=gnu11",
    "-Wall", "-Wextra", "-Werror",
    "-nostdinc", "-isystem", str(root / "shim/libc"), "-isystem", resource,
    "-I", str(root / "include"),
    str(root / "src/nw_awdl_proto.c"),
    "-o", str(fs_obj),
]
r = subprocess.run(fs_cmd, capture_output=True, text=True)
if r.returncode != 0:
    sys.stderr.write(r.stderr)
    raise SystemExit("FAIL: freestanding compile check of src/nw_awdl_proto.c failed")

# 4. Verify P2P_DEVICE wdev lifecycle and Bug B/C/D + cd88l guards in bridge + patched ath12k mac.c.
bridge_src = (root / "src/nw_awdl_bridge.c").read_text()
for needle in (
    "cfg80211_init_wdev(wdev);",
    "cfg80211_register_wdev(rdev, wdev);",
    "rt->p2p_wdev->is_running = true;",
    "rdev->opencount++;",
    "cfg80211_stop_p2p_device(rdev, rt->p2p_wdev);",
    "nw_awdl_bridge_drain_scan_events",
    "nw_awdl_bridge_quiesce_p2p_device",
    "awdl_hw_roc_has_tx_margin",
    "NW_AWDL_ROC_SW_GRACE_MS",
    "wiphy_work_flush(&rdev->wiphy, NULL);",
    "rt->hw_roc_start_ms = lx_now_ms();",
    "awdl_offchan_roc_gap_ms",
    "int nw_wifi_awdl_tx_action(",
    "int nw_wifi_awdl_set_service_tlvs(",
    "rt->tx_kick = false;",
    "g_awdl_cfg.sleep_quiesced = false;",
    "void nw_awdl_mgmt_tx_compl_hook(",
    "awdl_hw_set_rx_filter(rt, want_rx_mode);",
    "awdl_idle_unique_offchan_count(",
    "NW_AWDL_BRIDGE_SELF_METRIC",
    "NW_AWDL_SLAVE_MIF_PERIOD_MS",
    "void nw_awdl_mon_stat_hook(",
    "NW_AWDL_STA_STREAM_XFER_GAP_MS",
    "nw_awdl_proto_note_rx_eth",
    "#define NW_AWDL_STA_QUIET_ROC_GAP_MS   960u",
    "#define NW_AWDL_STA_STREAM_ROC_GAP_MS 1000u",
    "#define NW_AWDL_STA_BULK_ROC_GAP_MS   8000u",
    "#define NW_AWDL_DISCOVERY_BOOST_MS    3000u",
    "discovery_boost_until_ms",
    "awdl_hw_set_rx_filter(rt, 0);",
):
    if needle not in bridge_src:
        raise SystemExit(f"FAIL: src/nw_awdl_bridge.c missing required invariant: {needle}")
if "if (cfg.enable) g_awdl_cfg.sleep_quiesced = false;" in bridge_src:
    raise SystemExit("FAIL: sleep_quiesced must be cleared unconditionally when consumed")
if "slot_freq != rt->last_slot_freq" in bridge_src:
    raise SystemExit("FAIL: src/nw_awdl_bridge.c must not trigger state_changed on slot_freq toggles")
proto_hdr = (root / "include/nw_awdl_proto.h").read_text()
if "#define NW_AWDL_TLV_CHANSEQ              0x12u" not in proto_hdr:
    raise SystemExit("FAIL: include/nw_awdl_proto.h NW_AWDL_TLV_CHANSEQ must be 0x12u")
mac_src = (root / "out/ath12k-src/mac.c").read_text()
fn_finish = mac_src[mac_src.index("void __ath12k_mac_scan_finish("):]
fn_finish = fn_finish[:fn_finish.index("\n}\n")]
vdev_q = fn_finish.index("wiphy_work_queue(ar->ah->hw->wiphy, &ar->scan.vdev_clean_wk);")
roc_exp = fn_finish.index("ieee80211_remain_on_channel_expired(hw);")
if vdev_q >= roc_exp:
    raise SystemExit("FAIL: __ath12k_mac_scan_finish must queue vdev_clean_wk before hw_roc_done")
fn_timeout = mac_src[mac_src.index("static void ath12k_scan_timeout_work("):]
fn_timeout = fn_timeout[:fn_timeout.index("\n}\n")]
if "wiphy_work_flush(ath12k_ar_to_hw(ar)->wiphy, &ar->scan.vdev_clean_wk);" not in fn_timeout:
    raise SystemExit("FAIL: ath12k_scan_timeout_work must flush vdev_clean_wk before unlocking wiphy")
if "if (!ahvif->links_map && ahvif->vif->type != NL80211_IFTYPE_P2P_DEVICE)" not in mac_src:
    raise SystemExit("FAIL: ath12k_mac_find_link_id_by_ar must allocate P2P_DEVICE on ATH12K_FIRST_SCAN_LINK")
if "arvif->ahvif->vif->type == NL80211_IFTYPE_P2P_DEVICE &&" not in mac_src:
    raise SystemExit("FAIL: ath12k_scan_vdev_clean_work must keep P2P_DEVICE scan vdev warm while AWDL active")
hw_src = (root / "out/ath12k-src/wifi7/hw.c").read_text()
if "!rcu_access_pointer(ahvif->link[link_id])" not in hw_src:
    raise SystemExit("FAIL: wifi7/hw.c missing defensive P2P_DEVICE link_id fallback")
wmi_src = (root / "out/ath12k-src/wmi.c").read_text()
if "nw_awdl_mgmt_tx_compl_hook(status, msdu->data, msdu->len);" not in wmi_src:
    raise SystemExit("FAIL: wmi.c missing nw_awdl_mgmt_tx_compl_hook in wmi_process_mgmt_tx_comp")
if ("case WMI_OFFCHAN_DATA_TX_COMPLETION_EVENTID:" not in wmi_src or
        "ath12k_offchan_data_tx_compl_event(ab, skb);" not in wmi_src or
        "[WMI_TAG_OFFCHAN_DATA_TX_COMPL_EVENT] = {" not in wmi_src):
    raise SystemExit("FAIL: wmi.c does not complete WMI_OFFCHAN_DATA_TX_COMPLETION_EVENTID through wmi_process_mgmt_tx_comp")
if ("offchan_data ? WMI_OFFCHAN_DATA_TX_SEND_CMDID :" not in wmi_src or
        "offchan_data ? WMI_TAG_OFFCHAN_DATA_TX_SEND_CMD :" not in wmi_src or
        "ieee80211_is_data(hdr->frame_control) &&\n\t    !is_multicast_ether_addr(hdr->addr1)" not in wmi_src):
    raise SystemExit("FAIL: wmi.c does not send P2P-device unicast data with WMI_OFFCHAN_DATA_TX_SEND_CMDID")
if ("arg->scan_f_promisc_mode = !(roc_cfg & 1);" not in mac_src or
        "if (roc_cfg & 2)\n\t\t\t\targ->scan_f_passive = 0;" not in mac_src):
    raise SystemExit("FAIL: mac.c AWDL ROC does not honour the rxcfg ROC scan variants")
if ("if (awdl_roc) {" not in mac_src or
        mac_src.count("ar->scan.is_roc ? msecs_to_jiffies(150) : 3 * HZ") < 2):
    raise SystemExit("FAIL: mac.c missing non-blocking AWDL ROC and bounded ROC scan timeouts")
if ("nw_awdl_bridge_register_hw_dp(&ath12k_awdl_hw_dp_ops," not in mac_src or
        "ath12k_awdl_dp_sync_vdev(" not in mac_src):
    raise SystemExit("FAIL: mac.c missing WCN7850 AWDL hardware datapath registration")
dp_peer_src = (root / "out/ath12k-src/dp_peer.c").read_text()
if ("if (!peer_id || peer_id >= ATH12K_DP_PEER_ID_INVALID)" in dp_peer_src or
        "if (peer_id >= ATH12K_DP_PEER_ID_INVALID)" not in dp_peer_src):
    raise SystemExit("FAIL: dp_peer.c must allow valid peer_id == 0 (B7 fix)")
dp_rx_src = (root / "out/ath12k-src/dp_rx.c").read_text()
if "nw_awdl_is_action_frame(" not in dp_rx_src:
    raise SystemExit("FAIL: dp_rx.c missing nw_awdl_is_action_frame Action RXDMA capture")
w7_dp_rx_src = (root / "out/ath12k-src/wifi7/dp_rx.c").read_text()
if "HTT_RX_MO_MGMT_PKT_FILTER_TLV_FLAGS1_ACTION_NOACK" not in w7_dp_rx_src:
    raise SystemExit("FAIL: wifi7/dp_rx.c missing ACTION_NOACK RXDMA filter")
if "HAL_RXDMA_MONITOR_STATUS" not in w7_dp_rx_src:
    raise SystemExit("FAIL: wifi7/dp_rx.c missing HAL_RXDMA_MONITOR_STATUS AWDL filter setup")
if "nw_awdl_is_action_frame(" not in w7_dp_rx_src:
    raise SystemExit("FAIL: wifi7/dp_rx.c missing nw_awdl_is_action_frame RXDMA err capture")
if "rx_status.flag &= ~RX_FLAG_DUP_VALIDATED;" not in w7_dp_rx_src:
    raise SystemExit("FAIL: wifi7/dp_rx.c reinject path must clear RX_FLAG_DUP_VALIDATED (cd88av)")
w7_dp_mon_src = (root / "out/ath12k-src/wifi7/dp_mon.c").read_text()
if "nw_awdl_mon_stat_hook(" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing AWDL monitor-ring interception")
if "pmon->decap_format = DP_RX_DECAP_TYPE_RAW;" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing per-PPDU decap_format reset")
if "ath12k_dp_extract_rx_desc_data(" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing per-MPDU hal_rx_desc extraction")
if w7_dp_mon_src.index("ath12k_dp_extract_rx_desc_data(") > w7_dp_mon_src.index("ath12k_dp_mon_rx_merg_msdus("):
    raise SystemExit("FAIL: wifi7/dp_mon.c AWDL interception must precede ath12k_dp_mon_rx_merg_msdus")
if "num_rxdma_dst_ring" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing WCN7850 rxdma_err_dst_ring clamp")
if "ath12k_wifi7_awdl_reinject_is_dup(" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing per-MPDU reinject duplicate filter (cd88av)")
if "if (ar->monitor_started) {\n\t\t\t\t\tif (ath12k_dp_mon_comp_ppduid(" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c must guard ppdu_id mismatch stall behind ar->monitor_started (cd88av)")
if "if (!ar->monitor_started && nw_awdl_bridge_is_active() && orig_budget > 0)" in w7_dp_mon_src or \
   "if (!dest_drained && !ar->monitor_started && orig_budget > 0)" in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c must NOT drain rxdma_err_dst_ring outside PPDU_DONE (cd88aw safety)")
if "(*budget > 0) ? *budget : orig_budget," not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing bounded PPDU_DONE mon_dest_process quota (cd88aw)")
if "ATH12K_MON_RX_DOT11_OFFSET" in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c must NOT subtract ATH12K_MON_RX_DOT11_OFFSET (truncates WCN7850 monitor frames)")
if "u32 cur_off = (cur == head) ? hdr_off : ab->hal.hal_desc_sz;" not in w7_dp_mon_src:
    raise SystemExit("FAIL: wifi7/dp_mon.c missing multi-skb continuation descriptor offset fix")
print("PASS: nw_awdl_bridge.c and patched ath12k mac.c/wmi.c/hw.c/dp_rx.c/dp_mon.c cd88aw invariants check")

(out / "report.json").write_text(json.dumps({
    "passed": True,
    "hardware_verified": False,
    "sanitizers": ["address", "undefined"],
    "freestanding_checked": True,
    "patched_ath12k_checked": ["wmi.c", "dp.c", "dp_tx.c", "dp_rx.c", "dp_peer.c", "peer.c", "mac.c", "wifi7/hw.c", "wifi7/dp_tx.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c"],
    "output": run.stdout.strip(),
    "source_sha256": {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in [
            root / "include/nw_awdl_proto.h",
            root / "src/nw_awdl_proto.c",
            root / "include/nw_awdl_bridge.h",
            root / "src/nw_awdl_bridge.c",
            root / "tests/awdl_proto_test.c",
            root / "tools/patches/ath12k-awdl-live-bridge.patch",
            root / "tools/patches/ath12k-awdl-roc-nonblocking.patch",
            root / "tools/patches/ath12k-dp-peer-id-zero.patch",
            root / "tools/patches/ath12k-awdl-reinject-dedup-and-mon-drain.patch",
            root / "tools/patches/ath12k-awdl-mon-dot11-offset.patch",
            root / "tools/patches/ath12k-awdl-hw-datapath.patch",
        ]
    },
}, indent=2) + "\n")
