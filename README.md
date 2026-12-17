# Ath12kWifi

Qualcomm WCN7850 Wi-Fi driver for XNU (Linux `ath12k` + `mac80211`/`cfg80211` port with `wpa_supplicant` 2.12).

- Supports 2.4/5/6 GHz STA, `awdl0`/AirDrop, MHI M3 platform sleep, 70x fast channel-filtered scanning (per-scan 11D stall disabled with passive 802.11d country learning), per-radio regulatory ranges, BDF fallback, and link PHY/MCS/NSS/BW telemetry.
- `tools/source-lock.json` pins upstream sources; `tools/fetch-sources.py` and `tools/prepare.sh` fetch and patch into `deps/` and `out/`.

Build and interface details: [documentation](https://unixnu.com/drivers/ath12k-wifi). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).
