<p align="center">
  <a href="https://github.com/UniXNU/UniXNU">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/UniXNU/UniXNU/main/assets/logo-dark.svg">
      <img alt="UniXNU" src="https://raw.githubusercontent.com/UniXNU/UniXNU/main/assets/logo-light.svg" width="160">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://unixnu.com"><img alt="Documentation" src="https://img.shields.io/badge/docs-unixnu.com-2A5BD7?logo=readthedocs&logoColor=white"></a>
  <a href="https://t.me/unixnu"><img alt="Telegram" src="https://img.shields.io/badge/Telegram-@unixnu-26A5E4?logo=telegram&logoColor=white"></a>
  <a href="https://discord.gg/n6qdhfYPnP"><img alt="Discord" src="https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white"></a>
  <a href="https://github.com/UniXNU/UniXNU"><img alt="Start here" src="https://img.shields.io/badge/start%20here-UniXNU%2FUniXNU-111111?logo=github&logoColor=white"></a>
</p>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

# Ath12kWifi

Wi-Fi driver for the Qualcomm WCN7850: the Linux ath12k, mac80211 and cfg80211 code built for the kernel of macOS and iOS.

Part of [UniXNU](https://github.com/UniXNU/UniXNU). To build a system for a device, start there.

## Hardware

| Part | System | Device |
| --- | --- | --- |
| WCN7850 on PCIe (`17cb:1107`) | macOS 27.3 | sheng |
| The same | iOS 27.0.1 | fuxi |

## What works

- Station mode on 2.4 and 5 GHz, for open, WPA2-Personal and WPA3-Personal (SAE) networks. wpa_supplicant 2.12 does the key exchange.
- Scans with country information learned from the received beacons.
- AWDL for AirDrop, next to the normal connection.
- Sleep: the PCIe link goes to the MHI M3 state. The chip can keep the connection and wake the system for a frame to this device.
- Link information: signal, rate, MCS, streams and channel width.

## Use in a build

```xml
<project name="Ath12kWifi" path="external/drivers/Ath12kWifi" remote="unixnu" revision="<commit>" />
```

Component name in `products.toml`: `Ath12kWifi`. The device scripts `build-ath12k-wifi.py` and `build-wifi-userspace.py` build the kernel objects and the supplicant. They fetch the pinned sources of `tools/source-lock.json`.
The board code calls `nw_wifi_start` with two structures of `include/nw_abi.h`:

| Structure | The board fills in |
| --- | --- |
| `struct lx_platform` | Time, sleep, memory, DMA memory, log and `fw_get` for the firmware files |
| `struct nw_board` | Register window, PCI configuration access, MSI target and PCI device number |

The board also powers the chip, trains the PCIe link, publishes the network interface and runs `nw_wifi_step` on one thread. The chip reaches 32-bit addresses only, so its DMA memory needs a window in the SMMU. [ShengUfs](https://github.com/UniXNU/ShengUfs) sets it up.
Firmware files: `amss.bin`, `m3.bin` and `board-2.bin`, pinned in `firmware/wcn7850/manifest.json` of the device repository.

## Options

The module itself reads no boot arguments. The boards read these:

| Boot argument | Values | Default | Effect |
| --- | --- | --- | --- |
| `wifi` | 0 to 5 | 0 | 5 starts Wi-Fi; 1 to 4 stop at an earlier step of the start |
| `awdl` | 0, 1 | 0 on sheng, 1 on fuxi | AWDL |
| `log-wifi` | 0, 1 | 0 | 1 adds diagnostics to the log |

## Source

| Directory | Contents |
| --- | --- |
| `include/` | Interface to the board |
| `src/` | Device, MHI, QRTR, control and AWDL code |
| `shim/` | Linux kernel interfaces on XNU |
| `userspace/` | Supplicant backend |
| `tools/` | Source lock, preparation, patches for the Linux code, tests |

## Checks

```sh
python3 tools/test-control.py            # needs no download
bash tools/fetch-sources.sh              # downloads the pinned sources to deps/
python3 tools/test-mainline-runtime.py   # also the other tools/test-*.py
```

## Limits

- A scan without a channel list does not cover 6 GHz.
- Enterprise networks (802.1X) are not in the supplicant profile.
- Callbacks run on the thread that calls `nw_wifi_step` and must not block.
- A scan request accepts at most 64 channels.

## License

The repository has no LICENSE file. A source file with an SPDX header names its license there. The Linux and wpa_supplicant sources that the build fetches keep their own licenses.
