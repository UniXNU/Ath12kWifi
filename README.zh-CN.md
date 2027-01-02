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

<p align="center"><a href="README.md">English</a> | 简体中文</p>

# Ath12kWifi

高通 WCN7850 的 Wi-Fi 驱动：将 Linux 的 ath12k、mac80211 与 cfg80211 代码构建到 macOS 与 iOS 内核。

本仓库属于 [UniXNU](https://github.com/UniXNU/UniXNU)。要为设备构建系统，请从那里开始。

## 硬件

| 芯片或模块 | 系统 | 设备 |
| --- | --- | --- |
| PCIe 接口的 WCN7850（`17cb:1107`） | macOS 27.3 | sheng |
| 同上 | iOS 27.0.1 | fuxi |

## 功能

- 2.4 与 5 GHz 站点模式，支持开放、WPA2 个人版与 WPA3 个人版（SAE）网络，由 wpa_supplicant 2.12 完成密钥交换。
- 扫描，并从收到的信标中获取国家信息。
- 用于 AirDrop 的 AWDL，可与普通连接同时使用。
- 睡眠：PCIe 链路进入 MHI M3 状态。芯片可保持连接，并在收到发往本机的帧时唤醒系统。
- 链路信息：信号、速率、MCS、空间流与信道带宽。

## 在构建中使用

```xml
<project name="Ath12kWifi" path="external/drivers/Ath12kWifi" remote="unixnu" revision="<commit>" />
```

`products.toml` 中的组件名：`Ath12kWifi`。设备脚本 `build-ath12k-wifi.py` 与 `build-wifi-userspace.py` 构建内核目标文件与 supplicant，并获取 `tools/source-lock.json` 中锁定的源码。
板级代码以 `include/nw_abi.h` 中的两个结构体调用 `nw_wifi_start`：

| 结构体 | 板级填写的内容 |
| --- | --- |
| `struct lx_platform` | 时间、休眠、内存、DMA 内存、日志，以及读取固件文件的 `fw_get` |
| `struct nw_board` | 寄存器窗口、PCI 配置空间访问、MSI 目标与 PCI 设备号 |

板级代码还负责芯片供电、PCIe 链路训练、发布网络接口，并在一个线程上运行 `nw_wifi_step`。芯片只能访问 32 位地址，其 DMA 内存需要 SMMU 中的窗口，由 [ShengUfs](https://github.com/UniXNU/ShengUfs) 设置。
固件文件：`amss.bin`、`m3.bin` 与 `board-2.bin`，在设备仓库的 `firmware/wcn7850/manifest.json` 中锁定。

## 选项

模块本身不读取启动参数，以下参数由板级代码读取：

| 启动参数 | 取值 | 默认 | 作用 |
| --- | --- | --- | --- |
| `wifi` | 0 至 5 | 0 | 5 启动 Wi-Fi；1 至 4 停在启动过程的较早步骤 |
| `awdl` | 0、1 | sheng 为 0，fuxi 为 1 | AWDL |
| `log-wifi` | 0、1 | 0 | 1 在日志中加入诊断信息 |

## 源码

| 目录 | 内容 |
| --- | --- |
| `include/` | 与板级代码的接口 |
| `src/` | 设备、MHI、QRTR、控制与 AWDL 代码 |
| `shim/` | XNU 上的 Linux 内核接口 |
| `userspace/` | supplicant 后端 |
| `tools/` | 源码锁定、准备脚本、Linux 代码补丁、测试 |

## 检查

```sh
python3 tools/test-control.py            # 无需下载
bash tools/fetch-sources.sh              # 将锁定的源码下载到 deps/
python3 tools/test-mainline-runtime.py   # 其他 tools/test-*.py 同样适用
```

## 限制

- 未指定信道列表的扫描不覆盖 6 GHz。
- supplicant 配置不包含企业网络（802.1X）。
- 回调在调用 `nw_wifi_step` 的线程上运行，不得阻塞。
- 一次扫描请求最多接受 64 个信道。

## 许可证

仓库没有 LICENSE 文件。带 SPDX 头的源文件在其中写明许可证。构建时获取的 Linux 与 wpa_supplicant 源码保留各自的许可证。
