/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Internal bridge between Ath12kWifi mainline worker, cfg80211/mac80211 P2P_DEVICE
 * Remain-On-Channel (ROC), WMI/DP hooks, and the software AWDL protocol engine. */
#ifndef NW_AWDL_BRIDGE_H
#define NW_AWDL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void nw_awdl_bridge_init(void);
void nw_awdl_bridge_drain_scan_events(void);
void nw_awdl_bridge_preempt_roc(unsigned reason);
void nw_awdl_bridge_quiesce_p2p_device(unsigned reason);
void nw_awdl_bridge_teardown_hwdp(void);
void nw_awdl_bridge_step(void);
unsigned nw_awdl_bridge_next_wait_ms(unsigned maximum);
int nw_awdl_bridge_pending(void);
void nw_awdl_bridge_shutdown(void);

/* Optional hardware RXDMA filter callback registered by ath12k (WCN7850):
 *   mode 0: restore stock FP-only RXDMA filter (AWDL off / quiesced)
 *   mode 1: stock FP data + FP/MD/MO ACTION & ACTION_NOACK management frames
 *   mode 2: mode 1 + MD/MO unassociated AWDL Data frames (peer_count > 0) */
typedef int (*nw_awdl_hw_rx_filter_fn)(void *hw_ctx, int mode);
void nw_awdl_bridge_register_rx_filter(nw_awdl_hw_rx_filter_fn fn, void *hw_ctx);

/* Optional hardware datapath callbacks registered by ath12k/mac.c (NULL when not linked with ath12k). */
struct nw_awdl_hw_dp_ops {
  int (*sync_vdev)(void *hw_ctx, const uint8_t self_mac[6], uint32_t freq_mhz, uint8_t bw_mhz);
  int (*ensure_peer)(void *hw_ctx, const uint8_t peer_mac[6], int is_vht80, uint8_t max_nss);
  int (*reset_peer)(void *hw_ctx, const uint8_t peer_mac[6]);
  int (*setup_rx_ba)(void *hw_ctx, const uint8_t peer_mac[6], uint8_t tid, uint16_t win_sz, uint16_t ssn);
  int (*tx_data)(void *hw_ctx, const uint8_t *dot11_qos_frame, size_t frame_len, uint8_t tid, int raw_encap);
  int (*tx_mgmt)(void *hw_ctx, const uint8_t *dot11_mgmt_frame, size_t frame_len, int no_ack);
  void (*teardown)(void *hw_ctx);
};
void nw_awdl_bridge_register_hw_dp(const struct nw_awdl_hw_dp_ops *ops, void *hw_ctx);
int nw_awdl_ba_rx_hook(const uint8_t *frame, size_t len, uint32_t freq_mhz);
void nw_awdl_hw_dp_tx_compl_hook(int acked, uint8_t pkt_type, uint8_t mcs, uint8_t sgi);
void nw_awdl_hw_dp_peer_kickout_hook(const uint8_t peer_mac[6]);
void nw_awdl_bridge_notify_country(const char cc[2]);

/* Lock-free fast-path predicates called by patched ath12k TX/RX/ROC paths. */
int nw_awdl_bridge_is_active(void);
int nw_awdl_is_data_frame(const uint8_t *frame, size_t len);

/* Default-off hooks called from patched ath12k WMI scan events and DP native-wifi/raw RX.
 * Both return immediately with zero locking when AWDL is disabled. */
void nw_awdl_scan_event_hook(uint32_t freq_mhz, int is_foreign_chan,
                             int is_completed, int is_error);
/* WMI mgmt TX completion of a P2P_DEVICE frame: status as reported by firmware, frame = the 802.11 frame sent
 * (may be NULL, then only the totals are counted). */
void nw_awdl_mgmt_tx_compl_hook(uint32_t status, const uint8_t *frame, uint32_t len);
void nw_awdl_mon_stat_hook(uint32_t ppdu, uint32_t mpdu);
void nw_awdl_mon_dbg(uint32_t idx, uint32_t val);
int nw_awdl_rxcfg_variant(void);
int nw_awdl_rxcfg_md_data(void);
int nw_awdl_rxcfg_reinject(void);
/* AWDL ROC scan variant from kern.unixnu_awdl_rxcfg: bit 0 no promiscuous filter, bit 1 active (not passive) scan. */
int nw_awdl_rxcfg_roc_flags(void);
void nw_awdl_bridge_radio_off(void);
/* Diagnostic RXDMA ring selection variant: set=0 reads, set=1 writes value (0..NW_AWDL_RXCFG_MAX);
 * a non-zero variant reverts to 0 after NW_AWDL_RXCFG_HOLD_MS. Returns the variant or -errno. */
int nw_awdl_diag_rxcfg(int set, int value);
/* bits [1:0] RXDMA ring variant, bit 2 standalone monitor vdev, bit 3 no 60 s revert, bit 4 MD data in mode 2,
 * bit 5 no ARPA TLV in MIFs, bits 6..12 TLV omissions */
#define NW_AWDL_RXCFG_RING_MASK 3
#define NW_AWDL_RXCFG_MONVDEV 4
#define NW_AWDL_RXCFG_STICKY 8
#define NW_AWDL_RXCFG_MD_DATA 16
#define NW_AWDL_RXCFG_NO_ARPA 32
/* bits 6..12: NW_AWDL_OMIT_* (chanseq, election, election v2, data path, service params, version, service TLVs) */
#define NW_AWDL_RXCFG_OMIT_SHIFT 6
/* bit 13: monitor vdev started only during ROCs on AWDL channels off en0's */
#define NW_AWDL_RXCFG_MON_DUTY 8192
/* bit 14: drop non-AWDL monitor-ring MSDUs instead of passing them to the normal RX path */
#define NW_AWDL_RXCFG_NO_REINJECT 16384
/* bit 15: AWDL-only mode, kept across awdl0 sleep until rewritten or the radio is switched off */
#define NW_AWDL_RXCFG_AWDL_ONLY 32768
/* bits 16, 17: AWDL ROC scan without the promiscuous filter / as an active scan (diagnostic: does the radio ACK
 * frames to the awdl0 MAC under each variant) */
#define NW_AWDL_RXCFG_ROC_NO_PROMISC 65536
#define NW_AWDL_RXCFG_ROC_ACTIVE 131072
#define NW_AWDL_RXCFG_MAX 262143
/* monitor vdev callback mode: continuous up, on (mode & 0xffff) MHz when no channel context exists */
#define NW_AWDL_MON_VDEV_SOLO 0x10000u
#define NW_AWDL_ONLY_MON_FREQ_MHZ 5745u
#define NW_AWDL_MON_VDEV_RECHECK_MS 5000u
#define NW_AWDL_RXCFG_HOLD_MS 60000u
int nw_awdl_data_rx_hook(const uint8_t *frame, size_t len,
                         uint32_t freq_mhz, int8_t rssi_dbm);

/* Unicast-path diagnostics (the "ua" diag line). Completion classes: unicast data, unicast management (action),
 * group addressed. Completion status buckets: firmware status 0 (sent; acked when unicast), 1 (discarded),
 * 3 (no ACK after retries), anything else. */
enum { NW_AWDL_TXC_UC_DATA = 0, NW_AWDL_TXC_UC_MGMT = 1, NW_AWDL_TXC_GROUP = 2, NW_AWDL_TXC_CLASSES = 3 };
enum { NW_AWDL_TXC_OK = 0, NW_AWDL_TXC_DISCARD = 1, NW_AWDL_TXC_NOACK = 2, NW_AWDL_TXC_OTHER = 3, NW_AWDL_TXC_BUCKETS = 4 };
struct nw_awdl_ua_stats {
  uint32_t rxd_self, rxd_group, rxd_other;  /* AWDL data frames seen on RX, by destination (self-echo excluded) */
  uint32_t rxd_self_retry, rxd_self_dup;    /* self-addressed frames with the Retry bit / repeating SA + sequence */
  uint8_t rxd_self_last_sa[3];              /* first 3 bytes of the last self-addressed frame's SA */
  uint32_t txd_uc, txd_group;               /* AWDL data frames submitted */
  uint32_t txd_uc_peer_on;                  /* unicast submits whose destination's own sequence is on the TX channel */
  uint32_t txc[NW_AWDL_TXC_CLASSES][NW_AWDL_TXC_BUCKETS];
  uint32_t roc_lat_n, roc_lat_sum_ms;       /* ROC request to firmware-ready, cumulative */
  uint32_t roc_lat_max_ms;                  /* largest since the last diag line */
  uint32_t txl_n, txl_sum_us;               /* submit to WMI completion, matched in order, cumulative (wraps) */
  uint32_t txl_max_us;                      /* largest since the last diag line */
};
int nw_awdl_bridge_ua_stats_get(struct nw_awdl_ua_stats *out);
void nw_awdl_set_offchan_tx_params(uint32_t dw0, uint32_t dw1);
int nw_awdl_get_offchan_tx_params(uint32_t *dw0, uint32_t *dw1);

#ifdef __cplusplus
}
#endif

#endif /* NW_AWDL_BRIDGE_H */
