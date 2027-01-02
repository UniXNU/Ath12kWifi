/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Live WCN7850 WMI / cfg80211 / mac80211 bridge for software AWDL (awdl0).
 *
 * Design invariants:
 *   1. Default-off with zero static .bss bloat: the runtime structure (protocol
 *      engine, management RX ring, data RX/TX rings) is dynamically allocated
 *      with kzalloc() only when nw_wifi_awdl_configure(1, ...) runs.
 *   2. STA-priority coexistence: STA scan/auth/assoc/roam/sleep immediately
 *      preempt off-channel ROC via nw_mainline_p2p_coex_get() + nw_roc_engine.
 *   3. Safe locking: ath12k WMI scan hooks and DP RX hooks never acquire
 *      wiphy_lock or call back into mac80211 synchronously; they record lock-
 *      protected state drained by nw_awdl_bridge_step() on the wireless worker.
 *   4. Synchronous <50 ms sleep quiesce: nw_wifi_awdl_sleep_quiesce() drops
 *      the enabled flag, releases BT ch6 coex immediately, and signals the
 *      worker to abort any active ROC without blocking the caller. */
#include "lx_pci.h"
#include <net/cfg80211.h>
#include "cfg80211/core.h"
#include "cfg80211/rdev-ops.h"
#include "nw_abi.h"
#include "nw_mainline.h"
#include "nw_cfg80211_control.h"
#include "nw_p2p_awdl.h"
#include "nw_awdl_proto.h"
#include "nw_awdl_bridge.h"

#define NW_AWDL_DATA_RING_SLOTS       2048u
#define NW_AWDL_TX_RING_SLOTS         2048u
#define NW_AWDL_EARLY_TX_SLOTS        8u
#define NW_AWDL_ACTION_TX_RING_SLOTS  8u
#define NW_AWDL_SLAVE_MIF_PERIOD_MS   48u
#define NW_AWDL_BRIDGE_SELF_METRIC    50u
#define NW_AWDL_MIN_ROC_DWELL         36u
#define NW_AWDL_CONSEC_MIN_ROC_DWELL  48u
#define NW_AWDL_IDLE_DISCOVERY_DWELL  56u
#define NW_AWDL_MIN_LAUNCH_SLOT_MS    20u
#define NW_AWDL_MIN_READY_SLOT_MS     16u
#define NW_AWDL_TX_MIN_REMAIN_MS      14u
#define NW_AWDL_ROC_SW_GRACE_MS       150u
#define NW_AWDL_PRELAUNCH_MIN_MS      16u
#define NW_AWDL_PRELAUNCH_MAX_MS      42u
/* Home-channel time between two AWDL ROCs while en0 is associated:
 *   - Pure idle en0 (!sta_active) or active discovery boost (first 3 s after enable /
 *     changed service TLVs) or pending TX: 56 ms (peers > 0) / 192 ms (peers == 0) so
 *     AirDrop discovery completes in < 1 s with zero NDP timeout regressions.
 *   - Interactive STA (sta_active: ping / SSH / web, settled AWDL idle):
 *     960 ms (~1 brief <=36 ms probe per 1048 ms superframe; >93% home airtime, 5x margin
 *     inside the 5000 ms peer expiry window) with 2.4 GHz ch 6 throttled to <= 1 / 4 s.
 *   - high_throughput STA (AirPlay / streaming): 1000 ms idle (>95% home airtime) and 96 ms
 *     balanced gap during active AWDL transfer.
 *   - bulk_throughput STA (downloads / iperf3 >= 500 frames/250 ms): 8000 ms idle (>99.1% home
 *     airtime), dropping immediately to 1000 ms on fresh discovery boost and 96 ms on AWDL TX/RX. */
#define NW_AWDL_STA_ROC_MIN_GAP_MS      56u
#define NW_AWDL_STA_IDLE_ROC_GAP_MS    192u
#define NW_AWDL_STA_QUIET_ROC_GAP_MS   960u
#define NW_AWDL_STA_STREAM_ROC_GAP_MS 1000u
#define NW_AWDL_STA_BULK_ROC_GAP_MS   8000u
#define NW_AWDL_STA_STREAM_XFER_GAP_MS  96u
#define NW_AWDL_STA_ESCALATED_GAP_MS    32u
#define NW_AWDL_STA_CH6_THROTTLE_MS   4000u
#define NW_AWDL_DISCOVERY_BOOST_MS    3000u
#define NW_AWDL_DIAG_INTERVAL_MS      30000u
#define NW_AWDL_UC_HOLD_MAX_MS        700u
#define NW_AWDL_DATA_RX_DEDUP_SLOTS   16u
#define NW_AWDL_TX_INFLIGHT_CAP       3u
#define NW_AWDL_TX_INFLIGHT_BURST_CAP 12u
#define NW_AWDL_TX_INFLIGHT_STALE_US  80000ULL
/* HWDP on-demand coexistence timers (dp_mode=4):
 * Same-channel / 2.4 GHz DBS keeps an 8 s hold; distinct 5 GHz channels (e.g. DFS ch 60 + AWDL ch 149)
 * use a tight 1.5 s idle hold and a 350 ms en0 beacon-breath every 2.2 s so WCN7850 single-5G-MAC
 * HWDP delivers 150-420 Mbps AirDrop without starving en0 into BEACON_MISS. */
#define NW_AWDL_HWDP_COEX_HOLD_MS          8000ULL
#define NW_AWDL_HWDP_CROSS5G_HOLD_MS       1500ULL
#define NW_AWDL_HWDP_CROSS5G_BURST_MS      2200ULL
#define NW_AWDL_HWDP_CROSS5G_BREATH_MS      350ULL

/* 运行期热调 WMI_OFFCHAN_DATA_TX_SEND_CMDID WMI_TAG_TX_SEND_PARAMS（默认 0 关闭）。 */
static uint32_t g_awdl_txp_dw0;
static uint32_t g_awdl_txp_dw1;

void nw_awdl_set_offchan_tx_params(uint32_t dw0, uint32_t dw1) {
  __atomic_store_n(&g_awdl_txp_dw0, dw0, __ATOMIC_RELAXED);
  __atomic_store_n(&g_awdl_txp_dw1, dw1, __ATOMIC_RELAXED);
}

int nw_awdl_get_offchan_tx_params(uint32_t *dw0, uint32_t *dw1) {
  uint32_t a = __atomic_load_n(&g_awdl_txp_dw0, __ATOMIC_RELAXED);
  uint32_t b = __atomic_load_n(&g_awdl_txp_dw1, __ATOMIC_RELAXED);
  if ((a | b) == 0u) return 0;
  if (dw0) *dw0 = a;
  if (dw1) *dw1 = b;
  return 1;
}

static const struct nw_awdl_hw_dp_ops *g_awdl_dp_ops;
static void *g_awdl_dp_ctx;
static uint32_t g_awdl_dp_mode = 4u;
static struct {
  uint32_t vdev_active;
  uint32_t vdev_freq_mhz;
  uint32_t vdev_bw_mhz;
  uint32_t peers;
  uint64_t tcl_tx_ok;
  uint64_t tcl_tx_err;
  uint64_t tcl_compl_ok;
  uint64_t tcl_compl_fail;
  uint32_t last_pkt_type;
  uint32_t last_mcs;
  uint32_t last_sgi;
  uint32_t ba_req_rx;
  uint32_t ba_resp_tx;
  uint32_t ba_req_tx;
  uint32_t ba_resp_rx;
} g_awdl_dp_stats;

void nw_awdl_set_dp_mode(uint32_t mode) {
  if (mode > 4u) mode = 4u;
  __atomic_store_n(&g_awdl_dp_mode, mode, __ATOMIC_RELAXED);
}

uint32_t nw_awdl_get_dp_mode(void) {
  return __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED);
}

void nw_awdl_get_dp_stats(struct nw_awdl_dp_stats *out) {
  if (!out) return;
  out->dp_mode = __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED);
  out->vdev_active = __atomic_load_n(&g_awdl_dp_stats.vdev_active, __ATOMIC_RELAXED);
  out->vdev_freq_mhz = __atomic_load_n(&g_awdl_dp_stats.vdev_freq_mhz, __ATOMIC_RELAXED);
  out->vdev_bw_mhz = __atomic_load_n(&g_awdl_dp_stats.vdev_bw_mhz, __ATOMIC_RELAXED);
  out->peers = __atomic_load_n(&g_awdl_dp_stats.peers, __ATOMIC_RELAXED);
  out->tcl_tx_ok = __atomic_load_n(&g_awdl_dp_stats.tcl_tx_ok, __ATOMIC_RELAXED);
  out->tcl_tx_err = __atomic_load_n(&g_awdl_dp_stats.tcl_tx_err, __ATOMIC_RELAXED);
  out->tcl_compl_ok = __atomic_load_n(&g_awdl_dp_stats.tcl_compl_ok, __ATOMIC_RELAXED);
  out->tcl_compl_fail = __atomic_load_n(&g_awdl_dp_stats.tcl_compl_fail, __ATOMIC_RELAXED);
  out->last_pkt_type = __atomic_load_n(&g_awdl_dp_stats.last_pkt_type, __ATOMIC_RELAXED);
  out->last_mcs = __atomic_load_n(&g_awdl_dp_stats.last_mcs, __ATOMIC_RELAXED);
  out->last_sgi = __atomic_load_n(&g_awdl_dp_stats.last_sgi, __ATOMIC_RELAXED);
  out->ba_req_rx = __atomic_load_n(&g_awdl_dp_stats.ba_req_rx, __ATOMIC_RELAXED);
  out->ba_resp_tx = __atomic_load_n(&g_awdl_dp_stats.ba_resp_tx, __ATOMIC_RELAXED);
  out->ba_req_tx = __atomic_load_n(&g_awdl_dp_stats.ba_req_tx, __ATOMIC_RELAXED);
  out->ba_resp_rx = __atomic_load_n(&g_awdl_dp_stats.ba_resp_rx, __ATOMIC_RELAXED);
}

void nw_awdl_hw_dp_tx_compl_hook(int acked, uint8_t pkt_type, uint8_t mcs, uint8_t sgi) {
  if (acked) __atomic_add_fetch(&g_awdl_dp_stats.tcl_compl_ok, 1ULL, __ATOMIC_RELAXED);
  else __atomic_add_fetch(&g_awdl_dp_stats.tcl_compl_fail, 1ULL, __ATOMIC_RELAXED);
  if (pkt_type != 0xffu) {
    __atomic_store_n(&g_awdl_dp_stats.last_pkt_type, pkt_type, __ATOMIC_RELAXED);
    __atomic_store_n(&g_awdl_dp_stats.last_mcs, mcs, __ATOMIC_RELAXED);
    __atomic_store_n(&g_awdl_dp_stats.last_sgi, sgi, __ATOMIC_RELAXED);
  }
}

#define NW_AWDL_HWDP_MAX_PEERS 8u
#define NW_AWDL_BA_RX_Q_SLOTS  8u

struct nw_awdl_hwdp_peer {
  uint8_t used;
  uint8_t is_vht80;
  uint8_t nss;
  uint8_t ba_tx_sent;
  uint8_t ba_tx_ok;
  uint8_t ba_rx_ok;
  uint8_t ba_tx_token, ba_attempts, ba_rx_token, ba_rx_tid;
  uint16_t ba_rx_ssn, ba_rx_win;
  uint64_t ba_attempt_ms, ba_rx_ms;
  uint8_t kickout_pending;
  uint8_t mac[6];
  uint64_t ba_tx_first_ms;
  uint64_t ba_tx_last_ms;
};

struct nw_awdl_ba_rx_event {
  uint8_t action;
  uint8_t token;
  uint8_t tid;
  uint8_t immediate;
  uint16_t status;
  uint64_t received_ms;
  uint16_t win_sz;
  uint16_t ssn;
  uint8_t sa[6];
  uint8_t bssid[6];
};

struct nw_awdl_rx_dedup {
  uint8_t sa[6];
  uint16_t sc;
  uint8_t tid;
  uint8_t valid;
};

struct nw_awdl_eth_slot {
  uint64_t queued_ms;
  uint16_t len;
  uint8_t frame[NW_AWDL_MAX_ETH_FRAME];
};

struct nw_awdl_action_tx_slot {
  uint8_t dst_mac[6];
  uint16_t len;
  uint32_t freq_mhz;
  uint8_t body[NW_AWDL_MAX_FRAME_LEN - NW_IEEE80211_HDR_LEN];
};

struct nw_awdl_runtime {
  struct nw_awdl_proto proto;
  struct nw_awdl_rx_ring mgmt_rx;

  /* Hardware P2P_DEVICE interface & active mac80211 ROC cookie */
  struct wireless_dev *p2p_wdev;
  uint8_t p2p_vdev_id;
  bool p2p_started;
  int rx_filter_mode;
  bool hw_roc_active;
  bool hw_roc_ready;
  bool hw_roc_cancel_needed;
  uint64_t hw_roc_cookie;
  uint32_t hw_roc_freq_mhz;
  uint64_t hw_roc_req_ms;
  uint64_t hw_roc_start_ms;
  uint32_t hw_roc_req_dwell_ms;
  uint32_t hw_roc_dwell_ms;
  uint64_t hw_roc_slot_end_ms;

  /* Deferred scan event latches set from ath12k WMI interrupt/BH context */
  bool scan_ev_foreign;
  uint32_t scan_ev_foreign_freq;
  bool scan_ev_complete;
  bool scan_ev_error;

  /* Cached BT 2.4 GHz ch 6 coexistence, country sync, & diagnostics */
  int bt_coex_ch6;
  char last_country[2];
  bool last_enabled;
  bool last_is_master;
  uint8_t last_peer_count;
  /* peers_added + peers_expired at the last state_changed: a peer replaced by another leaves peer_count unchanged. */
  uint32_t last_peer_events;
  uint32_t last_slot_freq;
  uint8_t last_mif_slot;
  uint32_t tx_err_logged;
  uint64_t last_offchan_roc_end_ms;
  uint64_t offchan_gap_until_ms;
  uint64_t last_ch6_roc_ms;
  uint64_t discovery_boost_until_ms;
  uint64_t active_peer_boost_until_ms;
  uint32_t data_decap_fail_logged;
  uint32_t last_home_freq_mhz;
  uint32_t idle_sweep_freqs[4];
  uint8_t idle_sweep_count;
  uint32_t roc_starts, roc_ready, roc_errs;
  uint32_t roc_ch6, roc_ch44, roc_ch149;
  uint32_t tx_submit_ok, tx_submit_err;
  uint32_t tx_compl_ok, tx_compl_err, tx_compl_last_status;
  uint32_t mon_ppdu, mon_mpdu;
  struct nw_awdl_ua_stats ua;
  struct nw_awdl_rx_dedup rx_dedup[NW_AWDL_DATA_RX_DEDUP_SLOTS];
  uint8_t rx_dedup_next;
  uint32_t ua_last_roc_n, ua_last_roc_sum, ua_last_txl_n, ua_last_txl_sum;
  uint32_t roc_lat_ema_ms;
  /* Submit times (us) of frames awaiting their WMI completion, oldest first; the oldest is dropped when full. */
  uint64_t txq_us[16];
  uint8_t txq_head, txq_count;
  /* Monitor-path diagnostics (nw_awdl_mon_dbg): [0..19] and [32..39] counters, [20..31] last values. */
  uint32_t mon_dbg[40];
  /* RXDMA ring selection variant under test (kern.unixnu_awdl_rxcfg); reverts to 0 at expiry. */
  int rxcfg;
  bool rxcfg_dirty;
  uint64_t rxcfg_expire_ms;
  bool mon_vdev_up;
  bool mon_vdev_created;
  bool sta_hold;
  uint64_t sta_scan_hold_until_ms;
  uint8_t rx_tlv_logs;
  uint8_t rx_self_logs;
  uint32_t rx_self_echo;
  uint32_t last_mal_logged_seq;
  uint64_t rx_tlv_log_ms;
  uint64_t tx_tlv_log_ms[2];
  uint64_t mon_vdev_check_ms;
  uint64_t last_diag_log_ms;

  /* Bounded data RX ring (populated by nw_awdl_data_rx_hook, drained on worker) */
  uint32_t rx_head, rx_tail, rx_count;
  struct nw_awdl_eth_slot *rx_slots;

  /* Bounded data TX ring (populated by nw_wifi_awdl_tx, drained on worker) */
  uint32_t tx_head, tx_tail, tx_count;
  struct nw_awdl_eth_slot *tx_slots;

  /* 硬件高速数据面状态与待处理 BlockAck 事件队列 */
  bool hwdp_active;
  bool hwdp_vht80;
  uint32_t hwdp_freq_mhz;
  uint8_t hwdp_bw_mhz;
  uint64_t hwdp_last_switch_ms;
  uint64_t hwdp_coex_hold_until_ms;
  uint64_t hwdp_coex_on_since_ms;
  uint64_t hwdp_coex_breath_until_ms;
  uint64_t hwdp_xfer_start_ms;
  uint64_t hwdp_xfer_pause_until_ms;
  uint64_t last_mgmt_rx_ms;
  struct nw_awdl_hwdp_peer hwdp_peers[NW_AWDL_HWDP_MAX_PEERS];
  uint32_t ba_rx_head, ba_rx_tail, ba_rx_count;
  uint8_t ba_next_token;
  struct nw_awdl_ba_rx_event ba_rx_q[NW_AWDL_BA_RX_Q_SLOTS];

  /* Bounded raw Action Frame TX ring (populated by nw_wifi_awdl_tx_action) */
  uint32_t af_tx_head, af_tx_tail, af_tx_count;
  struct nw_awdl_action_tx_slot af_tx_slots[NW_AWDL_ACTION_TX_RING_SLOTS];
  bool tx_kick;

  /* Scratch buffers for worker frame synthesis (never on kernel stack) */
  uint8_t action_scratch[NW_AWDL_MAX_FRAME_LEN];
  uint8_t dot11_scratch[NW_AWDL_MAX_DOT11_DATA_FRAME];
  uint8_t decap_scratch[NW_AWDL_MAX_ETH_FRAME];
  uint8_t rx_deliver_scratch[NW_AWDL_MAX_ETH_FRAME];
};

static bool awdl_is_cross_5g_freq(uint32_t home_freq_mhz, uint32_t dp_freq_mhz) {
  if (home_freq_mhz < 5180u || dp_freq_mhz < 5180u) return false;
  if (home_freq_mhz == dp_freq_mhz) return false;
  if (dp_freq_mhz >= 5745u && dp_freq_mhz <= 5805u &&
      home_freq_mhz >= 5745u && home_freq_mhz <= 5805u) return false;
  if (dp_freq_mhz >= 5180u && dp_freq_mhz <= 5240u &&
      home_freq_mhz >= 5180u && home_freq_mhz <= 5240u) return false;
  return true;
}

static uint64_t awdl_hwdp_coex_hold_ms_locked(const struct nw_awdl_runtime *rt) {
  if (rt && rt->last_home_freq_mhz >= 5180u) {
    uint32_t dp_freq = (rt->hwdp_active && rt->hwdp_freq_mhz >= 5180u) ? rt->hwdp_freq_mhz : 5745u;
    if (awdl_is_cross_5g_freq(rt->last_home_freq_mhz, dp_freq))
      return NW_AWDL_HWDP_CROSS5G_HOLD_MS;
  }
  return NW_AWDL_HWDP_COEX_HOLD_MS;
}

struct nw_awdl_config_req {
  bool enable;
  bool dirty;
  bool sleep_quiesced;
  bool have_mac;
  bool have_chanseq;
  uint32_t oper_mode;
  uint8_t mac[6];
  uint16_t chanseq[NW_AWDL_CHANSEQ_LEN];
  uint8_t chanseq_count;
  uint8_t *service_tlvs;
  uint16_t service_tlv_len;
  struct nw_awdl_eth_slot *early_tx;
  uint8_t early_tx_count;
};

static spinlock_t g_awdl_lock;
static bool g_awdl_lock_init;
static struct nw_awdl_runtime *g_awdl_rt;
static struct nw_wifi_awdl_events g_awdl_events;
static struct nw_awdl_config_req g_awdl_cfg;
static int g_awdl_bt_coex_notified;
static nw_awdl_hw_rx_filter_fn g_awdl_rx_filter_fn;
static void *g_awdl_rx_filter_ctx;
static char g_awdl_country[2] = { 'X', 'X' };

static void awdl_lock_ensure(void) {
  if (!g_awdl_lock_init) {
    spin_lock_init(&g_awdl_lock);
    g_awdl_lock_init = true;
  }
}

void nw_awdl_bridge_notify_country(const char cc[2]) {
  if (!cc) return;
  if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z') return;
  if (cc[0] == 'X' && cc[1] == 'X') return;
  awdl_lock_ensure();
  lx_shared_spin_lock(&g_awdl_lock);
  g_awdl_country[0] = cc[0];
  g_awdl_country[1] = cc[1];
  lx_shared_spin_unlock(&g_awdl_lock);
}

static void awdl_notify_bt_coex(int active) {
  void (*cb)(int) = NULL;
  int norm = active ? 1 : 0;
  lx_shared_spin_lock(&g_awdl_lock);
  if (g_awdl_bt_coex_notified != norm) {
    g_awdl_bt_coex_notified = norm;
    cb = g_awdl_events.bt_coex_changed;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (cb) cb(norm);
}

static void awdl_fill_status_locked(const struct nw_awdl_runtime *rt,
                                    struct nw_wifi_awdl_status *out) {
  memset(out, 0, sizeof(*out));
  if (!rt) return;
  const struct nw_awdl_proto *p = &rt->proto;
  uint64_t now_ms = lx_now_ms();
  out->enabled = p->enabled ? 1u : 0u;
  out->sync_enabled = p->sync_enabled ? 1u : 0u;
  out->is_master = nw_awdl_proto_is_master(p) ? 1u : 0u;
  out->ch6_active = nw_awdl_proto_ch6_active(p, now_ms) ? 1u : 0u;
  out->oper_mode = p->oper_mode;
  out->current_freq_mhz = p->current_slot_freq_mhz;
  memcpy(out->self_mac, p->self_mac, 6);
  memcpy(out->master_mac, p->election.master_addr, 6);
  memcpy(out->sync_mac, p->election.sync_addr, 6);
  out->escalated = nw_awdl_proto_is_escalated(p, now_ms) ? 1u : 0u;
  out->dist_to_master = p->election.dist_to_master;
  out->self_metric = p->election.self_metric;
  out->master_metric = p->election.master_metric;
  out->master_counter = p->election.master_counter;
  out->tx_psf = p->stats.tx_psf;
  out->tx_mif = p->stats.tx_mif;
  out->rx_psf = p->stats.rx_psf;
  out->rx_mif = p->stats.rx_mif;
  out->tx_data = p->stats.tx_data;
  out->rx_data = p->stats.rx_data;
  out->rx_dropped = p->stats.rx_data_dropped;
  const uint8_t *cur_seq = nw_awdl_proto_is_escalated(p, now_ms) ? p->active_chanseq : p->idle_chanseq;
  memcpy(out->chanseq, cur_seq, sizeof(out->chanseq));

  uint8_t n = 0;
  for (uint32_t i = 0; i < NW_AWDL_MAX_PEERS && n < NW_WIFI_AWDL_MAX_PEERS; i++) {
    if (!p->peers[i].in_use) continue;
    struct nw_wifi_awdl_peer_info *dst = &out->peers[n++];
    memcpy(dst->mac, p->peers[i].mac, 6);
    dst->rssi_dbm = p->peers[i].rssi_dbm;
    dst->version = p->peers[i].version;
    dst->devclass = p->peers[i].devclass;
    dst->aw_seq = p->peers[i].aw_seq;
    dst->last_freq_mhz = p->peers[i].last_freq_mhz;
    uint64_t age = now_ms >= p->peers[i].last_seen_ms ? (now_ms - p->peers[i].last_seen_ms) : 0u;
    dst->age_ms = age > UINT32_MAX ? UINT32_MAX : (uint32_t)age;
    dst->metric = p->peers[i].election.self_metric;
  }
  out->peer_count = n;
}

/* ---- Live cfg80211 / mac80211 P2P_DEVICE helpers (wireless worker only) ---- */

static struct cfg80211_registered_device *awdl_primary_rdev(void) {
  struct net_device *dev = nw_cfg80211_primary();
  if (!dev || !dev->ieee80211_ptr || !dev->ieee80211_ptr->wiphy) return NULL;
  return wiphy_to_rdev(dev->ieee80211_ptr->wiphy);
}

static void awdl_hw_set_rx_filter(struct nw_awdl_runtime *rt, int mode) {
  if (!rt) return;
  if (mode < 0) mode = 0;
  if (rt->rx_filter_mode == mode) return;
  nw_awdl_hw_rx_filter_fn fn = READ_ONCE(g_awdl_rx_filter_fn);
  void *ctx = READ_ONCE(g_awdl_rx_filter_ctx);
  if (fn) {
    int rc = fn(ctx, mode);
    if (rc != 0) {
      lx_log(4, "awdl: hw rx filter(%d) failed: %d", mode, rc);
      return;
    }
  }
  rt->rx_filter_mode = mode;
}

static int awdl_hw_ensure_p2p_device(struct nw_awdl_runtime *rt) {
  if (rt->p2p_wdev && rt->p2p_started) {
    return 0;
  }
  struct cfg80211_registered_device *rdev = awdl_primary_rdev();
  if (!rdev || !rdev->ops || !rdev->ops->add_virtual_intf || !rdev->ops->start_p2p_device)
    return -EOPNOTSUPP;
  if (!(rdev->wiphy.interface_modes & BIT(NL80211_IFTYPE_P2P_DEVICE)))
    return -EOPNOTSUPP;

  struct nw_sta_coex_state coex;
  nw_mainline_p2p_coex_get(&coex);
  if (!nw_p2p_sta_coex_allows_create(&coex)) return -EBUSY;

  struct nw_vdev_table *vdevs = nw_mainline_p2p_vdevs();
  if (rt->p2p_vdev_id == NW_P2P_VDEV_INVALID && vdevs && vdevs->initialized) {
    struct nw_vdev_wmi_create_desc cdesc;
    uint8_t vid = NW_P2P_VDEV_INVALID;
    int rc = nw_vdev_create_secondary(vdevs, NW_VDEV_ROLE_AWDL, rt->proto.self_mac,
                                      &coex, &vid, &cdesc);
    if (rc == 0) rt->p2p_vdev_id = vid;
  }

  rtnl_lock();
  wiphy_lock(&rdev->wiphy);
  if (!rt->p2p_wdev) {
    struct vif_params params;
    memset(&params, 0, sizeof(params));
    memcpy(params.macaddr, rt->proto.self_mac, ETH_ALEN);
    struct wireless_dev *wdev = rdev_add_virtual_intf(
        rdev, "awdl0", 0 /* NET_NAME_UNKNOWN */, NL80211_IFTYPE_P2P_DEVICE, &params);
    if (IS_ERR_OR_NULL(wdev)) {
      int err = wdev ? (int)PTR_ERR(wdev) : -ENOMEM;
      wiphy_unlock(&rdev->wiphy);
      rtnl_unlock();
      lx_log(4, "awdl: add P2P_DEVICE failed: %d", err);
      return err;
    }
    /* P2P_DEVICE has no netdev so the netdev notifier never runs; match
     * nl80211_new_interface() and initialize + register the wdev here so
     * wdev->mgmt_registrations/event_list/pmsr_list and wdev_list are valid
     * before mac80211 delivers management frames via cfg80211_rx_mgmt_ext(). */
    cfg80211_init_wdev(wdev);
    cfg80211_register_wdev(rdev, wdev);
    rt->p2p_wdev = wdev;
  }
  if (!rt->p2p_started) {
    int rc = rdev_start_p2p_device(rdev, rt->p2p_wdev);
    if (rc) {
      wiphy_unlock(&rdev->wiphy);
      rtnl_unlock();
      lx_log(4, "awdl: start P2P_DEVICE failed: %d", rc);
      return rc;
    }
    rt->p2p_wdev->is_running = true;
    rdev->opencount++;
    rt->p2p_started = true;
    lx_log(6, "awdl: p2p up slot=%u mac=%02x:%02x:%02x:%02x:%02x:%02x",
           (unsigned)rt->p2p_vdev_id,
           rt->p2p_wdev->address[0], rt->p2p_wdev->address[1], rt->p2p_wdev->address[2],
           rt->p2p_wdev->address[3], rt->p2p_wdev->address[4], rt->p2p_wdev->address[5]);
  }
  wiphy_unlock(&rdev->wiphy);
  rtnl_unlock();
  return 0;
}

static void awdl_clear_hw_roc_state(struct nw_awdl_runtime *rt) {
  rt->hw_roc_active = false;
  rt->hw_roc_ready = false;
  rt->hw_roc_cancel_needed = false;
  rt->hw_roc_cookie = 0u;
  rt->hw_roc_freq_mhz = 0u;
  rt->hw_roc_req_ms = 0u;
  rt->hw_roc_start_ms = 0u;
  rt->hw_roc_req_dwell_ms = 0u;
  rt->hw_roc_dwell_ms = 0u;
  rt->hw_roc_slot_end_ms = 0u;
}

static bool awdl_hw_roc_has_tx_margin(const struct nw_awdl_runtime *rt,
                                      uint32_t freq_mhz, uint64_t now_ms) {
  if (!rt || !rt->hw_roc_active || !rt->hw_roc_ready ||
      rt->hw_roc_cookie == 0u || rt->hw_roc_freq_mhz != freq_mhz ||
      rt->hw_roc_dwell_ms < NW_AWDL_TX_MIN_REMAIN_MS)
    return false;
  uint64_t hw_end = rt->hw_roc_start_ms + (uint64_t)rt->hw_roc_dwell_ms;
  if ((int64_t)(now_ms - hw_end) >= 0) return false;
  return (hw_end - now_ms) >= (uint64_t)NW_AWDL_TX_MIN_REMAIN_MS;
}

static void awdl_hw_teardown_p2p_device(struct nw_awdl_runtime *rt) {
  awdl_hw_set_rx_filter(rt, 0);
  if (rt->mon_vdev_up || rt->mon_vdev_created) {
    nw_awdl_hw_rx_filter_fn fn = READ_ONCE(g_awdl_rx_filter_fn);
    void *ctx = READ_ONCE(g_awdl_rx_filter_ctx);
    if (fn) (void)fn(ctx, 16);
    rt->mon_vdev_up = false;
    rt->mon_vdev_created = false;
  }
  struct cfg80211_registered_device *rdev = awdl_primary_rdev();
  if (rdev && rt->p2p_wdev) {
    rtnl_lock();
    wiphy_lock(&rdev->wiphy);
    wiphy_work_flush(&rdev->wiphy, NULL);
    if (rt->hw_roc_active && rt->hw_roc_cookie && rdev->ops->cancel_remain_on_channel) {
      (void)rdev_cancel_remain_on_channel(rdev, rt->p2p_wdev, rt->hw_roc_cookie);
      wiphy_work_flush(&rdev->wiphy, NULL);
    }
    awdl_clear_hw_roc_state(rt);
    if (rt->p2p_started) {
      cfg80211_stop_p2p_device(rdev, rt->p2p_wdev);
      rt->p2p_started = false;
    }
    wiphy_work_flush(&rdev->wiphy, NULL);
    if (rdev->ops->del_virtual_intf) {
      (void)rdev_del_virtual_intf(rdev, rt->p2p_wdev);
    }
    rt->p2p_wdev = NULL;
    wiphy_unlock(&rdev->wiphy);
    rtnl_unlock();
  } else {
    awdl_clear_hw_roc_state(rt);
  }
  lx_shared_spin_lock(&g_awdl_lock);
  rt->scan_ev_foreign = false;
  rt->scan_ev_foreign_freq = 0u;
  rt->scan_ev_complete = false;
  rt->scan_ev_error = false;
  lx_shared_spin_unlock(&g_awdl_lock);
  struct nw_vdev_table *vdevs = nw_mainline_p2p_vdevs();
  if (vdevs && rt->p2p_vdev_id != NW_P2P_VDEV_INVALID) {
    struct nw_vdev_wmi_stop_desc sdesc;
    struct nw_vdev_wmi_delete_desc ddesc;
    if (nw_vdev_stop(vdevs, rt->p2p_vdev_id, &sdesc) == 0)
      (void)nw_vdev_stop_complete(vdevs, rt->p2p_vdev_id);
    (void)nw_vdev_delete(vdevs, rt->p2p_vdev_id, &ddesc);
    rt->p2p_vdev_id = NW_P2P_VDEV_INVALID;
  }
}

static int awdl_hw_start_roc_cb(void *ctx, const struct nw_roc_wmi_scan_desc *desc) {
  struct nw_awdl_runtime *rt = (struct nw_awdl_runtime *)ctx;
  if (!rt || !desc || !rt->p2p_wdev || !rt->p2p_started) return -ENODEV;
  struct cfg80211_registered_device *rdev = awdl_primary_rdev();
  if (!rdev || !rdev->ops || !rdev->ops->remain_on_channel) return -EOPNOTSUPP;

  struct ieee80211_channel *chan = ieee80211_get_channel(&rdev->wiphy, desc->freq_mhz);
  if (!chan || (chan->flags & IEEE80211_CHAN_DISABLED)) return -EINVAL;

  u64 cookie = 0;
  unsigned int dwell = desc->dwell_ms < NW_ROC_MIN_DWELL_MS ? NW_ROC_MIN_DWELL_MS : desc->dwell_ms;
  /* Stamp request start BEFORE rdev_remain_on_channel() so awdl_hw_on_roc_ready()
   * measures real channel-switch latency (sync or async) instead of reporting 0 ms. */
  rt->hw_roc_start_ms = lx_now_ms();
  rt->hw_roc_req_ms = rt->hw_roc_start_ms;
  rt->hw_roc_req_dwell_ms = dwell;
  rt->hw_roc_cancel_needed = false;
  rtnl_lock();
  wiphy_lock(&rdev->wiphy);
  wiphy_work_flush(&rdev->wiphy, NULL);
  int rc = rdev_remain_on_channel(rdev, rt->p2p_wdev, chan, dwell, &cookie);
  if (!rc) {
    /* Flush local->hw_roc_start immediately so cur_roc->hw_begun is true before
     * any off-channel mgmt_tx attempts to coalesce onto this ROC. */
    wiphy_work_flush(&rdev->wiphy, NULL);
  }
  wiphy_unlock(&rdev->wiphy);
  rtnl_unlock();
  if (rc) {
    rt->hw_roc_start_ms = 0u;
    rt->hw_roc_req_ms = 0u;
    rt->hw_roc_req_dwell_ms = 0u;
    rt->hw_roc_slot_end_ms = 0u;
    rt->roc_errs++;
    return rc;
  }

  rt->roc_starts++;
  rt->hw_roc_active = true;
  rt->hw_roc_ready = false;
  rt->hw_roc_cookie = cookie;
  rt->hw_roc_freq_mhz = desc->freq_mhz;
  rt->hw_roc_dwell_ms = dwell;
  return 0;
}

static uint32_t awdl_prelaunch_lead_ms(const struct nw_awdl_runtime *rt) {
  if (!rt) return 0u;
  uint32_t ema = rt->roc_lat_ema_ms;
  if (ema < NW_AWDL_PRELAUNCH_MIN_MS) return 0u;
  if (ema > NW_AWDL_PRELAUNCH_MAX_MS) return NW_AWDL_PRELAUNCH_MAX_MS;
  return ema;
}

static void awdl_hw_on_roc_ready(void *ctx, uint64_t cookie, uint32_t freq_mhz, uint32_t dwell_ms) {
  (void)cookie;
  struct nw_awdl_runtime *rt = (struct nw_awdl_runtime *)ctx;
  if (!rt || !rt->hw_roc_active || rt->hw_roc_freq_mhz != freq_mhz) return;
  rt->roc_ready++;
  uint64_t ready_ms = lx_now_ms();
  if (!rt->hw_roc_ready && rt->hw_roc_req_ms != 0u && ready_ms >= rt->hw_roc_req_ms) {
    uint32_t lat = (uint32_t)(ready_ms - rt->hw_roc_req_ms);
    rt->ua.roc_lat_n++;
    rt->ua.roc_lat_sum_ms += lat;
    if (lat > rt->ua.roc_lat_max_ms) rt->ua.roc_lat_max_ms = lat;
    if (lat <= 120u) {
      rt->roc_lat_ema_ms = (rt->roc_lat_ema_ms == 0u)
                         ? lat
                         : (rt->roc_lat_ema_ms * 3u + lat + 2u) / 4u;
    }
  }
  if (freq_mhz == NW_AWDL_SOCIAL_CH_6_MHZ) rt->roc_ch6++;
  else if (freq_mhz == NW_AWDL_SOCIAL_CH_44_MHZ) rt->roc_ch44++;
  else if (freq_mhz == NW_AWDL_SOCIAL_CH_149_MHZ) rt->roc_ch149++;
  rt->hw_roc_ready = true;
  rt->hw_roc_start_ms = ready_ms;
  /* Both WCN7850 firmware burst_duration and mac80211's hw_roc_start_time begin at
   * WMI_SCAN_EVENT_FOREIGN_CHAN (ready_ms), NOT at rdev_remain_on_channel submit time;
   * do not subtract switch latency from dwell_ms (which collapsed 36 ms sta_active probes
   * to 0 ms on 38 ms DFS->ch149 switches). Still strictly cap to hw_roc_slot_end_ms so
   * isolated 64 TU slots never overrun into slot + 1. */
  uint32_t eff_dwell = dwell_ms > 0u ? dwell_ms : rt->hw_roc_dwell_ms;
  if (rt->hw_roc_slot_end_ms != 0u) {
    uint32_t slot_rem = (ready_ms < rt->hw_roc_slot_end_ms)
                        ? (uint32_t)(rt->hw_roc_slot_end_ms - ready_ms) : 0u;
    if (slot_rem < eff_dwell) eff_dwell = slot_rem;
    if (slot_rem < NW_AWDL_MIN_READY_SLOT_MS) {
      rt->hw_roc_cancel_needed = true;
      rt->hw_roc_dwell_ms = 0u;
      return;
    }
  }
  rt->hw_roc_dwell_ms = eff_dwell;
}

static int awdl_hw_stop_roc_cb(void *ctx, uint8_t vdev_id, uint32_t scan_id) {
  (void)vdev_id;
  (void)scan_id;
  struct nw_awdl_runtime *rt = (struct nw_awdl_runtime *)ctx;
  if (!rt || !rt->hw_roc_active || !rt->p2p_wdev) return 0;
  u64 cookie = rt->hw_roc_cookie;
  awdl_clear_hw_roc_state(rt);
  struct cfg80211_registered_device *rdev = awdl_primary_rdev();
  if (!rdev || !rdev->ops || !rdev->ops->cancel_remain_on_channel) {
    lx_shared_spin_lock(&g_awdl_lock);
    rt->scan_ev_complete = true;
    lx_shared_spin_unlock(&g_awdl_lock);
    return 0;
  }
  rtnl_lock();
  wiphy_lock(&rdev->wiphy);
  /* Flush pending wiphy work (vdev_clean_wk / hw_roc_done) before cancelling so
   * an already-expired HW ROC retires cleanly instead of racing cancel. */
  wiphy_work_flush(&rdev->wiphy, NULL);
  int rc = cookie ? rdev_cancel_remain_on_channel(rdev, rt->p2p_wdev, cookie) : -ENOENT;
  wiphy_work_flush(&rdev->wiphy, NULL);
  wiphy_unlock(&rdev->wiphy);
  rtnl_unlock();
  if (rc == 0 || rc == -ENOENT) {
    lx_shared_spin_lock(&g_awdl_lock);
    rt->scan_ev_complete = true;
    lx_shared_spin_unlock(&g_awdl_lock);
    rc = 0;
  } else {
    rt->roc_errs++;
    lx_shared_spin_lock(&g_awdl_lock);
    rt->scan_ev_complete = true;
    rt->scan_ev_error = true;
    lx_shared_spin_unlock(&g_awdl_lock);
  }
  return rc;
}

static void awdl_hw_on_roc_ended(void *ctx, uint64_t cookie, uint32_t freq_mhz,
                                 uint32_t home_freq_mhz, enum nw_roc_end_reason reason) {
  (void)cookie;
  (void)reason;
  struct nw_awdl_runtime *rt = (struct nw_awdl_runtime *)ctx;
  if (!rt) return;
  if (home_freq_mhz != 0u && freq_mhz != 0u && freq_mhz != home_freq_mhz) {
    rt->last_offchan_roc_end_ms = lx_now_ms();
  }
  awdl_clear_hw_roc_state(rt);
  int rxcfg_now = 0;
  bool proto_enabled = false;
  uint64_t scan_hold_until_ms = 0u;
  lx_shared_spin_lock(&g_awdl_lock);
  rxcfg_now = rt->rxcfg;
  proto_enabled = rt->proto.enabled;
  scan_hold_until_ms = rt->sta_scan_hold_until_ms;
  lx_shared_spin_unlock(&g_awdl_lock);
  struct nw_sta_coex_state coex;
  nw_mainline_p2p_coex_get(&coex);
  bool auto_awdl_only = proto_enabled && !coex.connected && !coex.scanning &&
                        !coex.authenticating && lx_now_ms() >= scan_hold_until_ms;
  if (rt->p2p_started && rt->rx_filter_mode > 0 && !auto_awdl_only &&
      (rxcfg_now & (NW_AWDL_RXCFG_AWDL_ONLY | NW_AWDL_RXCFG_MONVDEV)) == 0) {
    awdl_hw_set_rx_filter(rt, 0);
  }
}

static uint32_t awdl_offchan_roc_gap_ms(const struct nw_sta_coex_state *coex,
                                        uint32_t target_freq_mhz, bool escalated,
                                        uint8_t peer_count, bool has_pending_tx,
                                        bool has_tx_data, bool discovery_boost) {
  if (!coex || !coex->connected || coex->home_freq_mhz == 0u ||
      target_freq_mhz == 0u || target_freq_mhz == coex->home_freq_mhz)
    return 0u;
  if (coex->bulk_throughput) {
    /* Sustained STA bulk transfer: keep >99.1% home airtime unless real AWDL
     * data is queued (do not let background action frames or idle escalation
     * collapse TCP cwnd). */
    if (has_tx_data) return NW_AWDL_STA_STREAM_XFER_GAP_MS;
    return discovery_boost ? NW_AWDL_STA_STREAM_ROC_GAP_MS
                           : NW_AWDL_STA_BULK_ROC_GAP_MS;
  }
  if (coex->high_throughput) {
    /* Keep 1000 ms when no AWDL data is queued (>95% home airtime for
     * streaming) and >= 96 ms balanced home gap during active AWDL data TX. */
    return has_tx_data ? NW_AWDL_STA_STREAM_XFER_GAP_MS
                       : NW_AWDL_STA_STREAM_ROC_GAP_MS;
  }
  if (coex->sta_active && !discovery_boost) {
    /* Do not let background action frames or peer escalation drop interactive
     * STA (ping/SSH/DNS/web) down to 32/56 ms off-channel gaps. */
    return has_tx_data ? NW_AWDL_STA_STREAM_XFER_GAP_MS
                       : NW_AWDL_STA_QUIET_ROC_GAP_MS;
  }
  if (escalated)
    return NW_AWDL_STA_ESCALATED_GAP_MS;
  if (has_pending_tx)
    return NW_AWDL_STA_ROC_MIN_GAP_MS;
  return peer_count > 0u ? NW_AWDL_STA_ROC_MIN_GAP_MS : NW_AWDL_STA_IDLE_ROC_GAP_MS;
}

/* Count only off-channel frequencies in chanseq (!= home_freq_mhz): including
 * home_freq_mhz wedges idle_sweep_count below unique_count when STA en0 shares
 * an AWDL social channel (e.g. ch 44 / 5220 MHz), permanently starving ch 6 & 149. */
static uint8_t awdl_idle_unique_offchan_count(const uint8_t chanseq[NW_AWDL_CHANSEQ_LEN],
                                              uint32_t home_freq_mhz) {
  uint32_t seen[4];
  uint8_t n = 0u;
  for (size_t i = 0; i < NW_AWDL_CHANSEQ_LEN; i++) {
    uint8_t ch = chanseq[i];
    if (ch == 0u) continue;
    uint32_t freq = nw_awdl_chan_to_freq(ch);
    if (freq == 0u || (home_freq_mhz != 0u && freq == home_freq_mhz)) continue;
    bool dup = false;
    for (uint8_t j = 0; j < n; j++) {
      if (seen[j] == freq) { dup = true; break; }
    }
    if (!dup && n < 4u) seen[n++] = freq;
  }
  return n;
}

static bool awdl_idle_sweep_seen(const struct nw_awdl_runtime *rt, uint32_t freq_mhz) {
  for (uint8_t i = 0; i < rt->idle_sweep_count && i < 4u; i++) {
    if (rt->idle_sweep_freqs[i] == freq_mhz) return true;
  }
  return false;
}

static void awdl_idle_sweep_note(struct nw_awdl_runtime *rt, uint32_t freq_mhz,
                                 uint8_t unique_count) {
  if (unique_count <= 1u) {
    rt->idle_sweep_count = 0u;
    return;
  }
  if (!awdl_idle_sweep_seen(rt, freq_mhz) && rt->idle_sweep_count < 4u) {
    rt->idle_sweep_freqs[rt->idle_sweep_count++] = freq_mhz;
  }
  if (rt->idle_sweep_count >= unique_count) {
    rt->idle_sweep_count = 0u;
  }
}

static int awdl_hw_tx_raw_dot11(struct nw_awdl_runtime *rt, uint32_t freq_mhz,
                                const uint8_t *frame, size_t len) {
  if (!rt || !rt->p2p_wdev || !rt->p2p_started || !frame || len < NW_IEEE80211_HDR_LEN)
    return -EINVAL;
  if (!awdl_hw_roc_has_tx_margin(rt, freq_mhz, lx_now_ms()))
    return -EAGAIN;

  bool completed = false;
  lx_shared_spin_lock(&g_awdl_lock);
  completed = rt->scan_ev_complete;
  lx_shared_spin_unlock(&g_awdl_lock);
  if (completed) return -EAGAIN;

  struct cfg80211_registered_device *rdev = awdl_primary_rdev();
  if (!rdev || !rdev->ops || !rdev->ops->mgmt_tx) return -EOPNOTSUPP;

  struct ieee80211_channel *chan = ieee80211_get_channel(&rdev->wiphy, freq_mhz);
  if (!chan || (chan->flags & IEEE80211_CHAN_DISABLED)) return -EINVAL;

  /* mac80211/offchannel.c ALWAYS forces need_offchan=true for NL80211_IFTYPE_P2P_DEVICE
   * and returns -EBUSY whenever !params->offchan (even when STA en0 shares freq_mhz),
   * and ath12k stamps cmd->chanfreq = ar->scan.roc_freq only when TX_OFFCHAN is set.
   * Flush wiphy works and require >= 20 ms remaining dwell so mac80211 coalesces
   * onto the active ROC instead of appending an untracked 10 ms secondary ROC. */
  struct cfg80211_mgmt_tx_params params;
  memset(&params, 0, sizeof(params));
  params.chan = chan;
  params.offchan = true;
  params.wait = 0;
  params.buf = frame;
  params.len = len;
  params.no_cck = true;
  params.dont_wait_for_ack = true;
  params.link_id = -1;

  u64 tx_cookie = 0;
  int rc = -EAGAIN;
  rtnl_lock();
  wiphy_lock(&rdev->wiphy);
  wiphy_work_flush(&rdev->wiphy, NULL);
  lx_shared_spin_lock(&g_awdl_lock);
  completed = rt->scan_ev_complete;
  lx_shared_spin_unlock(&g_awdl_lock);
  if (!completed && awdl_hw_roc_has_tx_margin(rt, freq_mhz, lx_now_ms())) {
    /* Record the submit time first: the completion can be processed before rdev_mgmt_tx returns. */
    lx_shared_spin_lock(&g_awdl_lock);
    if (rt->txq_count == 16u) {
      rt->txq_head = (uint8_t)((rt->txq_head + 1u) % 16u);
      rt->txq_count--;
    }
    rt->txq_us[(rt->txq_head + rt->txq_count) % 16u] = lx_now_ns() / 1000ULL;
    rt->txq_count++;
    lx_shared_spin_unlock(&g_awdl_lock);
    rc = rdev_mgmt_tx(rdev, rt->p2p_wdev, &params, &tx_cookie);
    if (rc) {
      lx_shared_spin_lock(&g_awdl_lock);
      if (rt->txq_count > 0u) rt->txq_count--;
      lx_shared_spin_unlock(&g_awdl_lock);
    } else {
      /* Flush ar->wmi_mgmt_tx_work immediately so WMI_MGMT_TX_SEND_CMDID hits
       * firmware while the ROC dwell is fresh instead of waiting for next pump. */
      wiphy_work_flush(&rdev->wiphy, NULL);
    }
  }
  wiphy_unlock(&rdev->wiphy);
  rtnl_unlock();
  if (rc == 0) {
    rt->tx_submit_ok++;
  } else if (rc != -EAGAIN) {
    rt->tx_submit_err++;
    if (rt->tx_err_logged < 8u) {
      rt->tx_err_logged++;
      lx_log(4, "awdl: dot11 tx freq=%u len=%u failed: %d", freq_mhz, (unsigned)len, rc);
    }
  }
  return rc;
}

/* ---- Hooks called from patched ath12k WMI / DP TX & RX paths ---- */

void nw_awdl_bridge_register_rx_filter(nw_awdl_hw_rx_filter_fn fn, void *hw_ctx) {
  WRITE_ONCE(g_awdl_rx_filter_fn, fn);
  WRITE_ONCE(g_awdl_rx_filter_ctx, hw_ctx);
}

void nw_awdl_bridge_register_hw_dp(const struct nw_awdl_hw_dp_ops *ops, void *hw_ctx) {
  WRITE_ONCE(g_awdl_dp_ops, ops);
  WRITE_ONCE(g_awdl_dp_ctx, hw_ctx);
}

void nw_awdl_hw_dp_peer_kickout_hook(const uint8_t peer_mac[6]) {
  if (!peer_mac) return;
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;
  bool matched = false;
  lx_shared_spin_lock(&g_awdl_lock);
  rt = g_awdl_rt;
  if (rt && rt->hwdp_active) {
    for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
      if (rt->hwdp_peers[i].used && memcmp(rt->hwdp_peers[i].mac, peer_mac, 6u) == 0) {
        rt->hwdp_peers[i].kickout_pending = 1u;
        rt->tx_kick = true;
        matched = true;
        break;
      }
    }
    if (!matched) {
      /* 若被踢出的是 BSS anchor 或其他未索引条目，保险起见重建全部活跃 HWDP peer。 */
      for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
        if (rt->hwdp_peers[i].used) {
          rt->hwdp_peers[i].kickout_pending = 1u;
          rt->tx_kick = true;
        }
      }
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  lx_log(4, "awdl: hwdp kickout ev mac=%02x:%02x:%02x:%02x:%02x:%02x matched=%d",
         peer_mac[0], peer_mac[1], peer_mac[2], peer_mac[3], peer_mac[4], peer_mac[5],
         matched ? 1 : 0);
}

int nw_awdl_ba_rx_hook(const uint8_t *frame, size_t len, uint32_t freq_mhz) {
  (void)freq_mhz;
  if (!frame || len < 27u) return 0;
  uint16_t fc = (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);
  if ((fc & 0x00fcu) != 0x00d0u) return 0; /* Action frame */
  if (frame[24] != 3u) return 0;             /* WLAN_CATEGORY_BACK */

  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return 0;

  lx_shared_spin_lock(&g_awdl_lock);
  rt = g_awdl_rt;
  if (!rt || !rt->proto.enabled || memcmp(frame + 4u, rt->proto.self_mac, 6u) != 0) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return 0;
  }
  uint8_t act = frame[25];
  uint64_t received = lx_now_ms();
  while (rt->ba_rx_count &&
         (received < rt->ba_rx_q[rt->ba_rx_head].received_ms ||
          received - rt->ba_rx_q[rt->ba_rx_head].received_ms > 400u)) {
    rt->ba_rx_head = (rt->ba_rx_head + 1u) % NW_AWDL_BA_RX_Q_SLOTS;
    rt->ba_rx_count--;
  }
  if ((act == 0u || act == 1u) && len >= 33u && rt->ba_rx_count < NW_AWDL_BA_RX_Q_SLOTS) {
    struct nw_awdl_ba_rx_event *ev = &rt->ba_rx_q[rt->ba_rx_tail];
    memset(ev, 0, sizeof(*ev));
    ev->action = act;
    ev->token = frame[26];
    ev->received_ms = received;
    /* IEEE 802.11: ADDBA Req has Block Ack Parameter Set at bytes 27..28;
     * ADDBA Resp has Status Code at bytes 27..28 and BAP at bytes 29..30. */
    unsigned bap_off = (act == 0u) ? 27u : 29u;
    uint16_t bap = (uint16_t)frame[bap_off] | ((uint16_t)frame[bap_off + 1u] << 8);
    ev->immediate = (bap & 2u) != 0u;
    if (act == 1u)
      ev->status = (uint16_t)frame[27] | ((uint16_t)frame[28] << 8);
    ev->tid = (uint8_t)((bap >> 2) & 0x0fu);
    ev->win_sz = (uint16_t)((bap >> 6) & 0x3ffu);
    if (act == 0u) {
      uint16_t ssc = (uint16_t)frame[31] | ((uint16_t)frame[32] << 8);
      ev->ssn = (uint16_t)(ssc >> 4);
      uint64_t ba_hold = awdl_hwdp_coex_hold_ms_locked(rt);
      if (ba_hold > 4000ULL) ba_hold = 4000ULL;
      if (rt->hwdp_coex_hold_until_ms < ev->received_ms + ba_hold)
        rt->hwdp_coex_hold_until_ms = ev->received_ms + ba_hold;
    }
    memcpy(ev->sa, frame + 10u, 6u);
    memcpy(ev->bssid, frame + 16u, 6u);
    rt->ba_rx_tail = (rt->ba_rx_tail + 1u) % NW_AWDL_BA_RX_Q_SLOTS;
    rt->ba_rx_count++;
    rt->tx_kick = true;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return 1;
}

int nw_awdl_bridge_is_active(void) {
  return READ_ONCE(g_awdl_rt) != NULL ? 1 : 0;
}

static size_t awdl_dot11_data_hdr_len(uint16_t fc) {
  size_t hdr_len = NW_IEEE80211_HDR_LEN;
  if ((fc & NW_IEEE80211_STYPE_QOS_DATA) != 0u) {
    hdr_len += 2u;
    if ((fc & NW_IEEE80211_FCTL_ORDER) != 0u) {
      hdr_len += 4u; /* +HTC Control */
    }
  }
  return hdr_len;
}

static bool awdl_is_llc_snap(const uint8_t *llc, size_t avail) {
  if (avail < NW_AWDL_LLC_LEN) return false;
  if (llc[0] != 0xaau || llc[1] != 0xaau || llc[2] != 0x03u) return false;
  bool is_apple_awdl = (llc[3] == NW_AWDL_OUI_0 && llc[4] == NW_AWDL_OUI_1 &&
                        llc[5] == NW_AWDL_OUI_2 && llc[6] == NW_AWDL_ACTION_TYPE &&
                        llc[7] == 0x00u);
  bool is_rfc1042 = (llc[3] == 0x00u && llc[4] == 0x00u && (llc[5] == 0x00u || llc[5] == 0xf8u));
  return is_apple_awdl || is_rfc1042;
}

int nw_awdl_is_data_frame(const uint8_t *frame, size_t len) {
  if (!READ_ONCE(g_awdl_rt) || !frame || len < NW_IEEE80211_HDR_LEN + NW_AWDL_LLC_LEN)
    return 0;

  /* 要求 ToDS=0, FromDS=0 且 Addr3 为 AWDL 固定 BSSID 00:25:00:FF:94:73；
   * 兼容标准 QoS / +HTC 以及 QoS A-MSDU（子帧头 14 B 后跟 LLC/SNAP）。 */
  uint16_t fc = (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);
  if ((fc & NW_IEEE80211_FCTL_FTYPE_MASK) != NW_IEEE80211_FCTL_FTYPE_DATA)
    return 0;
  if ((fc & 0x0300u) != 0u) return 0;
  if (memcmp(frame + 16u, nw_awdl_default_bssid, 6u) != 0) return 0;

  size_t hdr_len = awdl_dot11_data_hdr_len(fc);
  if (len < hdr_len + NW_AWDL_LLC_LEN) return 0;
  if (awdl_is_llc_snap(frame + hdr_len, len - hdr_len)) return 1;
  if ((fc & NW_IEEE80211_STYPE_QOS_DATA) != 0u && (frame[24] & 0x80u) != 0u &&
      len >= hdr_len + 14u + NW_AWDL_LLC_LEN &&
      awdl_is_llc_snap(frame + hdr_len + 14u, len - (hdr_len + 14u))) {
    return 1;
  }
  return 0;
}

void nw_awdl_scan_event_hook(uint32_t freq_mhz, int is_foreign_chan,
                             int is_completed, int is_error) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;
  lx_shared_spin_lock(&g_awdl_lock);
  rt = g_awdl_rt;
  if (rt) {
    if (is_foreign_chan) {
      rt->scan_ev_foreign = true;
      rt->scan_ev_foreign_freq = freq_mhz;
    }
    if (is_completed) {
      rt->scan_ev_complete = true;
      if (is_error) rt->scan_ev_error = true;
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
}

static uint8_t awdl_tx_inflight_cap_locked(const struct nw_awdl_runtime *rt, uint64_t now_us) {
  if (rt && rt->hw_roc_active && rt->hw_roc_ready && rt->hw_roc_start_ms != 0u &&
      rt->hw_roc_dwell_ms > 0u) {
    uint64_t now_ms = now_us / 1000ULL;
    uint64_t hw_end = rt->hw_roc_start_ms + (uint64_t)rt->hw_roc_dwell_ms;
    if (hw_end > now_ms && (hw_end - now_ms) >= 68ULL) {
      return NW_AWDL_TX_INFLIGHT_BURST_CAP;
    }
  }
  return NW_AWDL_TX_INFLIGHT_CAP;
}

void nw_awdl_mgmt_tx_compl_hook(uint32_t status, const uint8_t *frame, uint32_t len) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;
  lx_shared_spin_lock(&g_awdl_lock);
  rt = g_awdl_rt;
  if (rt) {
    if (status == 0u) rt->tx_compl_ok++;
    else {
      rt->tx_compl_err++;
      rt->tx_compl_last_status = status;
    }
    if (frame && len >= NW_IEEE80211_HDR_LEN) {
      unsigned cls = NW_AWDL_TXC_GROUP;
      if ((frame[4] & 0x01u) == 0u) {
        cls = ((frame[0] & 0x0cu) == 0x08u) ? NW_AWDL_TXC_UC_DATA : NW_AWDL_TXC_UC_MGMT;
      }
      unsigned b = status == 0u ? NW_AWDL_TXC_OK
                 : status == 1u ? NW_AWDL_TXC_DISCARD
                 : status == 3u ? NW_AWDL_TXC_NOACK : NW_AWDL_TXC_OTHER;
      rt->ua.txc[cls][b]++;
    }
    if (rt->txq_count > 0u) {
      uint64_t now_us = lx_now_ns() / 1000ULL;
      uint64_t sub_us = rt->txq_us[rt->txq_head];
      rt->txq_head = (uint8_t)((rt->txq_head + 1u) % 16u);
      rt->txq_count--;
      uint32_t lat = now_us >= sub_us ? (uint32_t)(now_us - sub_us) : 0u;
      rt->ua.txl_n++;
      rt->ua.txl_sum_us += lat;
      if (lat > rt->ua.txl_max_us) rt->ua.txl_max_us = lat;
      if (rt->tx_count > 0u && rt->txq_count < awdl_tx_inflight_cap_locked(rt, now_us)) {
        rt->tx_kick = true;
      }
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
}

int nw_awdl_bridge_ua_stats_get(struct nw_awdl_ua_stats *out) {
  if (!out) return -EINVAL;
  int rc = -ENODEV;
  lx_shared_spin_lock(&g_awdl_lock);
  if (g_awdl_rt) {
    *out = g_awdl_rt->ua;
    rc = 0;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return rc;
}

void nw_awdl_mon_stat_hook(uint32_t ppdu, uint32_t mpdu) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;
  if (ppdu) __atomic_fetch_add(&rt->mon_ppdu, ppdu, __ATOMIC_RELAXED);
  if (mpdu) __atomic_fetch_add(&rt->mon_mpdu, mpdu, __ATOMIC_RELAXED);
}

/* A kern.unixnu_awdl_rxcfg value with the AWDL-only bit outlives the runtime (awdl0 sleeps and wakes) until it is
 * written again or the radio is switched off; each new runtime starts with it. Under g_awdl_lock. */
static int g_awdl_rxcfg_keep;

void nw_awdl_bridge_radio_off(void) {
  if (!g_awdl_lock_init) return;
  lx_shared_spin_lock(&g_awdl_lock);
  int had = g_awdl_rxcfg_keep;
  g_awdl_rxcfg_keep = 0;
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (rt && (rt->rxcfg & NW_AWDL_RXCFG_AWDL_ONLY)) {
    rt->rxcfg = 0;
    rt->rxcfg_dirty = true;
    had = 1;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (had) lx_log(6, "awdl: awdl-only mode cleared (radio off)");
}

void nw_awdl_mon_dbg(uint32_t idx, uint32_t val) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt || idx >= 40u) return;
  if (idx < 20u || idx >= 32u) __atomic_fetch_add(&rt->mon_dbg[idx], val, __ATOMIC_RELAXED);
  else __atomic_store_n(&rt->mon_dbg[idx], val, __ATOMIC_RELAXED);
}

int nw_awdl_rxcfg_roc_flags(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  int cfg = rt ? READ_ONCE(rt->rxcfg) : 0;
  return ((cfg & NW_AWDL_RXCFG_ROC_NO_PROMISC) ? 1 : 0) | ((cfg & NW_AWDL_RXCFG_ROC_ACTIVE) ? 2 : 0);
}

int nw_awdl_rxcfg_md_data(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  return rt ? ((READ_ONCE(rt->rxcfg) & NW_AWDL_RXCFG_MD_DATA) != 0) : 0;
}

/* Monitor-ring MSDUs that are not AWDL go to the normal RX path unless kern.unixnu_awdl_rxcfg bit 14 is set. */
int nw_awdl_rxcfg_reinject(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  return rt ? ((READ_ONCE(rt->rxcfg) & NW_AWDL_RXCFG_NO_REINJECT) == 0) : 1;
}

int nw_awdl_rxcfg_variant(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  return rt ? (READ_ONCE(rt->rxcfg) & NW_AWDL_RXCFG_RING_MASK) : 0;
}

int nw_awdl_diag_rxcfg(int set, int value) {
  if (!g_awdl_lock_init) return -ENOENT;
  if (set && (value < 0 || value > NW_AWDL_RXCFG_MAX)) return -EINVAL;
  int cur = -ENOENT;
  lx_shared_spin_lock(&g_awdl_lock);
  if (set) g_awdl_rxcfg_keep = (value & NW_AWDL_RXCFG_AWDL_ONLY) ? (value | NW_AWDL_RXCFG_STICKY) : 0;
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (rt) {
    if (set) {
      rt->rxcfg = value;
      rt->rxcfg_expire_ms = (value & (NW_AWDL_RXCFG_STICKY | NW_AWDL_RXCFG_AWDL_ONLY)) ? UINT64_MAX
                                                                                    : lx_now_ms() + NW_AWDL_RXCFG_HOLD_MS;
      rt->rxcfg_dirty = true;
    }
    cur = rt->rxcfg;
  } else {
    /* no runtime (awdl0 asleep): report the kept value, so kern.unixnu_awdl_rxcfg can still be written (its handler
     * reads first); an AWDL-only value waits for the next runtime, anything else just clears it */
    cur = g_awdl_rxcfg_keep;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return cur;
}

static bool awdl_is_xfer_trigger_eth(const uint8_t *eth, size_t len);

static bool awdl_is_active_ipv6_uc_session(const uint8_t *eth, size_t eth_len,
                                          const uint8_t self_mac[6], bool check_da) {
  if (!eth || eth_len < 14u + 40u) return false;
  if (check_da && memcmp(eth, self_mac, 6u) != 0) return false;
  if (!check_da && (eth[0] & 0x01u) != 0u) return false;
  if (eth[12] != 0x86u || eth[13] != 0xddu) return false;
  const uint8_t *ip6 = eth + 14u;
  if ((ip6[0] >> 4) != 6u) return false;
  uint16_t ip6_plen = (uint16_t)(((uint16_t)ip6[4] << 8) | ip6[5]);
  uint8_t nh = ip6[6];
  if (nh == 58u) {
    /* Only count explicit ICMPv6 Echo Request/Reply (128/129) as active session traffic;
     * ignore background NDP/MLD (RS/RA/NS/NA/MLD types 130..143) so idle neighbor probes
     * never refresh discovery/HWDP timers. */
    if (eth_len < 14u + 40u + 4u || ip6_plen < 4u) return false;
    uint8_t icmp_type = ip6[40];
    return (icmp_type == 128u || icmp_type == 129u);
  }
  return ip6_plen > 0u && (nh == 6u || nh == 17u);
}

static void awdl_rx_enqueue_eth_locked(struct nw_awdl_runtime *rt, const uint8_t *eth,
                                       size_t eth_len, uint64_t now_ms) {
  if (rt->rx_count >= NW_AWDL_DATA_RING_SLOTS) {
    rt->proto.stats.rx_data_dropped++;
    return;
  }
  (void)nw_awdl_proto_note_rx_eth(&rt->proto, eth, eth_len, now_ms);
  if (awdl_is_active_ipv6_uc_session(eth, eth_len, rt->proto.self_mac, true)) {
    rt->active_peer_boost_until_ms = now_ms + 6000ULL;
    if (awdl_is_xfer_trigger_eth(eth, eth_len)) {
      uint32_t dp_mode_now = __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED);
      if (rt->hwdp_active || dp_mode_now == 4u) {
        rt->hwdp_coex_hold_until_ms = now_ms + awdl_hwdp_coex_hold_ms_locked(rt);
      }
    }
  }
  struct nw_awdl_eth_slot *slot = &rt->rx_slots[rt->rx_tail];
  slot->len = (uint16_t)eth_len;
  memcpy(slot->frame, eth, eth_len);
  rt->rx_tail = (rt->rx_tail + 1u) % NW_AWDL_DATA_RING_SLOTS;
  rt->rx_count++;
  rt->proto.stats.rx_data++;
}

int nw_awdl_data_rx_hook(const uint8_t *frame, size_t len,
                         uint32_t freq_mhz, int8_t rssi_dbm) {
  (void)freq_mhz;
  (void)rssi_dbm;
  if (!nw_awdl_is_data_frame(frame, len))
    return 0;

  lx_shared_spin_lock(&g_awdl_lock);
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (!rt || !rt->proto.enabled) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return 0;
  }
  bool drop_dup = false;
  if (memcmp(frame + 10u, rt->proto.self_mac, 6u) != 0) {
    if ((frame[4] & 0x01u) != 0u) rt->ua.rxd_group++;
    else if (memcmp(frame + 4u, rt->proto.self_mac, 6u) == 0) {
      /* A sender that gets no ACK retransmits with the Retry bit set and the same sequence number. */
      uint16_t sc = (uint16_t)(frame[22] | (frame[23] << 8));
      uint8_t tid = ((frame[0] & 0x80u) != 0u && len >= 26u) ? (uint8_t)(frame[24] & 0x0fu) : 0x10u;
      bool retry = (frame[1] & 0x08u) != 0u;
      rt->ua.rxd_self++;
      if (retry) rt->ua.rxd_self_retry++;
      int slot_idx = -1;
      for (unsigned i = 0; i < NW_AWDL_DATA_RX_DEDUP_SLOTS; i++) {
        if (rt->rx_dedup[i].valid && rt->rx_dedup[i].tid == tid &&
            memcmp(rt->rx_dedup[i].sa, frame + 10u, 6u) == 0) {
          slot_idx = (int)i;
          break;
        }
      }
      if (slot_idx >= 0 && rt->rx_dedup[slot_idx].sc == sc) {
        rt->ua.rxd_self_dup++;
        if (retry) drop_dup = true;
      } else {
        if (slot_idx < 0) {
          slot_idx = (int)(rt->rx_dedup_next++ % NW_AWDL_DATA_RX_DEDUP_SLOTS);
          memcpy(rt->rx_dedup[slot_idx].sa, frame + 10u, 6u);
          rt->rx_dedup[slot_idx].tid = tid;
          rt->rx_dedup[slot_idx].valid = 1u;
        }
        rt->rx_dedup[slot_idx].sc = sc;
      }
      memcpy(rt->ua.rxd_self_last_sa, frame + 10u, 3u);
    } else rt->ua.rxd_other++;
  }
  if (drop_dup) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return 1;
  }
  /* Ignore self-echoed frames (SA == self_mac) and third-party unicast frames
   * (DA must be multicast/broadcast or our own awdl0 LAA MAC). */
  if (memcmp(frame + 10u, rt->proto.self_mac, 6u) == 0 ||
      (((frame[4] & 0x01u) == 0u) && memcmp(frame + 4u, rt->proto.self_mac, 6u) != 0)) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return 1;
  }
  uint64_t now_ms = lx_now_ms();
  size_t eth_len = 0;
  if (nw_awdl_data_decap(frame, len, rt->decap_scratch, sizeof(rt->decap_scratch), &eth_len) == 0) {
    awdl_rx_enqueue_eth_locked(rt, rt->decap_scratch, eth_len, now_ms);
    lx_shared_spin_unlock(&g_awdl_lock);
    return 1;
  }

  /* 尝试解析 QoS A-MSDU 多子帧（QoS bit 7 置位，且非直接单帧 LLC）。 */
  uint16_t fc = (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);
  size_t hdr_len = awdl_dot11_data_hdr_len(fc);
  bool amsdu_ok = false;
  if ((fc & NW_IEEE80211_FCTL_PROTECTED) == 0u &&
      (fc & NW_IEEE80211_STYPE_QOS_DATA) != 0u &&
      len >= hdr_len && (frame[24] & 0x80u) != 0u &&
      memcmp(frame + 16u, nw_awdl_default_bssid, 6u) == 0 &&
      !awdl_is_llc_snap(frame + hdr_len, len - hdr_len)) {
    size_t pos = hdr_len;
    while (pos + 14u + NW_AWDL_LLC_LEN <= len) {
      const uint8_t *sub_da = frame + pos;
      const uint8_t *sub_sa = frame + pos + 6u;
      size_t sub_len = (size_t)(((uint16_t)frame[pos + 12u] << 8) | frame[pos + 13u]);
      if (sub_len < NW_AWDL_LLC_LEN || pos + 14u + sub_len > len) break;
      if (nw_awdl_llc_payload_to_eth(sub_da, sub_sa, frame + pos + 14u, sub_len,
                                     rt->decap_scratch, sizeof(rt->decap_scratch), &eth_len) == 0) {
        awdl_rx_enqueue_eth_locked(rt, rt->decap_scratch, eth_len, now_ms);
        amsdu_ok = true;
      }
      size_t step = (14u + sub_len + 3u) & ~((size_t)3u);
      if (step == 0u || step > len - pos) break;
      pos += step;
    }
  }
  if (!amsdu_ok) {
    rt->proto.stats.rx_data_dropped++;
    if (rt->data_decap_fail_logged < 8u) {
      rt->data_decap_fail_logged++;
      uint8_t b24 = len > 24u ? frame[24] : 0u;
      uint8_t b26 = len > 26u ? frame[26] : 0u;
      lx_log(4, "awdl: data_decap drop len=%u fc=%04x b24=%02x b26=%02x",
             (unsigned)len, (unsigned)fc, (unsigned)b24, (unsigned)b26);
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return 1;
}

/* ---- Bridge Lifecycle & Stepper (wireless worker) ---- */

void nw_awdl_bridge_init(void) {
  awdl_lock_ensure();
  uint8_t *old_service_tlvs = NULL;
  struct nw_awdl_eth_slot *old_early_tx = NULL;
  lx_shared_spin_lock(&g_awdl_lock);
  old_service_tlvs = g_awdl_cfg.service_tlvs;
  old_early_tx = g_awdl_cfg.early_tx;
  memset(&g_awdl_cfg, 0, sizeof(g_awdl_cfg));
  g_awdl_bt_coex_notified = 0;
  WRITE_ONCE(g_awdl_rt, NULL);
  lx_shared_spin_unlock(&g_awdl_lock);
  if (old_service_tlvs) kfree(old_service_tlvs);
  if (old_early_tx) kfree(old_early_tx);
}

static void awdl_destroy_runtime(struct nw_awdl_runtime *rt) {
  if (!rt) return;
  nw_awdl_rx_hook_unbind(&rt->mgmt_rx);
  nw_awdl_bridge_drain_scan_events();
  struct nw_roc_engine *roc = nw_mainline_p2p_roc();
  if (roc) {
    nw_roc_preempt(roc, NW_ROC_END_CANCELLED);
    nw_awdl_bridge_drain_scan_events();
    nw_roc_init(roc, NULL, NULL);
  }
  awdl_hw_teardown_p2p_device(rt);
  if (rt->hwdp_active) {
    const struct nw_awdl_hw_dp_ops *dp_ops = READ_ONCE(g_awdl_dp_ops);
    void *dp_ctx = READ_ONCE(g_awdl_dp_ctx);
    if (dp_ops && dp_ops->teardown) dp_ops->teardown(dp_ctx);
    rt->hwdp_active = false;
    __atomic_store_n(&g_awdl_dp_stats.vdev_active, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&g_awdl_dp_stats.peers, 0u, __ATOMIC_RELAXED);
  }
  lx_shared_spin_lock(&g_awdl_lock);
  WRITE_ONCE(g_awdl_rt, NULL);
  lx_shared_spin_unlock(&g_awdl_lock);
  awdl_notify_bt_coex(0);
  if (rt->rx_slots) vfree(rt->rx_slots);
  if (rt->tx_slots) vfree(rt->tx_slots);
  kfree(rt);
}

static void awdl_apply_config_if_needed(void) {
  struct nw_awdl_config_req cfg;
  lx_shared_spin_lock(&g_awdl_lock);
  if (!g_awdl_cfg.dirty && !g_awdl_cfg.sleep_quiesced) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return;
  }
  cfg = g_awdl_cfg;
  g_awdl_cfg.dirty = false;
  bool was_quiesced = g_awdl_cfg.sleep_quiesced;
  /* Always consume sleep_quiesced once read; leaving it set when !cfg.enable
   * makes nw_awdl_bridge_pending() stay true forever and busy-spins the worker. */
  g_awdl_cfg.sleep_quiesced = false;
  lx_shared_spin_unlock(&g_awdl_lock);

  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!cfg.enable || was_quiesced) {
    struct nw_awdl_eth_slot *drop_early = NULL;
    if (!cfg.enable) {
      lx_shared_spin_lock(&g_awdl_lock);
      drop_early = g_awdl_cfg.early_tx;
      g_awdl_cfg.early_tx = NULL;
      g_awdl_cfg.early_tx_count = 0u;
      lx_shared_spin_unlock(&g_awdl_lock);
      if (drop_early) kfree(drop_early);
    }
    if (rt) {
      awdl_destroy_runtime(rt);
      lx_log(6, "awdl: runtime stopped%s", was_quiesced ? " (sleep quiesce)" : "");
    }
    if (!cfg.enable) return;
    rt = NULL;
  }

  uint64_t now_ms = lx_now_ms();
  if (!rt) {
    uint8_t mac[6];
    if (cfg.have_mac && nw_p2p_mac_is_valid_unicast(cfg.mac)) {
      memcpy(mac, cfg.mac, 6);
    } else {
      struct nw_wifi_status st;
      nw_wifi_status_get(&st);
      if (!nw_p2p_mac_is_valid_unicast(st.mac)) return;
      if (nw_p2p_derive_mac(st.mac, 1u, mac) != 0) return;
    }

    rt = kzalloc(sizeof(*rt), GFP_KERNEL);
    if (!rt) {
      lx_log(3, "awdl: failed to allocate runtime");
      return;
    }
    rt->rx_slots = vzalloc(sizeof(struct nw_awdl_eth_slot) * NW_AWDL_DATA_RING_SLOTS);
    rt->tx_slots = vzalloc(sizeof(struct nw_awdl_eth_slot) * NW_AWDL_TX_RING_SLOTS);
    if (!rt->rx_slots || !rt->tx_slots) {
      if (rt->rx_slots) vfree(rt->rx_slots);
      if (rt->tx_slots) vfree(rt->tx_slots);
      kfree(rt);
      lx_log(3, "awdl: failed to allocate 2048-slot rings");
      return;
    }
    rt->p2p_vdev_id = NW_P2P_VDEV_INVALID;
    rt->last_diag_log_ms = now_ms;
    rt->discovery_boost_until_ms = now_ms + NW_AWDL_DISCOVERY_BOOST_MS;
    nw_awdl_proto_init(&rt->proto, mac, now_ms);
    rt->last_mif_slot = 0xffu;
    /* Prefer real Apple peers (metric >= 60) as AWDL Master so they anchor TSF
     * and regional channel sequences while software-ROC stays cleanly synced. */
    rt->proto.election.self_metric = NW_AWDL_BRIDGE_SELF_METRIC;
    rt->proto.election.master_metric = NW_AWDL_BRIDGE_SELF_METRIC;
    char cc[2];
    lx_shared_spin_lock(&g_awdl_lock);
    cc[0] = g_awdl_country[0];
    cc[1] = g_awdl_country[1];
    lx_shared_spin_unlock(&g_awdl_lock);
    rt->last_country[0] = cc[0];
    rt->last_country[1] = cc[1];
    nw_awdl_proto_set_country(&rt->proto, cc);
    nw_awdl_rx_ring_init(&rt->mgmt_rx, NULL, NULL);
    nw_awdl_rx_ring_set_enabled(&rt->mgmt_rx, true);

    struct nw_roc_engine *roc = nw_mainline_p2p_roc();
    if (roc) {
      struct nw_roc_ops ops;
      memset(&ops, 0, sizeof(ops));
      ops.start_hw_roc = awdl_hw_start_roc_cb;
      ops.stop_hw_roc = awdl_hw_stop_roc_cb;
      ops.on_ready = awdl_hw_on_roc_ready;
      ops.on_ended = awdl_hw_on_roc_ended;
      nw_roc_init(roc, &ops, rt);
      nw_roc_set_sw_timeout_grace(roc, NW_AWDL_ROC_SW_GRACE_MS);
    }

    lx_shared_spin_lock(&g_awdl_lock);
    if (g_awdl_rxcfg_keep) {
      rt->rxcfg = g_awdl_rxcfg_keep;
      rt->rxcfg_expire_ms = UINT64_MAX;
      rt->rxcfg_dirty = true;
    }
    WRITE_ONCE(g_awdl_rt, rt);
    lx_shared_spin_unlock(&g_awdl_lock);
    nw_awdl_rx_hook_bind(&rt->mgmt_rx);
    lx_log(6, "awdl: runtime enabled mode=%u mac=%02x:%02x:%02x:%02x:%02x:%02x",
           cfg.oper_mode, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  }

  struct nw_awdl_eth_slot *staged_tx = NULL;
  uint8_t staged_cnt = 0u;
  lx_shared_spin_lock(&g_awdl_lock);
  nw_awdl_proto_set_enabled(&rt->proto, true, cfg.oper_mode, now_ms);
  if (cfg.have_chanseq && cfg.chanseq_count > 0) {
    (void)nw_awdl_proto_set_chanseq_mhz(&rt->proto, cfg.chanseq, cfg.chanseq_count);
  }
  if (g_awdl_cfg.service_tlvs && g_awdl_cfg.service_tlv_len > 0u) {
    (void)nw_awdl_proto_set_service_tlvs(&rt->proto, g_awdl_cfg.service_tlvs,
                                         g_awdl_cfg.service_tlv_len);
  }
  staged_tx = g_awdl_cfg.early_tx;
  staged_cnt = g_awdl_cfg.early_tx_count;
  g_awdl_cfg.early_tx = NULL;
  g_awdl_cfg.early_tx_count = 0u;
  if (staged_tx && staged_cnt > 0u) {
    for (uint8_t i = 0u; i < staged_cnt && rt->tx_count < NW_AWDL_TX_RING_SLOTS; i++) {
      (void)nw_awdl_proto_note_tx_eth(&rt->proto, staged_tx[i].frame, staged_tx[i].len, now_ms);
      rt->tx_slots[rt->tx_tail] = staged_tx[i];
      rt->tx_slots[rt->tx_tail].queued_ms = now_ms;
      rt->tx_tail = (rt->tx_tail + 1u) % NW_AWDL_TX_RING_SLOTS;
      rt->tx_count++;
      rt->tx_kick = true;
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (staged_tx) kfree(staged_tx);

  /* Lazily initialize P2P_DEVICE if hardware is already ready. */
  (void)awdl_hw_ensure_p2p_device(rt);
}

void nw_awdl_bridge_drain_scan_events(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;

  bool ev_foreign = false, ev_complete = false, ev_error = false;
  uint32_t ev_freq = 0;
  lx_shared_spin_lock(&g_awdl_lock);
  ev_foreign = rt->scan_ev_foreign;
  ev_freq = rt->scan_ev_foreign_freq;
  ev_complete = rt->scan_ev_complete;
  ev_error = rt->scan_ev_error;
  rt->scan_ev_foreign = false;
  rt->scan_ev_complete = false;
  rt->scan_ev_error = false;
  lx_shared_spin_unlock(&g_awdl_lock);

  struct nw_roc_engine *roc = nw_mainline_p2p_roc();
  if (!roc) return;
  if (ev_foreign) {
    uint64_t ready_ms = lx_now_ms();
    (void)nw_roc_on_foreign_chan(roc, ev_freq, ready_ms);
    if (rt->hw_roc_cancel_needed && !ev_complete) {
      rt->hw_roc_cancel_needed = false;
      (void)nw_roc_cancel(roc, 0u, NW_ROC_END_CANCELLED);
      lx_shared_spin_lock(&g_awdl_lock);
      ev_complete = rt->scan_ev_complete;
      ev_error = rt->scan_ev_error;
      rt->scan_ev_complete = false;
      rt->scan_ev_error = false;
      lx_shared_spin_unlock(&g_awdl_lock);
    } else if (!ev_complete) {
      if (rt->hw_roc_dwell_ms > 0u) {
        nw_roc_clamp_dwell(roc, rt->hw_roc_dwell_ms, ready_ms);
      }
      /* WCN7850 firmware resets HAL_RXDMA_BUF MO filtering across ROC scan
       * transitions; invalidate rx_filter_mode so each ready ROC re-applies
       * HTT_RX_RING_SELECTION_CFG even when peer_count == 0 or on home ch. */
      rt->rx_filter_mode = -1;
    }
  }
  if (ev_complete) nw_roc_on_scan_complete(roc, ev_error);
}

void nw_awdl_bridge_preempt_roc(unsigned reason) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;

  bool sta_preempt = (reason == NW_ROC_END_PREEMPT_SCAN ||
                      reason == NW_ROC_END_PREEMPT_ROAM);
  if (sta_preempt || reason == NW_ROC_END_PREEMPT_SLEEP) {
    lx_shared_spin_lock(&g_awdl_lock);
    rt->sta_scan_hold_until_ms = sta_preempt ? (lx_now_ms() + 1500u) : 0u;
    lx_shared_spin_unlock(&g_awdl_lock);
  }

  nw_awdl_bridge_drain_scan_events();
  struct nw_roc_engine *roc = nw_mainline_p2p_roc();
  if (roc && roc->state != NW_ROC_IDLE) {
    (void)nw_roc_preempt(roc, (enum nw_roc_end_reason)reason);
    nw_awdl_bridge_drain_scan_events();
    if (roc->state != NW_ROC_IDLE) {
      nw_roc_on_scan_complete(roc, true);
    }
  }
  /* STA 发起扫描/认证前立即释放 solo mon_vdev 与 RXDMA 过滤，避免固件返回 EBUSY。 */
  if (sta_preempt) {
    if (rt->p2p_started && rt->rx_filter_mode > 0) {
      awdl_hw_set_rx_filter(rt, 0);
    }
    if (rt->mon_vdev_up || rt->mon_vdev_created) {
      nw_awdl_hw_rx_filter_fn fn = READ_ONCE(g_awdl_rx_filter_fn);
      void *ctx = READ_ONCE(g_awdl_rx_filter_ctx);
      if (fn) (void)fn(ctx, 16);
      rt->mon_vdev_up = false;
      rt->mon_vdev_created = false;
    }
  }
}

void nw_awdl_bridge_quiesce_p2p_device(unsigned reason) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;

  nw_awdl_bridge_preempt_roc(reason);
  if (reason == NW_ROC_END_PREEMPT_SLEEP) {
    lx_shared_spin_lock(&g_awdl_lock);
    rt->tx_head = rt->tx_tail = rt->tx_count = 0u;
    rt->af_tx_head = rt->af_tx_tail = rt->af_tx_count = 0u;
    rt->tx_kick = false;
    lx_shared_spin_unlock(&g_awdl_lock);
  }
  awdl_hw_teardown_p2p_device(rt);
  awdl_notify_bt_coex(0);
}

/* Diagnostic: "awdl: <tag> st<subtype> len<frame>: tt:len ..." for the TLVs of an AWDL action frame, split over
 * log lines, to compare our PSF/MIF with Apple's. A '!' marks a TLV running past the frame. */
static void awdl_log_tlv_list(const char *tag, const uint8_t *frame, size_t flen,
                              const struct nw_awdl_rx_meta *m) {
  char b[256];
  size_t o = 0u;
  size_t pos = m->tlv_offset, end = (size_t)m->tlv_offset + m->tlv_len;
  if (end > flen) end = flen;
  int w = snprintf(b, sizeof(b), "%s st%u len%u:", tag, (unsigned)m->awdl_subtype, (unsigned)flen);
  if (w > 0) o = (size_t)w;
  while (pos + 3u <= end && o + 12u < sizeof(b)) {
    unsigned t = frame[pos], l = (unsigned)frame[pos + 1u] | ((unsigned)frame[pos + 2u] << 8);
    w = snprintf(b + o, sizeof(b) - o, " %02x:%u", t, l);
    if (w > 0) o += (size_t)w;
    if (pos + 3u + l > end) {
      if (o + 2u < sizeof(b)) { b[o++] = '!'; b[o] = 0; }
      break;
    }
    pos += 3u + l;
  }
  for (size_t i = 0; i < o; i += 90u) lx_log(6, "awdl: %.90s", b + i);
  /* The values of a received frame's election TLVs (0x05, 0x18) in hex, to check their layout against Apple's. */
  if (tag[0] == 'r') {
    pos = m->tlv_offset;
    while (pos + 3u <= end) {
      unsigned t = frame[pos], l = (unsigned)frame[pos + 1u] | ((unsigned)frame[pos + 2u] << 8);
      if (pos + 3u + l > end) break;
      if (t == 0x18u || t == 0x05u) {
        char hx[100];
        unsigned n = l > 48u ? 48u : l;
        for (unsigned k = 0; k < n; k++) snprintf(hx + 2u * k, sizeof(hx) - 2u * k, "%02x", frame[pos + 3u + k]);
        hx[2u * n] = 0;
        lx_log(6, "awdl: rx %02x %.96s", t, hx);
      }
      pos += 3u + l;
    }
  }
}

static bool awdl_tx_inflight_full_locked(struct nw_awdl_runtime *rt, uint64_t now_us) {
  if ((rt->tx_compl_ok + rt->tx_compl_err) == 0u) return false;
  while (rt->txq_count > 0u &&
         now_us >= rt->txq_us[rt->txq_head] &&
         (now_us - rt->txq_us[rt->txq_head]) >= NW_AWDL_TX_INFLIGHT_STALE_US) {
    rt->txq_head = (uint8_t)((rt->txq_head + 1u) % 16u);
    rt->txq_count--;
  }
  return rt->txq_count >= awdl_tx_inflight_cap_locked(rt, now_us);
}

struct nw_awdl_tcp_key {
  uint8_t da[6];
  uint16_t sport;
  uint16_t dport;
  uint32_t seq;
  uint8_t flags;
  uint16_t payload_len;
};

static bool awdl_extract_uc_tcp_key(const uint8_t *eth, size_t len, struct nw_awdl_tcp_key *out) {
  if (!eth || !out || len < 14u + 40u + 20u) return false;
  if ((eth[0] & 0x01u) != 0u) return false;
  if (eth[12] != 0x86u || eth[13] != 0xddu) return false;
  const uint8_t *ip6 = eth + 14u;
  if ((ip6[0] >> 4) != 6u || ip6[6] != 6u) return false;
  const uint8_t *tcp = ip6 + 40u;
  size_t tcp_hlen = (size_t)((tcp[12] >> 4) & 0x0fu) * 4u;
  if (tcp_hlen < 20u || len < 14u + 40u + tcp_hlen) return false;
  uint16_t ip6_plen = (uint16_t)(((uint16_t)ip6[4] << 8) | ip6[5]);
  size_t plen = (ip6_plen >= tcp_hlen) ? ((size_t)ip6_plen - tcp_hlen) : (len - (14u + 40u + tcp_hlen));
  memcpy(out->da, eth, 6u);
  out->sport = (uint16_t)(((uint16_t)tcp[0] << 8) | tcp[1]);
  out->dport = (uint16_t)(((uint16_t)tcp[2] << 8) | tcp[3]);
  out->seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
             ((uint32_t)tcp[6] << 8) | (uint32_t)tcp[7];
  out->flags = tcp[13];
  out->payload_len = (uint16_t)plen;
  return true;
}

static bool awdl_tcp_keys_equal(const struct nw_awdl_tcp_key *a, const struct nw_awdl_tcp_key *b) {
  return memcmp(a->da, b->da, 6u) == 0 &&
         a->sport == b->sport && a->dport == b->dport &&
         a->seq == b->seq && a->flags == b->flags &&
         a->payload_len == b->payload_len;
}

static void awdl_tx_remove_at_locked(struct nw_awdl_runtime *rt, uint32_t pick) {
  if (pick == 0u) {
    rt->tx_head = (rt->tx_head + 1u) % NW_AWDL_TX_RING_SLOTS;
  } else {
    for (uint32_t i = pick; i + 1u < rt->tx_count; i++) {
      uint32_t dst = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
      uint32_t src = (rt->tx_head + i + 1u) % NW_AWDL_TX_RING_SLOTS;
      rt->tx_slots[dst] = rt->tx_slots[src];
    }
    rt->tx_tail = (rt->tx_tail + NW_AWDL_TX_RING_SLOTS - 1u) % NW_AWDL_TX_RING_SLOTS;
  }
  rt->tx_count--;
}

static void awdl_drop_stale_tx_locked(struct nw_awdl_runtime *rt, uint32_t target_freq,
                                      uint64_t now_ms, uint64_t now_us) {
  uint32_t i = 0u;
  while (i < rt->tx_count) {
    uint32_t idx = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
    const struct nw_awdl_eth_slot *slot = &rt->tx_slots[idx];
    bool is_uc = slot->len >= 14u && (slot->frame[0] & 0x01u) == 0u;
    bool stale = is_uc && now_ms >= slot->queued_ms &&
                 (now_ms - slot->queued_ms) >= NW_AWDL_UC_HOLD_MAX_MS;
    if (stale && (target_freq == 0u ||
                  !nw_awdl_proto_peer_ready_on_chan(&rt->proto, slot->frame, target_freq, now_us))) {
      awdl_tx_remove_at_locked(rt, i);
      continue;
    }
    i++;
  }
}

static bool awdl_is_fast_handshake_eth(const uint8_t *eth, size_t len) {
  if (!eth || len < 14u + 40u) return true;
  if (eth[12] != 0x86u || eth[13] != 0xddu) return len <= 128u;
  const uint8_t *ip6 = eth + 14u;
  if ((ip6[0] >> 4) != 6u) return len <= 128u;
  uint8_t nh = ip6[6];
  if (nh == 58u) return true; /* ICMPv6 NS/NA/ping */
  if (nh == 6u && len >= 14u + 40u + 20u) {
    const uint8_t *tcp = ip6 + 40u;
    uint16_t sport = (uint16_t)(((uint16_t)tcp[0] << 8) | tcp[1]);
    uint16_t dport = (uint16_t)(((uint16_t)tcp[2] << 8) | tcp[3]);
    uint8_t flags = tcp[13];
    if ((flags & 0x07u) != 0u || sport == 8770u || dport == 8770u) return true;
  }
  return len <= 128u;
}

static bool awdl_is_xfer_trigger_eth(const uint8_t *eth, size_t len) {
  if (!eth || len < 14u + 40u || (eth[0] & 0x01u) != 0u) return false;
  if (eth[12] != 0x86u || eth[13] != 0xddu) return false;
  const uint8_t *ip6 = eth + 14u;
  if ((ip6[0] >> 4) != 6u) return false;
  if (ip6[6] == 6u && len >= 14u + 40u + 20u) {
    const uint8_t *tcp = ip6 + 40u;
    uint16_t sport = (uint16_t)(((uint16_t)tcp[0] << 8) | tcp[1]);
    uint16_t dport = (uint16_t)(((uint16_t)tcp[2] << 8) | tcp[3]);
    uint8_t flags = tcp[13];
    if ((flags & 0x02u) != 0u || sport == 8770u || dport == 8770u || len > 512u) return true;
  } else if (ip6[6] == 17u && len > 512u) {
    return true;
  }
  return false;
}

static bool awdl_tx_slot_ready_locked(const struct nw_awdl_runtime *rt,
                                      const struct nw_awdl_eth_slot *slot,
                                      uint32_t target_freq,
                                      uint64_t now_us) {
  if (slot->len < 14u) return true;
  if ((slot->frame[0] & 0x01u) != 0u) return true;
  /* 握手期（未进入 xfer_lock）或轻量控制帧/SYN/ACK/8770 放宽 8ms 尾窗限制，根治 R4 扣包重传。 */
  bool strict_next_8ms = (rt->proto.xfer_lock_until_ms > (now_us / 1000ULL)) &&
                         !awdl_is_fast_handshake_eth(slot->frame, slot->len);
  return nw_awdl_proto_peer_ready_on_chan_ex(&rt->proto, slot->frame, target_freq,
                                             now_us, strict_next_8ms);
}

static size_t awdl_build_addba_action(uint8_t out[33], const uint8_t da[6], const uint8_t sa[6],
                                      const uint8_t bssid[6], uint8_t action, uint8_t token,
                                      uint16_t status, uint8_t tid, uint16_t win_sz, uint16_t seq,
                                      uint16_t mgmt_seq) {
  memset(out, 0, 33u);
  out[0] = 0xd0u;
  out[1] = 0x00u; /* Action */
  memcpy(out + 4u, da, 6u);
  memcpy(out + 10u, sa, 6u);
  memcpy(out + 16u, bssid, 6u);
  out[22] = (uint8_t)((mgmt_seq << 4) & 0xffu);
  out[23] = (uint8_t)(mgmt_seq >> 4);
  out[24] = 3u;     /* WLAN_CATEGORY_BACK */
  out[25] = action; /* 0=ADDBA Request, 1=ADDBA Response */
  out[26] = token;
  uint16_t bap = (uint16_t)((((uint16_t)(win_sz ? win_sz : 64u) & 0x3ffu) << 6) |
                            (((uint16_t)tid & 0x0fu) << 2) | (1u << 1)); /* amsdu=0, immediate=1 */
  if (action == 0u) {
    out[27] = (uint8_t)(bap & 0xffu);
    out[28] = (uint8_t)(bap >> 8);
    out[31] = (uint8_t)((seq << 4) & 0xffu);
    out[32] = (uint8_t)(seq >> 4);
  } else {
    out[27] = (uint8_t)(status & 0xffu);
    out[28] = (uint8_t)(status >> 8);
    out[29] = (uint8_t)(bap & 0xffu);
    out[30] = (uint8_t)(bap >> 8);
  }
  return 33u;
}

static int awdl_hwdp_find_peer(const struct nw_awdl_runtime *rt, const uint8_t mac[6]) {
  for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
    if (rt->hwdp_peers[i].used && memcmp(rt->hwdp_peers[i].mac, mac, 6u) == 0) {
      return (int)i;
    }
  }
  return -1;
}

static int awdl_hwdp_ensure_peer(struct nw_awdl_runtime *rt, const struct nw_awdl_hw_dp_ops *dp_ops,
                                 void *dp_ctx, const uint8_t mac[6], bool is_vht80, uint8_t nss) {
  if (!dp_ops || !dp_ops->ensure_peer || (mac[0] & 0x01u) != 0u) return -EINVAL;
  lx_shared_spin_lock(&g_awdl_lock);
  int idx = awdl_hwdp_find_peer(rt, mac);
  uint8_t want_vht = is_vht80 ? 1u : 0u;
  uint8_t want_nss = nss >= 2u ? 2u : 1u;
  if (idx >= 0 && rt->hwdp_peers[idx].is_vht80 == want_vht &&
      rt->hwdp_peers[idx].nss >= want_nss) {
    int ready = rt->hwdp_peers[idx].kickout_pending ? -EAGAIN : 0;
    lx_shared_spin_unlock(&g_awdl_lock);
    return ready;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  int rc = dp_ops->ensure_peer(dp_ctx, mac, (int)want_vht, want_nss);
  if (rc != 0) return rc;
  lx_shared_spin_lock(&g_awdl_lock);
  idx = awdl_hwdp_find_peer(rt, mac);
  if (idx < 0) {
    for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
      if (!rt->hwdp_peers[i].used) {
        idx = (int)i;
        memset(&rt->hwdp_peers[i], 0, sizeof(rt->hwdp_peers[i]));
        break;
      }
    }
  }
  if (idx >= 0) {
    rt->hwdp_peers[idx].used = 1u;
    memcpy(rt->hwdp_peers[idx].mac, mac, 6u);
    rt->hwdp_peers[idx].is_vht80 = want_vht;
    rt->hwdp_peers[idx].nss = want_nss;
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
      if (rt->hwdp_peers[i].used) cnt++;
    }
    __atomic_store_n(&g_awdl_dp_stats.peers, cnt, __ATOMIC_RELAXED);
  }
  rc = idx < 0 ? -ENOSPC : (rt->hwdp_peers[idx].kickout_pending ? -EAGAIN : 0);
  lx_shared_spin_unlock(&g_awdl_lock);
  return rc;
}

static void awdl_hwdp_drain_ba_events(struct nw_awdl_runtime *rt, const struct nw_awdl_hw_dp_ops *dp_ops,
                                      void *dp_ctx) {
  for (unsigned n = 0u; n < NW_AWDL_BA_RX_Q_SLOTS; n++) {
    struct nw_awdl_ba_rx_event ev;
    uint8_t self_mac[6];
    lx_shared_spin_lock(&g_awdl_lock);
    if (rt->ba_rx_count == 0u) {
      lx_shared_spin_unlock(&g_awdl_lock);
      break;
    }
    ev = rt->ba_rx_q[rt->ba_rx_head];
    rt->ba_rx_head = (rt->ba_rx_head + 1u) % NW_AWDL_BA_RX_Q_SLOTS;
    rt->ba_rx_count--;
    uint64_t now = lx_now_ms();
    if (now < ev.received_ms || now - ev.received_ms > 400u || !rt->proto.enabled) {
      lx_shared_spin_unlock(&g_awdl_lock);
      continue;
    }
    if (ev.action == 1u) {
      __atomic_add_fetch(&g_awdl_dp_stats.ba_resp_rx, 1u, __ATOMIC_RELAXED);
      int pidx = awdl_hwdp_find_peer(rt, ev.sa);
      if (pidx >= 0 && ev.tid == 0 && ev.immediate && ev.win_sz && ev.win_sz <= 64u &&
          !ev.status && !memcmp(ev.bssid, nw_awdl_default_bssid, 6u)) {
        struct nw_awdl_hwdp_peer *peer = &rt->hwdp_peers[pidx];
        if (!peer->kickout_pending && peer->ba_tx_sent && ev.token == peer->ba_tx_token &&
            ev.received_ms >= peer->ba_tx_last_ms && ev.received_ms - peer->ba_tx_last_ms <= 400u)
          peer->ba_tx_ok = 1u;
      }
      lx_shared_spin_unlock(&g_awdl_lock);
      continue;
    }
    memcpy(self_mac, rt->proto.self_mac, 6u);
    uint16_t action_seq = rt->proto.action_seq++ & 0xfffu;
    lx_shared_spin_unlock(&g_awdl_lock);
    __atomic_add_fetch(&g_awdl_dp_stats.ba_req_rx, 1u, __ATOMIC_RELAXED);
    if (!dp_ops || !dp_ops->tx_mgmt || (ev.sa[0] & 1u)) continue;
    uint16_t win = ev.win_sz && ev.win_sz < 64u ? ev.win_sz : 64u;
    bool ready = ev.immediate && dp_ops->setup_rx_ba &&
                 !awdl_hwdp_ensure_peer(rt, dp_ops, dp_ctx, ev.sa, rt->hwdp_bw_mhz >= 80u, 2u);
    bool duplicate = false;
    lx_shared_spin_lock(&g_awdl_lock);
    int pidx = awdl_hwdp_find_peer(rt, ev.sa);
    if (pidx >= 0) {
      struct nw_awdl_hwdp_peer *peer = &rt->hwdp_peers[pidx];
      ready = ready && !peer->kickout_pending;
      duplicate = peer->ba_rx_ok && peer->ba_rx_tid == ev.tid && peer->ba_rx_token == ev.token &&
                  peer->ba_rx_ssn == ev.ssn && peer->ba_rx_win == win &&
                  now >= peer->ba_rx_ms && now - peer->ba_rx_ms < 1000u;
    } else ready = false;
    lx_shared_spin_unlock(&g_awdl_lock);
    if (ready && !duplicate)
      ready = dp_ops->setup_rx_ba(dp_ctx, ev.sa, ev.tid, win, ev.ssn) == 0;
    lx_shared_spin_lock(&g_awdl_lock);
    ready = ready && pidx == awdl_hwdp_find_peer(rt, ev.sa) && !rt->hwdp_peers[pidx].kickout_pending;
    lx_shared_spin_unlock(&g_awdl_lock);
    uint8_t resp[33];
    size_t rlen = awdl_build_addba_action(resp, ev.sa, self_mac, ev.bssid, 1u,
                                          ev.token, ready ? 0u : 37u, ev.tid, win, 0u, action_seq);
    if (dp_ops->tx_mgmt(dp_ctx, resp, rlen, 0) != 0) continue;
    __atomic_add_fetch(&g_awdl_dp_stats.ba_resp_tx, 1u, __ATOMIC_RELAXED);
    lx_shared_spin_lock(&g_awdl_lock);
    if (ready && pidx == awdl_hwdp_find_peer(rt, ev.sa) && !rt->hwdp_peers[pidx].kickout_pending) {
      struct nw_awdl_hwdp_peer *peer = &rt->hwdp_peers[pidx];
      peer->ba_rx_ok = 1u;
      peer->ba_rx_token = ev.token;
      peer->ba_rx_tid = ev.tid;
      peer->ba_rx_ssn = ev.ssn;
      peer->ba_rx_win = win;
      peer->ba_rx_ms = now;
    }
    lx_shared_spin_unlock(&g_awdl_lock);
  }
}

void nw_awdl_bridge_step(void) {
  awdl_apply_config_if_needed();
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) return;

  uint64_t now_ms = lx_now_ms();
  struct nw_roc_engine *roc = nw_mainline_p2p_roc();

  /* Clear one-shot TX kick at step entry so frames that cannot transmit yet
   * (STA scan, ROC starting, idle/mismatched slot) let the worker sleep instead
   * of busy-spinning at 100% CPU; concurrent enqueue re-arms tx_kick safely. */
  lx_shared_spin_lock(&g_awdl_lock);
  rt->tx_kick = false;
  lx_shared_spin_unlock(&g_awdl_lock);

  /* 1. Drain latched ath12k WMI scan events into nw_roc_engine. */
  nw_awdl_bridge_drain_scan_events();

  /* 2. Drain captured AWDL Action frames into protocol engine and board callback. */
  struct nw_awdl_rx_meta meta;
  size_t flen = 0;
  for (unsigned n = 0; n < 16u; n++) {
    if (nw_awdl_rx_ring_pop(&rt->mgmt_rx, &meta, rt->action_scratch,
                            sizeof(rt->action_scratch), &flen) != 0) {
      break;
    }
    bool is_self = false;
    void (*action_rx_cb)(const struct nw_wifi_awdl_action_meta *, const uint8_t *, size_t) = NULL;
    lx_shared_spin_lock(&g_awdl_lock);
    if (rt->hwdp_active && rt->hwdp_freq_mhz != 0u &&
        (meta.freq_mhz == 0u || meta.freq_mhz == 5775u || meta.freq_mhz == 5210u)) {
      meta.freq_mhz = rt->hwdp_freq_mhz;
    }
    is_self = (memcmp(meta.sa, rt->proto.self_mac, 6u) == 0);
    if (!is_self) {
      rt->last_mgmt_rx_ms = now_ms;
    } else {
      rt->rx_self_echo++;
      if (rt->rx_self_logs < 4u) {
        rt->rx_self_logs++;
        lx_log(6, "awdl: rx self st=%u len=%u freq=%u seq=%u",
               (unsigned)meta.awdl_subtype, (unsigned)flen,
               (unsigned)meta.freq_mhz, (unsigned)meta.seq_num);
      }
    }
    if (!is_self && (rt->rx_tlv_logs < 8u || now_ms - rt->rx_tlv_log_ms >= NW_AWDL_DIAG_INTERVAL_MS)) {
      if (rt->rx_tlv_logs < 8u) rt->rx_tlv_logs++;
      rt->rx_tlv_log_ms = now_ms;
      awdl_log_tlv_list("rx", rt->action_scratch, flen, &meta);
    }
    (void)nw_awdl_proto_ingest_rx(&rt->proto, &meta, rt->action_scratch, flen, now_ms);
    action_rx_cb = g_awdl_events.action_rx;
    lx_shared_spin_unlock(&g_awdl_lock);
    if (!is_self && action_rx_cb && flen >= NW_AWDL_MIN_ACTION_FRAME_LEN) {
      struct nw_wifi_awdl_action_meta ameta;
      memcpy(ameta.src_mac, meta.sa, 6u);
      memcpy(ameta.dst_mac, meta.da, 6u);
      memcpy(ameta.bssid, meta.bssid, 6u);
      ameta.rssi_dbm = meta.rssi_dbm;
      ameta.subtype = meta.awdl_subtype;
      ameta.freq_mhz = meta.freq_mhz;
      ameta.rx_ts_us = meta.rx_ts_us;
      size_t valid_flen = (size_t)meta.tlv_offset + (size_t)meta.tlv_len;
      if (valid_flen < NW_AWDL_MIN_ACTION_FRAME_LEN || valid_flen > flen) valid_flen = flen;
      action_rx_cb(&ameta, rt->action_scratch + NW_IEEE80211_HDR_LEN,
                   valid_flen - NW_IEEE80211_HDR_LEN);
    }
  }

  /* 3. Drain captured AWDL Data frames to host awdl0 netif callback. */
  unsigned drained_rx = 0u;
  for (unsigned n = 0; n < 512u; n++) {
    size_t elen = 0;
    void (*rx_cb)(const uint8_t *, size_t) = NULL;
    lx_shared_spin_lock(&g_awdl_lock);
    if (rt->rx_count == 0) {
      lx_shared_spin_unlock(&g_awdl_lock);
      break;
    }
    struct nw_awdl_eth_slot *slot = &rt->rx_slots[rt->rx_head];
    elen = slot->len;
    memcpy(rt->rx_deliver_scratch, slot->frame, elen);
    rt->rx_head = (rt->rx_head + 1u) % NW_AWDL_DATA_RING_SLOTS;
    rt->rx_count--;
    if (elen >= 14u && (rt->rx_deliver_scratch[6] & 0x01u) == 0u) {
      nw_awdl_proto_touch_peer(&rt->proto, rt->rx_deliver_scratch + 6u, now_ms);
    }
    rx_cb = g_awdl_events.rx;
    lx_shared_spin_unlock(&g_awdl_lock);
    drained_rx++;
    if (rx_cb && elen >= 14u) rx_cb(rt->rx_deliver_scratch, elen);
  }

  struct nw_sta_coex_state coex;
  nw_mainline_p2p_coex_get(&coex);
  uint32_t active_home_freq = (coex.connected && coex.home_freq_mhz != 0u) ? coex.home_freq_mhz : 0u;

  /* 4. Sync live regulatory country code, expire stale peers, evaluate current
   *    AW slot, and update BT ch 6 coex. */
  char live_cc[2] = { 'X', 'X' };
  uint32_t slot_freq = 0;
  uint32_t next_slot_freq = 0;
  uint32_t next2_slot_freq = 0;
  uint32_t af_head_freq = 0;
  uint32_t slot_dwell_ms = NW_AWDL_MIN_ROC_DWELL;
  uint32_t slot_rem_ms = 0;
  uint8_t cur_slot = 0u;
  uint8_t idle_ch2 = 0u;
  int ch6_active = 0;
  bool escalated = false;
  bool has_tx_data = false;
  uint8_t peer_count = 0u;
  uint8_t idle_unique_offchans = 0u;
  bool send_psf = false, send_mif = false;
  bool country_updated = false;
  bool emit_diag = false;
  uint32_t d_tx_psf = 0u, d_rx_psf = 0u, d_tx_mif = 0u, d_rx_mif = 0u;
  uint32_t d_tx_data = 0u, d_rx_data = 0u;
  uint32_t d_mgmt_tot = 0u, d_mgmt_act = 0u, d_mgmt_apl = 0u;
  struct nw_awdl_rx_stats d_rxm;
  uint32_t d_rx_self = 0u;
  memset(&d_rxm, 0, sizeof(d_rxm));
  uint32_t d_tx_cok = 0u, d_tx_cerr = 0u;
  uint32_t d_sp_aw = 0u, d_sp_td = 0u, d_sp_nc = 0u, d_sp_c4 = 0u, d_sp_c1 = 0u, d_sp_our = 0u;
  uint32_t d_rs = 0u, d_rs_sup = 0u, d_pexp = 0u;
  struct nw_awdl_ua_stats d_ua;
  uint32_t d_roc_avg = 0u, d_txl_avg = 0u;
  uint32_t d_al[5] = {0}, d_al_n = 0u, d_slq[4] = {0}, d_rs_max = 0u, d_rs_o8 = 0u;
  uint32_t d_dl_last = 0u, d_dl_max = 0u, d_dl_clamp = 0u;
  /* 2026-12-10 诊断：我方有效序列与各对端 16 槽 chanseq（定位握手期单播 compl 全失败）。 */
  char d_cs[5][96];
  unsigned d_cs_n = 0u;
  int32_t d_rs_last = 0;
  memset(&d_ua, 0, sizeof(d_ua));
  bool proto_enabled = false;
  uint64_t scan_hold_until_ms = 0u;
  void (*state_cb)(const struct nw_wifi_awdl_status *) = NULL;
  struct nw_wifi_awdl_status snap;
  lx_shared_spin_lock(&g_awdl_lock);
  proto_enabled = rt->proto.enabled;
  scan_hold_until_ms = rt->sta_scan_hold_until_ms;
  live_cc[0] = g_awdl_country[0];
  live_cc[1] = g_awdl_country[1];
  if (live_cc[0] >= 'A' && live_cc[0] <= 'Z' && live_cc[1] >= 'A' && live_cc[1] <= 'Z' &&
      !(live_cc[0] == 'X' && live_cc[1] == 'X') &&
      (live_cc[0] != rt->last_country[0] || live_cc[1] != rt->last_country[1])) {
    rt->last_country[0] = live_cc[0];
    rt->last_country[1] = live_cc[1];
    nw_awdl_proto_set_country(&rt->proto, live_cc);
    rt->idle_sweep_count = 0u;
    country_updated = true;
  }
  if (rt->last_home_freq_mhz != active_home_freq) {
    rt->last_home_freq_mhz = active_home_freq;
    rt->idle_sweep_count = 0u;
  }
  (void)nw_awdl_proto_expire_peers(&rt->proto, now_ms);
  peer_count = rt->proto.peer_count;
  idle_unique_offchans = awdl_idle_unique_offchan_count(rt->proto.idle_chanseq, active_home_freq);
  escalated = nw_awdl_proto_is_escalated(&rt->proto, now_ms);
  uint64_t step_slot_us = now_ms * 1000ULL;
  cur_slot = nw_awdl_proto_slot_at(&rt->proto, step_slot_us);
  slot_freq = nw_awdl_proto_slot_freq_mhz(&rt->proto, cur_slot, now_ms);
  next_slot_freq = nw_awdl_proto_slot_freq_mhz(&rt->proto, (uint8_t)((cur_slot + 1u) % NW_AWDL_CHANSEQ_LEN), now_ms);
  next2_slot_freq = nw_awdl_proto_slot_freq_mhz(&rt->proto, (uint8_t)((cur_slot + 2u) % NW_AWDL_CHANSEQ_LEN), now_ms);
  slot_rem_ms = nw_awdl_proto_slot_remaining_ms(&rt->proto, step_slot_us);
  slot_dwell_ms = nw_awdl_proto_consecutive_slot_dwell_ms(&rt->proto, now_ms);
  idle_ch2 = rt->proto.idle_chanseq[2];
  rt->proto.current_slot_freq_mhz = slot_freq;
  ch6_active = nw_awdl_proto_ch6_active(&rt->proto, now_ms) ? 1 : 0;
  if (rt->af_tx_count > 0u) {
    af_head_freq = rt->af_tx_slots[rt->af_tx_head].freq_mhz;
  }
  awdl_drop_stale_tx_locked(rt, (rt->hwdp_active && rt->hwdp_freq_mhz != 0u) ? rt->hwdp_freq_mhz : slot_freq,
                            now_ms, step_slot_us);
  has_tx_data = rt->tx_count > 0u;

  bool is_master = nw_awdl_proto_is_master(&rt->proto);
  if (slot_freq != 0 && rt->proto.enabled && rt->proto.sync_enabled) {
    if (rt->proto.last_psf_ms == 0 ||
        now_ms - rt->proto.last_psf_ms >= NW_AWDL_PSF_PERIOD_MS) {
      send_psf = true;
    }
    uint32_t mif_period = (is_master || escalated) ? NW_AWDL_MIF_PERIOD_MS : NW_AWDL_SLAVE_MIF_PERIOD_MS;
    if (rt->proto.last_mif_ms == 0 ||
        now_ms - rt->proto.last_mif_ms >= mif_period ||
        (peer_count > 0u && cur_slot != rt->last_mif_slot &&
         now_ms - rt->proto.last_mif_ms >= NW_AWDL_MIF_PERIOD_MS)) {
      send_mif = true;
    }
  }
  /* Track slot_freq silently: firing state_changed on every 16 ms AW slot flip
   * causes a ~60 Hz SHENG_A80211_EV_AWDL_SYNC_STATE storm in airportd/wifip2pd. */
  rt->last_slot_freq = slot_freq;
  const uint32_t peer_events = rt->proto.stats.peers_added + rt->proto.stats.peers_expired;
  if (rt->proto.enabled != rt->last_enabled ||
      is_master != rt->last_is_master ||
      rt->proto.peer_count != rt->last_peer_count ||
      peer_events != rt->last_peer_events) {
    rt->last_enabled = rt->proto.enabled;
    rt->last_is_master = is_master;
    rt->last_peer_count = rt->proto.peer_count;
    rt->last_peer_events = peer_events;
    if (g_awdl_events.state_changed) {
      awdl_fill_status_locked(rt, &snap);
      state_cb = g_awdl_events.state_changed;
    }
  }
  bool rxcfg_reapply = false;
  int rxcfg_now = rt->rxcfg;
  rt->proto.omit_arpa = (rt->rxcfg & NW_AWDL_RXCFG_NO_ARPA) != 0;
  rt->proto.omit_mask = (uint16_t)((rt->rxcfg >> NW_AWDL_RXCFG_OMIT_SHIFT) & 0x7fu);
  if (rt->rxcfg != 0 && now_ms >= rt->rxcfg_expire_ms) {
    rt->rxcfg = 0;
    rt->rxcfg_dirty = true;
    rxcfg_now = 0;
  }
  if (rt->rxcfg_dirty) {
    rt->rxcfg_dirty = false;
    rxcfg_reapply = true;
  }
  if (rt->proto.enabled && now_ms >= rt->last_diag_log_ms &&
      (now_ms - rt->last_diag_log_ms) >= NW_AWDL_DIAG_INTERVAL_MS) {
    rt->last_diag_log_ms = now_ms;
    emit_diag = true;
    d_tx_psf = rt->proto.stats.tx_psf;
    d_rx_psf = rt->proto.stats.rx_psf;
    d_tx_mif = rt->proto.stats.tx_mif;
    d_rx_mif = rt->proto.stats.rx_mif;
    d_tx_data = rt->proto.stats.tx_data;
    d_rx_data = rt->proto.stats.rx_data;
    d_mgmt_tot = rt->mgmt_rx.stats.rx_mgmt_total;
    d_mgmt_act = rt->mgmt_rx.stats.rx_mgmt_action;
    d_mgmt_apl = rt->mgmt_rx.stats.rx_apple_vendor;
    d_rxm = rt->mgmt_rx.stats;
    d_rx_self = rt->rx_self_echo;
    d_tx_cok = rt->tx_compl_ok;
    d_tx_cerr = rt->tx_compl_err;
    d_sp_aw = rt->proto.stats.last_rx_aw_seq;
    d_sp_td = rt->proto.stats.last_rx_tx_down;
    d_sp_nc = rt->proto.stats.last_rx_next_ch;
    d_sp_c4 = rt->proto.stats.last_rx_c4;
    d_sp_c1 = rt->proto.stats.last_rx_c1;
    d_sp_our = rt->proto.stats.last_rx_our_ch;
    d_rs = rt->proto.stats.resync_count;
    d_rs_sup = rt->proto.stats.resync_suppressed;
    d_pexp = rt->proto.stats.peers_expired;
    d_ua = rt->ua;
    uint32_t dn = rt->ua.roc_lat_n - rt->ua_last_roc_n;
    if (dn > 0u) d_roc_avg = (rt->ua.roc_lat_sum_ms - rt->ua_last_roc_sum) / dn;
    rt->ua_last_roc_n = rt->ua.roc_lat_n;
    rt->ua_last_roc_sum = rt->ua.roc_lat_sum_ms;
    rt->ua.roc_lat_max_ms = 0u;
    uint32_t tn = rt->ua.txl_n - rt->ua_last_txl_n;
    if (tn > 0u) d_txl_avg = (rt->ua.txl_sum_us - rt->ua_last_txl_sum) / tn;
    rt->ua_last_txl_n = rt->ua.txl_n;
    rt->ua_last_txl_sum = rt->ua.txl_sum_us;
    rt->ua.txl_max_us = 0u;
    memcpy(d_al, rt->proto.stats.rx_align, sizeof(d_al));
    d_al_n = rt->proto.stats.rx_align_n;
    memcpy(d_slq, rt->proto.stats.rx_slotq, sizeof(d_slq));
    d_rs_last = rt->proto.stats.resync_last_diff_us;
    d_rs_max = rt->proto.stats.resync_max_abs_us;
    d_rs_o8 = rt->proto.stats.resync_over_8ms;
    d_dl_last = rt->proto.stats.last_sync_delay_us;
    d_dl_max = rt->proto.stats.max_sync_delay_us;
    d_dl_clamp = rt->proto.stats.sync_delay_clamped;
    rt->proto.stats.resync_max_abs_us = 0u;
    rt->proto.stats.max_sync_delay_us = 0u;
    {
      uint64_t cs_now_us = now_ms * 1000ULL;
      int w = snprintf(d_cs[0], sizeof(d_cs[0]), "cs self s=%u esc=%u xl=%u eff",
                       nw_awdl_proto_slot_at(&rt->proto, cs_now_us),
                       nw_awdl_proto_is_escalated(&rt->proto, now_ms) ? 1u : 0u,
                       rt->proto.xfer_lock_until_ms > now_ms ? 1u : 0u);
      for (size_t i = 0u; w > 0 && (size_t)w < sizeof(d_cs[0]) && i < NW_AWDL_CHANSEQ_LEN; i++) {
        uint32_t f = nw_awdl_proto_slot_freq_mhz(&rt->proto, (uint8_t)i, now_ms);
        w += snprintf(d_cs[0] + w, sizeof(d_cs[0]) - (size_t)w, " %u", f ? nw_awdl_freq_to_chan(f) : 0u);
      }
      d_cs_n = 1u;
      for (size_t pi = 0u; pi < NW_AWDL_MAX_PEERS && d_cs_n < 5u; pi++) {
        const struct nw_awdl_peer *p = &rt->proto.peers[pi];
        if (!p->in_use || !p->has_chanseq) continue;
        w = snprintf(d_cs[d_cs_n], sizeof(d_cs[0]), "cs %02x:%02x:%02x", p->mac[3], p->mac[4], p->mac[5]);
        for (size_t i = 0u; w > 0 && (size_t)w < sizeof(d_cs[0]) && i < NW_AWDL_CHANSEQ_LEN; i++)
          w += snprintf(d_cs[d_cs_n] + w, sizeof(d_cs[0]) - (size_t)w, " %u", p->chanseq[i]);
        d_cs_n++;
      }
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);

  if (country_updated) {
    lx_log(6, "awdl: country synced to %c%c (master_ch=%u)",
           live_cc[0], live_cc[1], (unsigned)nw_awdl_proto_master_channel(&rt->proto));
  }
  if (emit_diag) {
    uint32_t d_mon_ppdu = __atomic_load_n(&rt->mon_ppdu, __ATOMIC_RELAXED);
    uint32_t d_mon_mpdu = __atomic_load_n(&rt->mon_mpdu, __ATOMIC_RELAXED);
    lx_log(6, "awdl: st p=%u c=%u/%u/%u tx=%u/%u ps=%u/%u mi=%u/%u da=%u/%u mg=%u/%u/%u mo=%u/%u",
           (unsigned)peer_count,
           rt->roc_ch6, rt->roc_ch44, rt->roc_ch149,
           d_tx_cok, d_tx_cerr,
           d_tx_psf, d_rx_psf, d_tx_mif, d_rx_mif, d_tx_data, d_rx_data,
           d_mgmt_tot, d_mgmt_act, d_mgmt_apl, d_mon_ppdu, d_mon_mpdu);
    uint32_t m[40];
    for (unsigned i = 0; i < 40u; i++) m[i] = __atomic_load_n(&rt->mon_dbg[i], __ATOMIC_RELAXED);
    lx_log(6, "awdl: md1 pk=%u z=%u du=%u nm=%u ns=%u bm=%u ho=%u dr=%u pa=%u sk=%u br=%u",
           m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10]);
    lx_log(6, "awdl: md2 dv=%u a=%u d=%u o=%u rj=%u ss=%u hp=%u tp=%u c=%d",
           m[11], m[12], m[13], m[14], m[15], m[16], m[23], m[24], rxcfg_now);
    lx_log(6, "awdl: md3 mp=%x sp=%x ec=%u dc=%u pr=%u fl=%u du=%u/%u/%u e%u",
           m[20], m[21], m[22], m[25], m[26], m[27], m[17], m[18], m[19], m[29]);
    lx_log(6, "awdl: md4 ri=%u/%u raw=%u dec=%u fc=%04x", m[32], m[33], m[34], m[35], m[28]);
    lx_log(6, "awdl: rxm ps=%u mi=%u act=%u enq=%u mal=%u dup=%u ign=%u full=%u self=%u",
           d_rxm.rx_psf, d_rxm.rx_mif, d_rxm.rx_action, d_rxm.rx_enqueued,
           d_rxm.rx_malformed, d_rxm.rx_dedup_dropped, d_rxm.rx_ignored,
           d_rxm.rx_dropped_full, d_rx_self);
    if (d_rxm.last_mal_seq != 0u && d_rxm.last_mal_seq != rt->last_mal_logged_seq) {
      rt->last_mal_logged_seq = d_rxm.last_mal_seq;
      lx_log(6, "awdl: mal#%u r=%u st=%u len=%u sa=%02x:%02x:%02x:%02x:%02x:%02x off=%u t=%02x l=%u tail=%02x%02x%02x%02x%02x%02x%02x%02x",
             d_rxm.last_mal_seq, (unsigned)d_rxm.last_mal_reason, (unsigned)d_rxm.last_mal_subtype,
             (unsigned)d_rxm.last_mal_len,
             d_rxm.last_mal_sa[0], d_rxm.last_mal_sa[1], d_rxm.last_mal_sa[2],
             d_rxm.last_mal_sa[3], d_rxm.last_mal_sa[4], d_rxm.last_mal_sa[5],
             (unsigned)d_rxm.last_mal_off, (unsigned)d_rxm.last_mal_tlv_type,
             (unsigned)d_rxm.last_mal_tlv_len,
             d_rxm.last_mal_tail[0], d_rxm.last_mal_tail[1], d_rxm.last_mal_tail[2], d_rxm.last_mal_tail[3],
             d_rxm.last_mal_tail[4], d_rxm.last_mal_tail[5], d_rxm.last_mal_tail[6], d_rxm.last_mal_tail[7]);
    }
    lx_log(6, "awdl: sp aw=%u td=%u nc=%u c4=%u c1=%u our=%u rs=%u/%u ex=%u",
           d_sp_aw, d_sp_td, d_sp_nc, d_sp_c4, d_sp_c1, d_sp_our, d_rs, d_rs_sup, d_pexp);
    /* rxd self/group/other, txd unicast/group/unicast-with-peer-on-channel, completions ok/discard/noack/other
     * for unicast data (ud), unicast action (um) and group frames (g); in this window: ROC ready latency max/avg
     * (ms) and submit-to-completion latency max/avg (us); oc = offchan data TX completion events / unmatched. */
    lx_log(6, "awdl: ua rxd=%u/%u/%u txd=%u/%u/%u ud=%u/%u/%u/%u um=%u/%u/%u/%u g=%u/%u/%u/%u roc=%u/%u tl=%u/%u oc=%u/%u",
           d_ua.rxd_self, d_ua.rxd_group, d_ua.rxd_other, d_ua.txd_uc, d_ua.txd_group, d_ua.txd_uc_peer_on,
           d_ua.txc[0][0], d_ua.txc[0][1], d_ua.txc[0][2], d_ua.txc[0][3],
           d_ua.txc[1][0], d_ua.txc[1][1], d_ua.txc[1][2], d_ua.txc[1][3],
           d_ua.txc[2][0], d_ua.txc[2][1], d_ua.txc[2][2], d_ua.txc[2][3],
           d_ua.roc_lat_max_ms, d_roc_avg, d_ua.txl_max_us, d_txl_avg, m[36], m[37]);
    /* Self-addressed RX: Retry-bit frames / SA+sequence repeats / last SA prefix (a sender without our ACK
     * retransmits); unicast data TX path: offchan completion events / unmatched / sent via the offchan data command /
     * sent without the firmware service; sv = 0x100 | firmware offchan services (bit 0 OFFCHAN_TX_WMI, bit 1 DATA_TID);
     * rc = 0x10 | last AWDL ROC scan variant (bit 0 no promiscuous filter, bit 1 active scan). */
    lx_log(6, "awdl: ub sf=%u/%u/%02x:%02x:%02x oc=%u/%u/%u/%u sv=%x rc=%x",
           d_ua.rxd_self_retry, d_ua.rxd_self_dup, d_ua.rxd_self_last_sa[0], d_ua.rxd_self_last_sa[1],
           d_ua.rxd_self_last_sa[2], m[36], m[37], m[38], m[39], m[31], m[30]);
    /* RX slot alignment: frames counted, matches at our slot -2..+2, AW-in-slot quarters;
     * parent drift last/max/>8ms; sync phy_tx-target_tx delay last/max/clamped. */
    lx_log(6, "awdl: al n=%u k=%u/%u/%u/%u/%u q=%u/%u/%u/%u dr=%d/%u/%u dl=%u/%u/%u",
           d_al_n, d_al[0], d_al[1], d_al[2], d_al[3], d_al[4], d_slq[0], d_slq[1], d_slq[2], d_slq[3],
           (int)d_rs_last, d_rs_max, d_rs_o8, d_dl_last, d_dl_max, d_dl_clamp);

    for (unsigned i = 0u; i < d_cs_n; i++) lx_log(6, "awdl: %s", d_cs[i]);
  }
  if (rxcfg_reapply) {
    rt->rx_filter_mode = -1;
    lx_log(6, "awdl: rxcfg %d", rxcfg_now);
  }
  /* WCN7850 3-mode RXDMA filter:
   *   mode 0: rxmon_disable = true + stock ath12k_dp_rxdma_ring_sel_config_wcn7850 (native 4-ring REO)
   *           whenever en0 is associated and no AWDL ROC holds the radio (unless continuous monvdev).
   *           Leaving mode 1 armed between ROCs diverts en0 STA frames out of REO into
   *           rxdma_err_dst_ring, capping en0 at ~5 Mbps and stalling AirPlay.
   *   mode 1: FP data + FP/MD/MO ACTION & ACTION_NOACK only (active home-ch or idle-discovery ROC)
   *   mode 2: mode 1 + MO unassociated data frames, only while peers exist AND a ROC holds the radio on
   *           an AWDL channel other than en0's (or in awdl-only mode). */
  /* 未关联 Wi-Fi 且未处于扫描/连接/抢占窗口时自动启用独立 AWDL（solo mon_vdev + ROC），
   * 使点对点隔空投送开箱即用；一旦 STA 发起扫描或关联则立即抢占让路，绝不阻塞 en0 重连。 */
  bool sta_busy_unassoc = !coex.connected &&
      (coex.scanning || coex.authenticating || now_ms < scan_hold_until_ms);
  bool sta_busy_any = coex.scanning || coex.authenticating || now_ms < scan_hold_until_ms;
  bool awdl_only = (proto_enabled || (rxcfg_now & NW_AWDL_RXCFG_AWDL_ONLY) != 0) &&
                   coex.radio_enabled && !coex.sleeping && !coex.connected && !sta_busy_unassoc;
  const struct nw_awdl_hw_dp_ops *dp_ops = READ_ONCE(g_awdl_dp_ops);
  void *dp_ctx = READ_ONCE(g_awdl_dp_ctx);
  uint32_t dp_mode = __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED);
  bool hwdp_coex_active = false;
  bool in_coex_breath = false;
  bool cross_5g_coex = false;
  if (dp_mode == 4u && coex.connected) {
    uint32_t est_dp_freq = (rt->hwdp_active && rt->hwdp_freq_mhz >= 5180u) ? rt->hwdp_freq_mhz
                         : ((slot_freq >= 5180u) ? slot_freq : 5745u);
    cross_5g_coex = awdl_is_cross_5g_freq(coex.home_freq_mhz, est_dp_freq);
    uint64_t hold_ms = cross_5g_coex ? NW_AWDL_HWDP_CROSS5G_HOLD_MS : NW_AWDL_HWDP_COEX_HOLD_MS;
    lx_shared_spin_lock(&g_awdl_lock);
    if (cross_5g_coex && rt->hwdp_active && rt->hwdp_coex_on_since_ms != 0u &&
        now_ms >= rt->hwdp_coex_on_since_ms &&
        (now_ms - rt->hwdp_coex_on_since_ms) >= NW_AWDL_HWDP_CROSS5G_BURST_MS) {
      rt->hwdp_coex_breath_until_ms = now_ms + NW_AWDL_HWDP_CROSS5G_BREATH_MS;
      if (drained_rx > 0u || rt->tx_count > 0u || rt->proto.xfer_lock_until_ms > now_ms) {
        uint64_t resume_hold = rt->hwdp_coex_breath_until_ms + NW_AWDL_HWDP_CROSS5G_HOLD_MS;
        if (rt->hwdp_coex_hold_until_ms < resume_hold)
          rt->hwdp_coex_hold_until_ms = resume_hold;
      }
    }
    in_coex_breath = (now_ms < rt->hwdp_coex_breath_until_ms);
    if (!in_coex_breath && rt->proto.xfer_lock_until_ms > now_ms) {
      if (rt->hwdp_coex_hold_until_ms < now_ms + hold_ms)
        rt->hwdp_coex_hold_until_ms = now_ms + hold_ms;
    }
    hwdp_coex_active = !in_coex_breath && (now_ms < rt->hwdp_coex_hold_until_ms);
    lx_shared_spin_unlock(&g_awdl_lock);
  }
  /* STA+AWDL coexistence mode (dp_mode=4): bring up the hardware datapath on demand
   * during active unicast sessions and tear it down after idle timeout; on distinct 5 GHz
   * channels, pause for a 350 ms beacon-breath every 2.2 s so en0 does not drop AP beacons. */
  bool hwdp_coex_ok = (dp_mode == 4u) && proto_enabled &&
                      coex.radio_enabled && !coex.sleeping && coex.connected &&
                      !sta_busy_any && hwdp_coex_active;
  bool hwdp_want = (dp_ops != NULL) && (dp_mode >= 1u) && (awdl_only || hwdp_coex_ok);

  if (hwdp_want) {
    /* 激活 VHT80 协议通告（TLV 0x11 + Opclass 128）并在活跃传输期间锁驻 5 GHz，关闭慢速 mon_vdev 与 P2P ROC。 */
    if (rt->mon_vdev_up || rt->mon_vdev_created) {
      nw_awdl_hw_rx_filter_fn fn = READ_ONCE(g_awdl_rx_filter_fn);
      void *ctx = READ_ONCE(g_awdl_rx_filter_ctx);
      if (fn) (void)fn(ctx, 16);
      rt->mon_vdev_up = false;
      rt->mon_vdev_created = false;
    }
    if (roc && roc->state != NW_ROC_IDLE) {
      nw_awdl_bridge_preempt_roc(NW_ROC_END_CANCELLED);
    }

    uint32_t dp_freq = (slot_freq != 0u) ? slot_freq : 5745u;
    /* 硬件高速数据面（HWDP）下禁止因 slot 8 (2437 MHz) 跨频段拆毁重建 5 GHz VHT80 vdev 与全部 peer：
     * 只要当前已驻留 5 GHz、en0 在 5 GHz、本国支持 5 GHz 主社交信道或有 5 GHz 邻居，始终锁驻 5 GHz，
     * 彻底消除跨频撕毁与 coex2g 误报压制 BLE 扫描。 */
    if (dp_freq < 4000u) {
      bool keep_5g = (rt->hwdp_freq_mhz >= 5180u) || (coex.home_freq_mhz >= 5180u);
      lx_shared_spin_lock(&g_awdl_lock);
      uint8_t mch = nw_awdl_proto_master_channel(&rt->proto);
      if (mch >= 36u || rt->proto.xfer_lock_until_ms > now_ms || escalated || has_tx_data) {
        keep_5g = true;
      } else {
        for (size_t i = 0u; !keep_5g && i < NW_AWDL_MAX_PEERS; i++) {
          if (rt->proto.peers[i].in_use && rt->proto.peers[i].last_freq_mhz >= 5180u) {
            keep_5g = true;
          }
        }
      }
      lx_shared_spin_unlock(&g_awdl_lock);
      if (keep_5g) {
        uint32_t mfreq = mch ? nw_awdl_chan_to_freq(mch) : 0u;
        dp_freq = (mfreq >= 5180u) ? mfreq : ((rt->hwdp_freq_mhz >= 5180u) ? rt->hwdp_freq_mhz : 5745u);
      }
    }
    uint8_t dp_bw = (dp_freq >= 5180u) ? 80u : 20u;
    /* 仅在活跃批量传输锁定期内对切频施加防抖，握手期允许即时切回 5745 社交槽响应 SYN/SYN-ACK。 */
    if (rt->hwdp_active && rt->hwdp_freq_mhz != 0u && dp_freq != rt->hwdp_freq_mhz &&
        rt->proto.xfer_lock_until_ms > now_ms &&
        now_ms >= rt->hwdp_last_switch_ms && (now_ms - rt->hwdp_last_switch_ms) < 500ULL) {
      dp_freq = rt->hwdp_freq_mhz;
      dp_bw = rt->hwdp_bw_mhz;
    }
    uint8_t self_mac[6];
    struct {
      uint8_t mac[6];
      bool is_vht80;
      uint8_t nss;
    } sync_peers[NW_AWDL_MAX_PEERS];
    uint32_t sync_peer_n = 0u;

    lx_shared_spin_lock(&g_awdl_lock);
    if (!rt->hwdp_vht80) {
      nw_awdl_proto_set_vht80(&rt->proto, true, true);
      rt->hwdp_vht80 = true;
    }
    /* BA-Gate + 盲区 4.5s 呼吸同步（实测 WCN7850 在与 en0 同主信道如 5765 共存时，
     * 固件会过滤 AWDL BSSID 的 Action 帧，必须先在 5745 社交信道完成 TCP 握手与双向 ADDBA 聚合，
     * 再进入 xfer_lock 切去对端数据信道满速传输；若在同频盲区连续驻留超 4.5s 且未收到 MIF，
     * 暂停 250ms 回 5745 刷新时钟与 BA，彻底防止无 A-MPDU 降速与时钟失步）。 */
    bool any_ba_ready = false;
    for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
      if (rt->hwdp_peers[i].used &&
          (rt->hwdp_peers[i].ba_tx_ok || rt->hwdp_peers[i].ba_rx_ok ||
           (rt->hwdp_peers[i].ba_tx_sent &&
            now_ms >= rt->hwdp_peers[i].ba_tx_first_ms &&
            (now_ms - rt->hwdp_peers[i].ba_tx_first_ms) >= 400ULL))) {
        any_ba_ready = true;
        break;
      }
    }
    bool in_blind_chan = (coex.connected && coex.home_freq_mhz >= 5180u &&
                          rt->hwdp_active && rt->hwdp_freq_mhz == coex.home_freq_mhz);
    bool xfer_locked_now = (rt->proto.xfer_lock_until_ms > now_ms);
    if (xfer_locked_now && in_blind_chan && rt->hwdp_xfer_start_ms > 0u &&
        now_ms >= rt->hwdp_xfer_start_ms && (now_ms - rt->hwdp_xfer_start_ms) >= 4500ULL &&
        (now_ms >= rt->last_mgmt_rx_ms && (now_ms - rt->last_mgmt_rx_ms) >= 3500ULL)) {
      rt->proto.xfer_lock_until_ms = 0u;
      rt->hwdp_xfer_start_ms = 0u;
      rt->hwdp_xfer_pause_until_ms = now_ms + 250ULL;
      xfer_locked_now = false;
    }
    if (now_ms >= rt->hwdp_xfer_pause_until_ms) {
      bool want_enter = (drained_rx >= 4u || rt->tx_count >= 4u) && any_ba_ready;
      bool want_renew = xfer_locked_now && (drained_rx > 0u || rt->tx_count > 0u);
      if (want_enter || want_renew) {
        if (!xfer_locked_now) rt->hwdp_xfer_start_ms = now_ms;
        rt->proto.xfer_lock_until_ms = now_ms + 2500ULL;
        if (dp_mode == 4u && coex.connected) {
          rt->hwdp_coex_hold_until_ms = now_ms + awdl_hwdp_coex_hold_ms_locked(rt);
        }
      }
    }
    memcpy(self_mac, rt->proto.self_mac, 6u);
    for (size_t i = 0u; i < NW_AWDL_MAX_PEERS; i++) {
      const struct nw_awdl_peer *p = &rt->proto.peers[i];
      if (!p->in_use) continue;
      memcpy(sync_peers[sync_peer_n].mac, p->mac, 6u);
      sync_peers[sync_peer_n].is_vht80 = (!p->has_ht_caps || p->has_vht_caps);
      sync_peers[sync_peer_n].nss = (p->max_nss >= 1u) ? p->max_nss : 2u;
      sync_peer_n++;
    }
    lx_shared_spin_unlock(&g_awdl_lock);

    if (rt->hwdp_active && (rt->hwdp_freq_mhz < 4000u) != (dp_freq < 4000u)) {
      lx_shared_spin_lock(&g_awdl_lock);
      memset(rt->hwdp_peers, 0, sizeof(rt->hwdp_peers));
      lx_shared_spin_unlock(&g_awdl_lock);
    }

    int dp_rc = dp_ops->sync_vdev ? dp_ops->sync_vdev(dp_ctx, self_mac, dp_freq, dp_bw) : -EOPNOTSUPP;
    if (dp_rc == 0) {
      if (!rt->hwdp_active || rt->hwdp_freq_mhz != dp_freq) {
        rt->hwdp_last_switch_ms = now_ms;
      }
      lx_shared_spin_lock(&g_awdl_lock);
      if (!rt->hwdp_active) {
        rt->hwdp_coex_on_since_ms = now_ms;
      }
      rt->hwdp_active = true;
      rt->hwdp_freq_mhz = dp_freq;
      rt->hwdp_bw_mhz = dp_bw;
      lx_shared_spin_unlock(&g_awdl_lock);
      {
        bool lock5 = false;
        lx_shared_spin_lock(&g_awdl_lock);
        if (dp_freq >= 5180u) {
          lock5 = rt->proto.xfer_lock_until_ms > now_ms || escalated || has_tx_data;
          for (size_t i = 0u; !lock5 && i < NW_AWDL_MAX_PEERS; i++) {
            if (rt->proto.peers[i].in_use && rt->proto.peers[i].last_freq_mhz >= 5180u) lock5 = true;
          }
        }
        rt->proto.hwdp_5g_lock = lock5;
        lx_shared_spin_unlock(&g_awdl_lock);
      }
      __atomic_store_n(&g_awdl_dp_stats.vdev_active, 1u, __ATOMIC_RELAXED);
      __atomic_store_n(&g_awdl_dp_stats.vdev_freq_mhz, dp_freq, __ATOMIC_RELAXED);
      __atomic_store_n(&g_awdl_dp_stats.vdev_bw_mhz, dp_bw, __ATOMIC_RELAXED);

      /* 数据流走 4-Ring 硬件 REO；独立 AWDL 下开启 mode 2 以同时捕获未关联组播 mDNS 发现帧
       *（DA=33:33:00:00:00:fb 在 STA vdev 下属 MO Data，mode 1 会将其丢弃导致 Finder 搜不到设备）；
       * dp_mode=3/4 或 STA 共存时设为 mode 0 纯 REO 以免影响 en0。 */
      int want_rx_mode = (dp_mode >= 3u || coex.connected) ? 0 : 2;
      awdl_hw_set_rx_filter(rt, want_rx_mode);

      /* 若固件因短暂错频/重试超限发出 WMI_PEER_STA_KICKOUT_EVENTID，立即删旧重建该 TDLS peer 避免永久黑洞。 */
      for (uint32_t i = 0u; i < NW_AWDL_HWDP_MAX_PEERS; i++) {
        uint8_t kmac[6];
        bool do_reset = false;
        lx_shared_spin_lock(&g_awdl_lock);
        if (rt->hwdp_peers[i].used && rt->hwdp_peers[i].kickout_pending) {
          memcpy(kmac, rt->hwdp_peers[i].mac, 6u);
          memset(&rt->hwdp_peers[i], 0, sizeof(rt->hwdp_peers[i]));
          do_reset = true;
        }
        lx_shared_spin_unlock(&g_awdl_lock);
        if (do_reset) {
          if (dp_ops->reset_peer) (void)dp_ops->reset_peer(dp_ctx, kmac);
          lx_log(5, "awdl: hwdp peer %02x:%02x:%02x:%02x:%02x:%02x kickout -> reset & re-assoc",
                 kmac[0], kmac[1], kmac[2], kmac[3], kmac[4], kmac[5]);
        }
      }

      for (uint32_t i = 0u; i < sync_peer_n; i++) {
        (void)awdl_hwdp_ensure_peer(rt, dp_ops, dp_ctx, sync_peers[i].mac,
                                    sync_peers[i].is_vht80, sync_peers[i].nss);
      }
      awdl_hwdp_drain_ba_events(rt, dp_ops, dp_ctx);
      /* When HWDP is locked on 5 GHz, do not report 2.4 GHz ch6 BT coex from idle_chanseq,
       * so Bluetooth host BLE scanning for AirDrop discovery stays unthrottled. */
      awdl_notify_bt_coex((coex.radio_enabled && !coex.sleeping && dp_freq < 4000u) ? ch6_active : 0);
      if (state_cb) state_cb(&snap);

      /* 发送调度内的 PSF / MIF 与待发 raw Action 帧。 */
      uint64_t tx_now_us = lx_now_ns() / 1000ULL;
      if (send_psf && dp_ops->tx_mgmt) {
        size_t alen = 0u;
        lx_shared_spin_lock(&g_awdl_lock);
        int brc = nw_awdl_proto_build_psf(&rt->proto, tx_now_us, rt->action_scratch,
                                          sizeof(rt->action_scratch), &alen);
        lx_shared_spin_unlock(&g_awdl_lock);
        if (brc == 0 && alen > 0u) {
          (void)dp_ops->tx_mgmt(dp_ctx, rt->action_scratch, alen, 1);
        }
      }
      if (send_mif && dp_ops->tx_mgmt) {
        size_t alen = 0u;
        lx_shared_spin_lock(&g_awdl_lock);
        int brc = nw_awdl_proto_build_mif(&rt->proto, tx_now_us, rt->action_scratch,
                                          sizeof(rt->action_scratch), &alen);
        lx_shared_spin_unlock(&g_awdl_lock);
        if (brc == 0 && alen > 0u &&
            dp_ops->tx_mgmt(dp_ctx, rt->action_scratch, alen, 1) == 0) {
          lx_shared_spin_lock(&g_awdl_lock);
          rt->last_mif_slot = nw_awdl_proto_slot_at(&rt->proto, tx_now_us);
          lx_shared_spin_unlock(&g_awdl_lock);
        }
      }
      for (unsigned n = 0u; n < NW_AWDL_ACTION_TX_RING_SLOTS; n++) {
        size_t alen = 0u;
        int wrc = -ENOENT;
        lx_shared_spin_lock(&g_awdl_lock);
        if (rt->af_tx_count > 0u) {
          struct nw_awdl_action_tx_slot *slot = &rt->af_tx_slots[rt->af_tx_head];
          wrc = nw_awdl_wrap_raw_action_frame(slot->dst_mac, rt->proto.self_mac,
                                              nw_awdl_default_bssid,
                                              rt->proto.action_seq++ & 0x0fffu,
                                              slot->body, slot->len,
                                              rt->action_scratch,
                                              sizeof(rt->action_scratch), &alen);
          rt->af_tx_head = (rt->af_tx_head + 1u) % NW_AWDL_ACTION_TX_RING_SLOTS;
          rt->af_tx_count--;
        }
        lx_shared_spin_unlock(&g_awdl_lock);
        if (wrc == -ENOENT) break;
        if (wrc == 0 && alen > 0u && dp_ops->tx_mgmt) {
          (void)dp_ops->tx_mgmt(dp_ctx, rt->action_scratch, alen, 1);
        }
      }

      /* 批量排空 TX 队列直入 3-Ring 硬件 TCL：
       * 无论空闲期还是批量传输期，单播发送均遵守 awdl_tx_slot_ready_locked() 对齐对端当前所在信道，
       * 防止在对端短暂切离当前信道的 16ms 槽位向空信道盲发导致大量 compl_fail 并触发固件 STA kickout。 */
      bool tx_more = false;
      bool in_xfer_lock = false;
      uint32_t hwdp_uc_tx_n = 0u;
      lx_shared_spin_lock(&g_awdl_lock);
      in_xfer_lock = (rt->proto.xfer_lock_until_ms > now_ms);
      lx_shared_spin_unlock(&g_awdl_lock);
      /* vdev 已物理驻留 5 GHz 时不再要求我方当前槽非 0：只要对端在该信道（awdl_tx_slot_ready_locked）就发。 */
      if (slot_freq != 0u || in_xfer_lock || dp_freq >= 5180u) {
        for (unsigned n = 0u; n < 512u; n++) {
          size_t dlen = 0u;
          int erc = -ENOENT;
          bool is_uc = false;
          uint8_t da[6] = {0};
          uint64_t step_us = lx_now_ns() / 1000ULL;

          lx_shared_spin_lock(&g_awdl_lock);
          uint32_t pick = rt->tx_count;
          uint32_t scan_lim = rt->tx_count < 64u ? rt->tx_count : 64u;
          for (uint32_t i = 0u; i < scan_lim; i++) {
            uint32_t idx = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
            if (awdl_tx_slot_ready_locked(rt, &rt->tx_slots[idx], dp_freq, step_us)) {
              pick = i;
              break;
            }
          }
          if (pick < rt->tx_count) {
            uint32_t pidx = (rt->tx_head + pick) % NW_AWDL_TX_RING_SLOTS;
            struct nw_awdl_eth_slot *slot = &rt->tx_slots[pidx];
            memcpy(da, slot->frame, 6u);
            is_uc = (da[0] & 0x01u) == 0u;
            if (is_uc) {
              erc = nw_awdl_data_encap_qos(&rt->proto, slot->frame, slot->len, 0u,
                                           rt->dot11_scratch, sizeof(rt->dot11_scratch), &dlen);
            } else {
              erc = nw_awdl_data_encap(&rt->proto, slot->frame, slot->len,
                                       rt->dot11_scratch, sizeof(rt->dot11_scratch), &dlen);
            }
            awdl_tx_remove_at_locked(rt, pick);
          }
          lx_shared_spin_unlock(&g_awdl_lock);

          if (erc == -ENOENT) break;
          if (erc != 0 || dlen == 0u) continue;

          if (is_uc) {
            if (!dp_ops->tx_data) continue;
            (void)awdl_hwdp_ensure_peer(rt, dp_ops, dp_ctx, da, dp_bw >= 80u, 2u);
            lx_shared_spin_lock(&g_awdl_lock);
            int pidx = awdl_hwdp_find_peer(rt, da);
            uint8_t sent = pidx < 0 ? 0u : rt->hwdp_peers[pidx].ba_tx_sent;
            bool on_action_ok_chan = !(coex.connected && coex.home_freq_mhz >= 5180u &&
                                       dp_freq == coex.home_freq_mhz);
            uint64_t ba_now_ms = step_us / 1000ULL;
            struct nw_awdl_hwdp_peer *peer = pidx < 0 ? NULL : &rt->hwdp_peers[pidx];
            uint32_t ba_backoff_ms = (peer && peer->ba_attempts < 3u) ? 300u
                                   : ((peer && peer->ba_attempts < 6u) ? 1500u : 4000u);
            bool need_ba_req = peer && !peer->kickout_pending && dp_ops->tx_mgmt &&
                               !peer->ba_tx_ok &&
                               (!peer->ba_attempts || (on_action_ok_chan && ba_now_ms >= peer->ba_attempt_ms &&
                                ba_now_ms - peer->ba_attempt_ms >= ba_backoff_ms));
            uint16_t mgmt_seq = 0u;
            uint8_t token = 0u;
            if (need_ba_req) {
              if (peer->ba_attempts < 250u) peer->ba_attempts++;
              peer->ba_attempt_ms = ba_now_ms;
              mgmt_seq = rt->proto.action_seq++ & 0xfffu;
              if (++rt->ba_next_token == 0u) rt->ba_next_token++;
              token = rt->ba_next_token;
              peer->ba_tx_token = token;
              peer->ba_tx_last_ms = ba_now_ms;
            }
            lx_shared_spin_unlock(&g_awdl_lock);
            if (need_ba_req) {
              uint8_t req[33];
              size_t rlen = awdl_build_addba_action(req, da, self_mac, nw_awdl_default_bssid,
                                                    0u, token, 0u, 0u, 64u, 0u, mgmt_seq);
              if (dp_ops->tx_mgmt(dp_ctx, req, rlen, 0) == 0) {
                lx_shared_spin_lock(&g_awdl_lock);
                if (pidx == awdl_hwdp_find_peer(rt, da) && !rt->hwdp_peers[pidx].kickout_pending &&
                    rt->hwdp_peers[pidx].ba_tx_sent == sent) {
                  if (!sent)
                    rt->hwdp_peers[pidx].ba_tx_first_ms = ba_now_ms;
                  rt->hwdp_peers[pidx].ba_tx_sent = sent < 250u ? (uint8_t)(sent + 1u) : 1u;
                  rt->hwdp_peers[pidx].ba_tx_last_ms = ba_now_ms;
                  rt->hwdp_peers[pidx].ba_tx_token = token;
                }
                lx_shared_spin_unlock(&g_awdl_lock);
                __atomic_add_fetch(&g_awdl_dp_stats.ba_req_tx, 1u, __ATOMIC_RELAXED);
              }
            }
            int txrc = dp_ops->tx_data(dp_ctx, rt->dot11_scratch, dlen, 0u, (dp_mode == 2u) ? 1 : 0);
            if (txrc == 0) {
              hwdp_uc_tx_n++;
              __atomic_add_fetch(&g_awdl_dp_stats.tcl_tx_ok, 1ULL, __ATOMIC_RELAXED);
              lx_shared_spin_lock(&g_awdl_lock);
              rt->ua.txd_uc++;
              lx_shared_spin_unlock(&g_awdl_lock);
            } else {
              __atomic_add_fetch(&g_awdl_dp_stats.tcl_tx_err, 1ULL, __ATOMIC_RELAXED);
            }
          } else {
            /* 组播/广播数据帧（mDNS 33:33:00:00:00:fb、IPv6 ND6）不经 TCL AST 查找，
             * 直接走 WMI mgmt_tx 原样发出 ToDS=0/FromDS=0 802.11 帧，确保双端 AirDrop 发现 100% 互通。 */
            if (!dp_ops->tx_mgmt) continue;
            int txrc = dp_ops->tx_mgmt(dp_ctx, rt->dot11_scratch, dlen, 1);
            if (txrc == 0) {
              lx_shared_spin_lock(&g_awdl_lock);
              rt->ua.txd_group++;
              lx_shared_spin_unlock(&g_awdl_lock);
            }
          }
        }
        uint64_t rearm_us = lx_now_ns() / 1000ULL;
        uint64_t rearm_ms = rearm_us / 1000ULL;
        lx_shared_spin_lock(&g_awdl_lock);
        if (hwdp_uc_tx_n > 0u) {
          if (rt->proto.xfer_lock_until_ms > rearm_ms && rearm_ms >= rt->hwdp_xfer_pause_until_ms) {
            rt->proto.xfer_lock_until_ms = rearm_ms + 2500ULL;
          }
          if (dp_mode == 4u && coex.connected) {
            rt->hwdp_coex_hold_until_ms = rearm_ms + awdl_hwdp_coex_hold_ms_locked(rt);
          }
        }
        uint32_t rem_scan = rt->tx_count < 64u ? rt->tx_count : 64u;
        for (uint32_t i = 0u; i < rem_scan; i++) {
          uint32_t idx = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
          if (awdl_tx_slot_ready_locked(rt, &rt->tx_slots[idx], dp_freq, rearm_us)) {
            tx_more = true;
            break;
          }
        }
        if (tx_more) rt->tx_kick = true;
        lx_shared_spin_unlock(&g_awdl_lock);
      }
      return;
    } else {
      lx_log(4, "awdl: hwdp sync_vdev freq=%u failed rc=%d, fallback roc", dp_freq, dp_rc);
    }
  }

  if (rt->hwdp_active || rt->proto.hwdp_5g_lock) {
    lx_shared_spin_lock(&g_awdl_lock);
    rt->proto.hwdp_5g_lock = false;
    lx_shared_spin_unlock(&g_awdl_lock);
  }
  if (rt->hwdp_active) {
    if (dp_ops && dp_ops->teardown) dp_ops->teardown(dp_ctx);
    lx_shared_spin_lock(&g_awdl_lock);
    rt->hwdp_active = false;
    rt->hwdp_coex_on_since_ms = 0u;
    rt->hwdp_freq_mhz = 0u;
    rt->hwdp_bw_mhz = 0u;
    memset(rt->hwdp_peers, 0, sizeof(rt->hwdp_peers));
    lx_shared_spin_unlock(&g_awdl_lock);
    __atomic_store_n(&g_awdl_dp_stats.vdev_active, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&g_awdl_dp_stats.peers, 0u, __ATOMIC_RELAXED);
    rt->rx_filter_mode = -1;
  }
  if (rt->hwdp_vht80) {
    lx_shared_spin_lock(&g_awdl_lock);
    nw_awdl_proto_set_vht80(&rt->proto, false, false);
    rt->hwdp_vht80 = false;
    lx_shared_spin_unlock(&g_awdl_lock);
  }
  bool roc_ready = rt->hw_roc_active && rt->hw_roc_ready && rt->hw_roc_freq_mhz != 0u;
  bool on_awdl_channel = roc_ready && (awdl_only || rt->hw_roc_freq_mhz != rt->last_home_freq_mhz);
  bool monvdev_cont = rt->p2p_started && coex.connected && (rxcfg_now & NW_AWDL_RXCFG_MONVDEV) != 0;
  bool want_data_rx = peer_count > 0u || escalated;
  int want_rx_mode = awdl_only ? (want_data_rx ? 2 : 1)
                   : roc_ready ? ((want_data_rx && on_awdl_channel) ? 2 : 1)
                   : (monvdev_cont ? 1 : 0);
  if (rt->p2p_started) {
    awdl_hw_set_rx_filter(rt, want_rx_mode);
  }
  /* Monitor vdev for foreign-BSSID MPDU DMA, only while en0 is associated:
   *   bit 2 (continuous): up on the home channel, re-checked every 5 s. While it is up en0 stops receiving its
   *          own traffic (cd88s..cd88y), so it is a diagnostic.
   *   bit 13 (duty-cycled): created once, started while a ROC holds the radio on an AWDL channel other than
   *          en0's (en0 receives nothing then anyway) and stopped as soon as the ROC ends.
   *   AWDL-only: up while awdl_only holds, on en0's channel context if there is one, otherwise on channel 149.
   * Modes passed to the RX filter callback: 16 delete, 17 continuous up, 18 create, 19 start, 20 stop,
   * NW_AWDL_MON_VDEV_SOLO | freq: continuous up, on freq when there is no channel context. */
  {
    nw_awdl_hw_rx_filter_fn fn = READ_ONCE(g_awdl_rx_filter_fn);
    void *ctx = READ_ONCE(g_awdl_rx_filter_ctx);
    bool solo = rt->p2p_started && awdl_only;
    bool cont = solo || (rt->p2p_started && coex.connected && (rxcfg_now & NW_AWDL_RXCFG_MONVDEV) != 0);
    bool duty = !cont && rt->p2p_started && coex.connected && (rxcfg_now & NW_AWDL_RXCFG_MON_DUTY) != 0;
    int rc = 0;
    if (cont) {
      if (!rt->mon_vdev_up || now_ms - rt->mon_vdev_check_ms >= NW_AWDL_MON_VDEV_RECHECK_MS) {
        rc = fn ? fn(ctx, solo ? (int)(NW_AWDL_MON_VDEV_SOLO | NW_AWDL_ONLY_MON_FREQ_MHZ) : 17) : -EOPNOTSUPP;
        if (!rt->mon_vdev_up || rc != 0) lx_log(6, "awdl: monvdev %s rc %d", solo ? "awdl-only" : "1", rc);
        if (!rt->mon_vdev_up && rc == 0) rt->rx_filter_mode = -1;
        rt->mon_vdev_up = rc == 0;
        rt->mon_vdev_created = rc == 0;
        rt->mon_vdev_check_ms = now_ms;
      }
    } else if (duty) {
      if (!rt->mon_vdev_created) {
        rc = fn ? fn(ctx, 18) : -EOPNOTSUPP;
        lx_log(6, "awdl: monvdev duty create rc %d", rc);
        rt->mon_vdev_created = rc == 0;
        if (rc == 0) rt->rx_filter_mode = -1;
      }
      if (rt->mon_vdev_created && on_awdl_channel && !rt->mon_vdev_up) {
        rc = fn ? fn(ctx, 19) : -EOPNOTSUPP;
        rt->mon_vdev_up = rc == 0;
        nw_awdl_mon_dbg(rc == 0 ? 17u : 18u, 1u);
        if (rc != 0) nw_awdl_mon_dbg(29u, (uint32_t)-rc);
      } else if (rt->mon_vdev_up && !on_awdl_channel) {
        if (fn) (void)fn(ctx, 20);
        rt->mon_vdev_up = false;
        nw_awdl_mon_dbg(19u, 1u);
      }
    } else if (rt->mon_vdev_up || rt->mon_vdev_created) {
      if (fn) (void)fn(ctx, 16);
      lx_log(6, "awdl: monvdev 0");
      rt->mon_vdev_up = false;
      rt->mon_vdev_created = false;
    }
  }
  /* dp_mode=4 且 en0 在 5 GHz 时，仅在真实处于 2.4 GHz ROC 驻留时上报 BT 共存，避免空闲退让期无谓压制 BLE 发现。 */
  int bt_coex_flag = ch6_active;
  if (dp_mode == 4u && coex.connected && coex.home_freq_mhz >= 5180u) {
    bt_coex_flag = (rt->hw_roc_active && rt->hw_roc_freq_mhz > 0u && rt->hw_roc_freq_mhz < 4000u) ? 1 : 0;
  }
  awdl_notify_bt_coex((coex.radio_enabled && !coex.sleeping) ? bt_coex_flag : 0);
  if (state_cb) {
    state_cb(&snap);
  }

  /* 5. Schedule hardware ROC on active AW slots (always using ROC + offchan=true
   *    for P2P_DEVICE even when slot_freq == coex.home_freq_mhz, because mac80211
   *    always forces need_offchan=true for NL80211_IFTYPE_P2P_DEVICE and ath12k
   *    stamps WMI chanfreq from ar->scan.roc_freq). */
  if (in_coex_breath) {
    if (roc && roc->state != NW_ROC_IDLE) {
      nw_awdl_bridge_preempt_roc(NW_ROC_END_CANCELLED);
    }
    return;
  }
  if (!nw_p2p_sta_coex_allows_roc(&coex)) {
    if (roc && roc->state != NW_ROC_IDLE) {
      nw_awdl_bridge_preempt_roc(NW_ROC_END_PREEMPT_SCAN);
    }
    return;
  }
  /* en0 first: hold every AWDL ROC while the radio is on but the STA is not associated (dropped, scanning,
   * joining). A ROC owns the firmware scan engine, so airportd's reconnect scans fail with EBUSY before the
   * coex guard ever sees them as scanning; with AWDL hopping in step with its peers the STA never rejoined
   * (cd88t-cd88v). AWDL hops again once en0 is back up. */
  if (!coex.connected && !awdl_only) {
    if (!rt->sta_hold) {
      rt->sta_hold = true;
      lx_log(6, "awdl: roc held, en0 not associated");
    }
    if (roc && roc->state != NW_ROC_IDLE) {
      nw_awdl_bridge_preempt_roc(NW_ROC_END_PREEMPT_ROAM);
    }
    return;
  }
  if (rt->sta_hold) {
    rt->sta_hold = false;
    lx_log(6, awdl_only ? "awdl: roc resumed, awdl-only mode" : "awdl: roc resumed, en0 associated");
  }

  /* Pre-launch off-channel ROC ahead of an upcoming AWDL slot by measured switch latency
   * (roc_lat_ema_ms, e.g. ~37 ms on WCN7850 DFS->ch149) so WMI_SCAN_EVENT_FOREIGN_CHAN lands
   * at slot start (covering quarters 0..3 instead of arriving at +40 ms and cancelling late). */
  uint32_t pre_lead_ms = awdl_prelaunch_lead_ms(rt);
  bool pre_launch = (slot_freq == 0u && next_slot_freq != 0u && af_head_freq == 0u &&
                     coex.connected && coex.home_freq_mhz != 0u &&
                     next_slot_freq != coex.home_freq_mhz &&
                     pre_lead_ms > 0u && slot_rem_ms <= pre_lead_ms);
  uint32_t eff_slot_freq = pre_launch ? next_slot_freq : slot_freq;
  uint32_t eff_next_freq = pre_launch ? next2_slot_freq : next_slot_freq;
  uint8_t eff_cur_slot = pre_launch ? (uint8_t)((cur_slot + 1u) % NW_AWDL_CHANSEQ_LEN) : cur_slot;
  uint32_t eff_slot_rem = pre_launch ? (uint32_t)(NW_AWDL_SLOT_US / 1000u) : slot_rem_ms;
  uint32_t eff_slot_dwell = pre_launch ? eff_slot_rem : slot_dwell_ms;

  uint32_t target_freq = eff_slot_freq;
  uint8_t max_coalesce_slots = 1u;
  if (eff_slot_freq != 0u) {
    if (!coex.connected || (coex.home_freq_mhz != 0u && eff_slot_freq == coex.home_freq_mhz)) {
      max_coalesce_slots = 8u;
    } else if ((escalated || has_tx_data) &&
               !coex.high_throughput && !coex.bulk_throughput) {
      max_coalesce_slots = 2u;
    }
  }
  uint64_t dwell_ref_ms = pre_launch ? (now_ms + (uint64_t)slot_rem_ms + 1u) : now_ms;
  uint32_t multi_dwell_ms = (eff_slot_freq != 0u)
                          ? nw_awdl_proto_multi_slot_dwell_ms(&rt->proto, dwell_ref_ms, max_coalesce_slots)
                          : eff_slot_dwell;
  uint32_t target_dwell = (max_coalesce_slots > 1u && multi_dwell_ms > eff_slot_rem)
                        ? multi_dwell_ms
                        : eff_slot_dwell;
  if (target_freq == 0u && af_head_freq != 0u) {
    target_freq = af_head_freq;
    target_dwell = NW_AWDL_MIN_ROC_DWELL;
  }

  if (target_freq != 0u) {
    if (!rt->p2p_started) {
      (void)awdl_hw_ensure_p2p_device(rt);
      if (rt->p2p_started) awdl_hw_set_rx_filter(rt, want_rx_mode);
    }

    bool can_tx_now = false;
    if (rt->p2p_started && roc && rt->p2p_vdev_id != NW_P2P_VDEV_INVALID) {
      if ((roc->state == NW_ROC_ON_CHANNEL || roc->state == NW_ROC_STARTING) &&
          roc->target_freq_mhz != target_freq) {
        nw_awdl_bridge_preempt_roc(NW_ROC_END_CANCELLED);
      }
      if (roc->state == NW_ROC_IDLE) {
        uint64_t req_now_ms = lx_now_ms();
        bool has_pending_tx = (af_head_freq != 0u || has_tx_data);
        bool discovery_boost = (rt->discovery_boost_until_ms > req_now_ms) ||
                               (rt->active_peer_boost_until_ms > req_now_ms);
        uint32_t min_gap = awdl_offchan_roc_gap_ms(&coex, target_freq, escalated,
                                                   peer_count, has_pending_tx,
                                                   has_tx_data, discovery_boost);
        bool sta_busy = coex.sta_active || coex.high_throughput || coex.bulk_throughput;
        bool idle_discovery = (peer_count == 0u && !escalated && !has_pending_tx &&
                               coex.connected && coex.home_freq_mhz != 0u &&
                               target_freq != coex.home_freq_mhz);
        bool offchan_sta = coex.connected && coex.home_freq_mhz != 0u && target_freq != coex.home_freq_mhz;
        bool sta_protect = offchan_sta && sta_busy && !has_tx_data && peer_count > 0u;
        bool skip_redundant_slot0 = sta_protect && eff_slot_freq == target_freq && eff_cur_slot == 0u &&
                                    idle_ch2 == nw_awdl_freq_to_chan(target_freq);
        bool ch6_throttled_now = offchan_sta && !has_tx_data && !discovery_boost &&
                                 sta_busy &&
                                 (peer_count > 0u || coex.home_freq_mhz >= 4900u) &&
                                 rt->last_ch6_roc_ms != 0u && req_now_ms >= rt->last_ch6_roc_ms &&
                                 (req_now_ms - rt->last_ch6_roc_ms) < NW_AWDL_STA_CH6_THROTTLE_MS;
        bool skip_ch6_throttle = ch6_throttled_now && target_freq == NW_AWDL_SOCIAL_CH_6_MHZ;
        if (idle_discovery && ch6_throttled_now && !awdl_idle_sweep_seen(rt, NW_AWDL_SOCIAL_CH_6_MHZ)) {
          /* Do not let throttled 2.4 GHz ch 6 stall the 5 GHz idle social sweep. */
          awdl_idle_sweep_note(rt, NW_AWDL_SOCIAL_CH_6_MHZ, idle_unique_offchans);
        }
        bool sweep_skip = idle_discovery && idle_unique_offchans > 1u &&
                          awdl_idle_sweep_seen(rt, target_freq);
        bool gap_blocked = min_gap > 0u &&
                           rt->last_offchan_roc_end_ms != 0u &&
                           req_now_ms >= rt->last_offchan_roc_end_ms &&
                           (req_now_ms - rt->last_offchan_roc_end_ms) < (uint64_t)min_gap;
        bool isolated_slot = (eff_slot_freq != 0u && target_freq == eff_slot_freq && eff_next_freq != target_freq);
        bool skip_late_slot = !pre_launch && isolated_slot && !idle_discovery && eff_slot_rem < NW_AWDL_MIN_LAUNCH_SLOT_MS;
        if (gap_blocked) {
          rt->offchan_gap_until_ms = rt->last_offchan_roc_end_ms + (uint64_t)min_gap;
        } else if (!sweep_skip && !skip_redundant_slot0 && !skip_ch6_throttle && !skip_late_slot) {
          uint32_t req_dwell = target_dwell;
          bool coalesced_multi = (max_coalesce_slots > 1u && multi_dwell_ms > eff_slot_rem &&
                                  eff_slot_freq != 0u && target_freq == eff_slot_freq && !idle_discovery &&
                                  !(offchan_sta && !has_tx_data && sta_busy));
          if (idle_discovery && !sta_busy &&
              req_dwell < NW_AWDL_IDLE_DISCOVERY_DWELL) {
            req_dwell = NW_AWDL_IDLE_DISCOVERY_DWELL;
          } else if (offchan_sta && !has_tx_data && sta_busy) {
            if (isolated_slot && eff_slot_rem < req_dwell) req_dwell = eff_slot_rem;
            if (req_dwell > NW_AWDL_MIN_ROC_DWELL) req_dwell = NW_AWDL_MIN_ROC_DWELL;
          } else if (coalesced_multi) {
            req_dwell = multi_dwell_ms;
          } else if (isolated_slot) {
            /* Strictly bound isolated 64 TU slot ROC to remaining slot time (no slot + 1 overrun). */
            req_dwell = eff_slot_rem;
          } else if (eff_slot_freq != 0u && eff_next_freq == target_freq) {
            /* Consecutive same-channel slots: keep enough headroom for channel-switch latency + coalesce. */
            if (req_dwell < NW_AWDL_CONSEC_MIN_ROC_DWELL) req_dwell = NW_AWDL_CONSEC_MIN_ROC_DWELL;
          } else if (req_dwell < NW_AWDL_MIN_ROC_DWELL) {
            req_dwell = NW_AWDL_MIN_ROC_DWELL;
          }
          if (req_dwell < NW_ROC_MIN_DWELL_MS) req_dwell = NW_ROC_MIN_DWELL_MS;
          uint64_t slot_base_ms = pre_launch ? (req_now_ms + (uint64_t)slot_rem_ms) : req_now_ms;
          rt->hw_roc_slot_end_ms = coalesced_multi ? (slot_base_ms + (uint64_t)multi_dwell_ms)
                                 : ((isolated_slot && !idle_discovery) ? (slot_base_ms + (uint64_t)eff_slot_rem) : 0u);
          rt->offchan_gap_until_ms = 0u;
          uint64_t cookie = 0;
          if (nw_roc_request(roc, nw_mainline_p2p_vdevs(), &coex,
                             rt->p2p_vdev_id, target_freq, req_dwell,
                             req_now_ms, &cookie) == 0) {
            if (target_freq == NW_AWDL_SOCIAL_CH_6_MHZ) {
              rt->last_ch6_roc_ms = req_now_ms;
            }
            if (idle_discovery) {
              awdl_idle_sweep_note(rt, target_freq, idle_unique_offchans);
            }
            /* Drain synchronous WMI_SCAN_EVENT_FOREIGN_CHAN right away so frames
             * transmit with full dwell margin instead of waiting for the next slot. */
            nw_awdl_bridge_drain_scan_events();
            if (rt->p2p_started && rt->rx_filter_mode < 0) {
              bool roc_ready_now = rt->hw_roc_active && rt->hw_roc_ready && rt->hw_roc_freq_mhz != 0u;
              bool roc_offchan = roc_ready_now && (awdl_only || rt->hw_roc_freq_mhz != rt->last_home_freq_mhz);
              int sync_mode = awdl_only ? (want_data_rx ? 2 : 1)
                            : roc_ready_now ? ((want_data_rx && roc_offchan) ? 2 : 1)
                            : (monvdev_cont ? 1 : 0);
              awdl_hw_set_rx_filter(rt, sync_mode);
            }
          }
        }
      }
      uint64_t tx_now_ms = lx_now_ms();
      can_tx_now = nw_roc_can_tx_offchan_with_margin(roc, rt->p2p_vdev_id, target_freq,
                                                     tx_now_ms, NW_AWDL_TX_MIN_REMAIN_MS) &&
                   awdl_hw_roc_has_tx_margin(rt, target_freq, tx_now_ms);
    }

    if (can_tx_now && rt->p2p_started) {
      uint64_t tx_now_us = lx_now_ns() / 1000ULL;
      uint64_t tx_now_ms2 = tx_now_us / 1000ULL;
      uint32_t tx_slot_freq = slot_freq;
      if (pre_launch) {
        lx_shared_spin_lock(&g_awdl_lock);
        uint8_t tslot = nw_awdl_proto_slot_at(&rt->proto, tx_now_us);
        tx_slot_freq = nw_awdl_proto_slot_freq_mhz(&rt->proto, tslot, tx_now_ms2);
        if (tx_slot_freq != 0u && rt->proto.enabled && rt->proto.sync_enabled) {
          if (rt->proto.last_psf_ms == 0u ||
              tx_now_ms2 - rt->proto.last_psf_ms >= NW_AWDL_PSF_PERIOD_MS) {
            send_psf = true;
          }
          uint32_t mif_period = (is_master || escalated) ? NW_AWDL_MIF_PERIOD_MS : NW_AWDL_SLAVE_MIF_PERIOD_MS;
          if (rt->proto.last_mif_ms == 0u ||
              tx_now_ms2 - rt->proto.last_mif_ms >= mif_period ||
              (peer_count > 0u && tslot != rt->last_mif_slot &&
               tx_now_ms2 - rt->proto.last_mif_ms >= NW_AWDL_MIF_PERIOD_MS)) {
            send_mif = true;
          }
        }
        lx_shared_spin_unlock(&g_awdl_lock);
      }
      bool transmitted_any = false;
      /* Emit PSF / MIF Action frames as due on scheduled AW slots. */
      if (tx_slot_freq != 0u && target_freq == tx_slot_freq) {
        if (send_psf && awdl_hw_roc_has_tx_margin(rt, target_freq, lx_now_ms())) {
          size_t alen = 0;
          lx_shared_spin_lock(&g_awdl_lock);
          int brc = nw_awdl_proto_build_psf(&rt->proto, tx_now_us, rt->action_scratch,
                                            sizeof(rt->action_scratch), &alen);
          lx_shared_spin_unlock(&g_awdl_lock);
          if (brc == 0 && alen > 0) {
            if (rt->tx_tlv_log_ms[0] == 0u || now_ms - rt->tx_tlv_log_ms[0] >= NW_AWDL_DIAG_INTERVAL_MS) {
              struct nw_awdl_rx_meta tm;
              rt->tx_tlv_log_ms[0] = now_ms;
              enum nw_mgmt_rx_class tc = nw_awdl_classify_rx_frame(rt->action_scratch, alen, target_freq, 0,
                                                                   tx_now_us, &tm);
              if (tc == NW_MGMT_RX_AWDL_PSF || tc == NW_MGMT_RX_AWDL_MIF)
                awdl_log_tlv_list("tx", rt->action_scratch, alen, &tm);
              else
                lx_log(6, "awdl: tx frame class %d len %u", (int)tc, (unsigned)alen);
            }
            (void)awdl_hw_tx_raw_dot11(rt, target_freq, rt->action_scratch, alen);
          }
        }
        if (send_mif && awdl_hw_roc_has_tx_margin(rt, target_freq, lx_now_ms())) {
          size_t alen = 0;
          lx_shared_spin_lock(&g_awdl_lock);
          int brc = nw_awdl_proto_build_mif(&rt->proto, tx_now_us, rt->action_scratch,
                                            sizeof(rt->action_scratch), &alen);
          lx_shared_spin_unlock(&g_awdl_lock);
          if (brc == 0 && alen > 0) {
            if (rt->tx_tlv_log_ms[1] == 0u || now_ms - rt->tx_tlv_log_ms[1] >= NW_AWDL_DIAG_INTERVAL_MS) {
              struct nw_awdl_rx_meta tm;
              rt->tx_tlv_log_ms[1] = now_ms;
              enum nw_mgmt_rx_class tc = nw_awdl_classify_rx_frame(rt->action_scratch, alen, target_freq, 0,
                                                                   tx_now_us, &tm);
              if (tc == NW_MGMT_RX_AWDL_PSF || tc == NW_MGMT_RX_AWDL_MIF)
                awdl_log_tlv_list("tx", rt->action_scratch, alen, &tm);
              else
                lx_log(6, "awdl: tx frame class %d len %u", (int)tc, (unsigned)alen);
            }
            if (awdl_hw_tx_raw_dot11(rt, target_freq, rt->action_scratch, alen) == 0) {
              lx_shared_spin_lock(&g_awdl_lock);
              rt->last_mif_slot = nw_awdl_proto_slot_at(&rt->proto, tx_now_us);
              lx_shared_spin_unlock(&g_awdl_lock);
            }
          }
        }
      }

      /* Drain bounded outgoing raw AWDL Action Frame queue (nw_wifi_awdl_tx_action). */
      for (unsigned n = 0; n < NW_AWDL_ACTION_TX_RING_SLOTS; n++) {
        if (!awdl_hw_roc_has_tx_margin(rt, target_freq, lx_now_ms())) break;
        size_t alen = 0;
        int wrc = -ENOENT;
        lx_shared_spin_lock(&g_awdl_lock);
        if (rt->af_tx_count > 0u) {
          struct nw_awdl_action_tx_slot *slot = &rt->af_tx_slots[rt->af_tx_head];
          if (slot->freq_mhz == 0u || slot->freq_mhz == target_freq) {
            wrc = nw_awdl_wrap_raw_action_frame(slot->dst_mac, rt->proto.self_mac,
                                                nw_awdl_default_bssid,
                                                rt->proto.action_seq++ & 0x0fffu,
                                                slot->body, slot->len,
                                                rt->action_scratch,
                                                sizeof(rt->action_scratch), &alen);
            rt->af_tx_head = (rt->af_tx_head + 1u) % NW_AWDL_ACTION_TX_RING_SLOTS;
            rt->af_tx_count--;
          }
        }
        lx_shared_spin_unlock(&g_awdl_lock);
        if (wrc == -ENOENT) break;
        if (wrc == 0 && alen > 0 &&
            awdl_hw_tx_raw_dot11(rt, target_freq, rt->action_scratch, alen) == 0) {
          transmitted_any = true;
        }
      }

      /* Drain bounded outgoing AWDL Data queue (encap -> raw 802.11 TX). */
      if (tx_slot_freq != 0u && target_freq == tx_slot_freq) {
        for (unsigned n = 0; n < 16u; n++) {
          uint64_t step_ms = lx_now_ms();
          uint64_t step_us = lx_now_ns() / 1000ULL;
          if (!awdl_hw_roc_has_tx_margin(rt, target_freq, step_ms)) break;
          size_t elen = 0, dlen = 0;
          int erc = -ENOENT;
          bool d_uc = false, d_on = false;
          lx_shared_spin_lock(&g_awdl_lock);
          awdl_drop_stale_tx_locked(rt, target_freq, step_ms, step_us);
          uint32_t pick = rt->tx_count;
          if (!awdl_tx_inflight_full_locked(rt, step_us)) {
            for (uint32_t i = 0; i < rt->tx_count; i++) {
              uint32_t idx = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
              if (awdl_tx_slot_ready_locked(rt, &rt->tx_slots[idx], target_freq, step_us)) {
                pick = i;
                break;
              }
            }
          }
          if (pick < rt->tx_count) {
            uint32_t pidx = (rt->tx_head + pick) % NW_AWDL_TX_RING_SLOTS;
            struct nw_awdl_eth_slot *slot = &rt->tx_slots[pidx];
            elen = slot->len;
            erc = nw_awdl_data_encap(&rt->proto, slot->frame, elen,
                                     rt->dot11_scratch, sizeof(rt->dot11_scratch), &dlen);
            awdl_tx_remove_at_locked(rt, pick);
            if (erc == 0 && dlen >= NW_IEEE80211_HDR_LEN) {
              d_uc = (rt->dot11_scratch[4] & 0x01u) == 0u;
              d_on = d_uc && nw_awdl_proto_peer_chan_at(&rt->proto, rt->dot11_scratch + 4u, step_us) ==
                                 nw_awdl_freq_to_chan(target_freq);
            }
          }
          lx_shared_spin_unlock(&g_awdl_lock);
          if (erc == -ENOENT) break;
          if (erc == 0 && dlen > 0 &&
              awdl_hw_tx_raw_dot11(rt, target_freq, rt->dot11_scratch, dlen) == 0) {
            transmitted_any = true;
            lx_shared_spin_lock(&g_awdl_lock);
            if (d_uc) rt->ua.txd_uc++;
            else rt->ua.txd_group++;
            if (d_on) rt->ua.txd_uc_peer_on++;
            lx_shared_spin_unlock(&g_awdl_lock);
          }
        }
      }

      /* Re-arm immediate wakeup only when we made forward progress and still have
       * drainable frames with remaining TX margin on the active ROC. */
      if (transmitted_any && awdl_hw_roc_has_tx_margin(rt, target_freq, lx_now_ms())) {
        uint64_t rearm_us = lx_now_ns() / 1000ULL;
        lx_shared_spin_lock(&g_awdl_lock);
        bool more_af = rt->af_tx_count > 0u &&
                       (rt->af_tx_slots[rt->af_tx_head].freq_mhz == 0u ||
                        rt->af_tx_slots[rt->af_tx_head].freq_mhz == target_freq);
        bool more_data = false;
        if (tx_slot_freq != 0u && target_freq == tx_slot_freq && !awdl_tx_inflight_full_locked(rt, rearm_us)) {
          for (uint32_t i = 0; i < rt->tx_count; i++) {
            uint32_t idx = (rt->tx_head + i) % NW_AWDL_TX_RING_SLOTS;
            if (awdl_tx_slot_ready_locked(rt, &rt->tx_slots[idx], target_freq, rearm_us)) {
              more_data = true;
              break;
            }
          }
        }
        if (more_af || more_data) rt->tx_kick = true;
        lx_shared_spin_unlock(&g_awdl_lock);
      }
    }
  } else if (roc && (roc->state == NW_ROC_ON_CHANNEL || roc->state == NW_ROC_STARTING) &&
             rt->hw_roc_slot_end_ms != 0u && lx_now_ms() >= rt->hw_roc_slot_end_ms) {
    /* Isolated 64 TU slot ended while ROC is still running/starting: cancel cleanly so
     * we immediately return to STA home channel instead of overrunning into slot + 1. */
    (void)nw_roc_cancel(roc, 0u, NW_ROC_END_EXPIRED);
    nw_awdl_bridge_drain_scan_events();
  }
}

unsigned nw_awdl_bridge_next_wait_ms(unsigned maximum) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  if (!rt) {
    lx_shared_spin_lock(&g_awdl_lock);
    bool dirty = g_awdl_cfg.dirty;
    lx_shared_spin_unlock(&g_awdl_lock);
    return dirty ? 0u : maximum;
  }
  uint64_t now_ms = lx_now_ms();
  lx_shared_spin_lock(&g_awdl_lock);
  bool rx_or_ctrl = g_awdl_cfg.dirty || g_awdl_cfg.sleep_quiesced ||
                    rt->rx_count > 0 ||
                    ((rt->hwdp_active || __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED) == 4u) && rt->ba_rx_count > 0) ||
                    rt->scan_ev_foreign || rt->scan_ev_complete ||
                    nw_awdl_rx_ring_count(&rt->mgmt_rx) > 0;
  bool tx_kick = rt->tx_kick;
  bool hwdp_active = rt->hwdp_active;
  bool has_tx_queued = rt->tx_count > 0u;
  uint64_t gap_until = rt->offchan_gap_until_ms;
  uint64_t breath_until = rt->hwdp_coex_breath_until_ms;
  bool enabled = rt->proto.enabled;
  uint32_t pre_wait = UINT32_MAX;
  if (enabled && !hwdp_active) {
    uint64_t now_us = now_ms * 1000ULL;
    uint8_t s = nw_awdl_proto_slot_at(&rt->proto, now_us);
    uint32_t sf = nw_awdl_proto_slot_freq_mhz(&rt->proto, s, now_ms);
    if (sf == 0u) {
      uint32_t nsf = nw_awdl_proto_slot_freq_mhz(&rt->proto, (uint8_t)((s + 1u) % NW_AWDL_CHANSEQ_LEN), now_ms);
      if (nsf != 0u) {
        uint32_t srem = nw_awdl_proto_slot_remaining_ms(&rt->proto, now_us);
        uint32_t lead = awdl_prelaunch_lead_ms(rt);
        if (rt->hw_roc_active && rt->hw_roc_ready && rt->hw_roc_freq_mhz == nsf && srem > 0u) {
          pre_wait = srem;
        } else if (!rt->hw_roc_active && lead > 0u && srem > lead) {
          pre_wait = srem - lead;
        }
      }
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (rx_or_ctrl) return 0u;
  bool in_breath = (breath_until > now_ms);
  if (!in_breath && tx_kick && (hwdp_active || gap_until == 0u || now_ms >= gap_until)) return 0u;
  if (!enabled) return maximum;
  unsigned wait = NW_AWDL_SLOT_MS < maximum ? NW_AWDL_SLOT_MS : maximum;
  if (hwdp_active && has_tx_queued && wait > 2u) wait = 2u;
  if (!in_breath && pre_wait < wait) wait = pre_wait > 0u ? pre_wait : 1u;
  if (in_breath) {
    uint64_t rem = breath_until - now_ms;
    if (rem < wait) wait = (unsigned)rem;
  } else if (gap_until > now_ms) {
    uint64_t rem = gap_until - now_ms;
    if (rem < wait) wait = (unsigned)rem;
  }
  return wait;
}

int nw_awdl_bridge_pending(void) {
  lx_shared_spin_lock(&g_awdl_lock);
  bool pending = g_awdl_cfg.dirty || g_awdl_cfg.sleep_quiesced;
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (!pending && rt) {
    pending = rt->rx_count > 0 ||
              ((rt->hwdp_active || __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED) == 4u) && rt->ba_rx_count > 0) ||
              (rt->hwdp_active && rt->tx_kick) ||
              rt->scan_ev_foreign || rt->scan_ev_complete ||
              nw_awdl_rx_ring_count(&rt->mgmt_rx) > 0;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return pending ? 1 : 0;
}

void nw_awdl_bridge_shutdown(void) {
  struct nw_awdl_runtime *rt = READ_ONCE(g_awdl_rt);
  uint8_t *old_service_tlvs = NULL;
  struct nw_awdl_eth_slot *old_early_tx = NULL;
  lx_shared_spin_lock(&g_awdl_lock);
  g_awdl_cfg.enable = false;
  g_awdl_cfg.dirty = false;
  g_awdl_cfg.sleep_quiesced = false;
  old_service_tlvs = g_awdl_cfg.service_tlvs;
  g_awdl_cfg.service_tlvs = NULL;
  g_awdl_cfg.service_tlv_len = 0u;
  old_early_tx = g_awdl_cfg.early_tx;
  g_awdl_cfg.early_tx = NULL;
  g_awdl_cfg.early_tx_count = 0u;
  lx_shared_spin_unlock(&g_awdl_lock);
  if (old_service_tlvs) kfree(old_service_tlvs);
  if (old_early_tx) kfree(old_early_tx);
  if (rt) awdl_destroy_runtime(rt);
  else awdl_notify_bt_coex(0);
}

/* ---- Public Board ABI (exported via nw_abi.h & build-ath12k-wifi.py) ---- */

void nw_wifi_awdl_set_events(const struct nw_wifi_awdl_events *ev) {
  awdl_lock_ensure();
  lx_shared_spin_lock(&g_awdl_lock);
  if (ev) g_awdl_events = *ev;
  else memset(&g_awdl_events, 0, sizeof(g_awdl_events));
  lx_shared_spin_unlock(&g_awdl_lock);
}

int nw_wifi_awdl_configure(int enable, uint32_t oper_mode, const uint8_t *mac_override) {
  awdl_lock_ensure();
  if (mac_override && !nw_p2p_mac_is_valid_unicast(mac_override)) return -EINVAL;
  lx_shared_spin_lock(&g_awdl_lock);
  g_awdl_cfg.enable = enable != 0;
  g_awdl_cfg.oper_mode = oper_mode;
  g_awdl_cfg.dirty = true;
  if (enable) g_awdl_cfg.sleep_quiesced = false;
  if (mac_override) {
    memcpy(g_awdl_cfg.mac, mac_override, 6);
    g_awdl_cfg.have_mac = true;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (!enable) awdl_notify_bt_coex(0);
  return 0;
}

int nw_wifi_awdl_tx(const uint8_t *eth, size_t len) {
  if (!eth || len < 14u || len > NW_AWDL_MAX_ETH_FRAME) return -EINVAL;
  awdl_lock_ensure();
  struct nw_awdl_eth_slot *prealloc = NULL;
  if (!READ_ONCE(g_awdl_rt)) {
    prealloc = kzalloc(sizeof(*prealloc) * NW_AWDL_EARLY_TX_SLOTS, GFP_ATOMIC);
  }
  lx_shared_spin_lock(&g_awdl_lock);
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (!rt || !rt->proto.enabled) {
    if (!rt && g_awdl_cfg.enable && !g_awdl_cfg.sleep_quiesced) {
      if (!g_awdl_cfg.early_tx && prealloc) {
        g_awdl_cfg.early_tx = prealloc;
        prealloc = NULL;
      }
      if (g_awdl_cfg.early_tx && g_awdl_cfg.early_tx_count < NW_AWDL_EARLY_TX_SLOTS) {
        struct nw_awdl_eth_slot *slot = &g_awdl_cfg.early_tx[g_awdl_cfg.early_tx_count++];
        slot->queued_ms = lx_now_ms();
        slot->len = (uint16_t)len;
        memcpy(slot->frame, eth, len);
        g_awdl_cfg.dirty = true;
        lx_shared_spin_unlock(&g_awdl_lock);
        if (prealloc) kfree(prealloc);
        return 0;
      }
      lx_shared_spin_unlock(&g_awdl_lock);
      if (prealloc) kfree(prealloc);
      return -ENOBUFS;
    }
    lx_shared_spin_unlock(&g_awdl_lock);
    if (prealloc) kfree(prealloc);
    return -ENETDOWN;
  }
  uint64_t tx_enq_ms = lx_now_ms();
  /* Deduplicate identical unsent unicast IPv6 TCP retransmits in place so waiting across
   * an idle gap does not accumulate 5-6 duplicate SYNs or TLS segments. */
  struct nw_awdl_tcp_key new_key;
  if (awdl_extract_uc_tcp_key(eth, len, &new_key)) {
    uint32_t dedup_scan = rt->tx_count < 32u ? rt->tx_count : 32u;
    for (uint32_t i = 0u; i < dedup_scan; i++) {
      uint32_t idx = (rt->tx_head + rt->tx_count - 1u - i) % NW_AWDL_TX_RING_SLOTS;
      struct nw_awdl_eth_slot *existing = &rt->tx_slots[idx];
      struct nw_awdl_tcp_key old_key;
      if (awdl_extract_uc_tcp_key(existing->frame, existing->len, &old_key) &&
          awdl_tcp_keys_equal(&new_key, &old_key)) {
        (void)nw_awdl_proto_note_tx_eth(&rt->proto, eth, len, tx_enq_ms);
        existing->queued_ms = tx_enq_ms;
        existing->len = (uint16_t)len;
        memcpy(existing->frame, eth, len);
        rt->tx_kick = true;
        lx_shared_spin_unlock(&g_awdl_lock);
        if (prealloc) kfree(prealloc);
        return 0;
      }
    }
  }
  if (rt->tx_count >= NW_AWDL_TX_RING_SLOTS) {
    lx_shared_spin_unlock(&g_awdl_lock);
    if (prealloc) kfree(prealloc);
    return -ENOBUFS;
  }
  (void)nw_awdl_proto_note_tx_eth(&rt->proto, eth, len, tx_enq_ms);
  if (awdl_is_active_ipv6_uc_session(eth, len, rt->proto.self_mac, false)) {
    rt->active_peer_boost_until_ms = tx_enq_ms + 6000ULL;
  }
  if (awdl_is_xfer_trigger_eth(eth, len)) {
    uint32_t dp_mode_now = __atomic_load_n(&g_awdl_dp_mode, __ATOMIC_RELAXED);
    if (rt->hwdp_active || dp_mode_now == 4u) {
      /* 仅刷新按需 HWDP 保活（在 5745 社交信道完成握手与 ADDBA），绝不抢跑触发 xfer_lock 切离 5745！ */
      rt->hwdp_coex_hold_until_ms = tx_enq_ms + awdl_hwdp_coex_hold_ms_locked(rt);
    }
  }
  struct nw_awdl_eth_slot *slot = &rt->tx_slots[rt->tx_tail];
  slot->queued_ms = tx_enq_ms;
  slot->len = (uint16_t)len;
  memcpy(slot->frame, eth, len);
  rt->tx_tail = (rt->tx_tail + 1u) % NW_AWDL_TX_RING_SLOTS;
  rt->tx_count++;
  rt->tx_kick = true;
  lx_shared_spin_unlock(&g_awdl_lock);
  if (prealloc) kfree(prealloc);
  return 0;
}

void nw_wifi_awdl_status_get(struct nw_wifi_awdl_status *out) {
  if (!out) return;
  awdl_lock_ensure();
  lx_shared_spin_lock(&g_awdl_lock);
  awdl_fill_status_locked(g_awdl_rt, out);
  lx_shared_spin_unlock(&g_awdl_lock);
}

int nw_wifi_awdl_set_chanseq(const uint16_t *freqs_mhz, size_t count) {
  if (!freqs_mhz || count == 0 || count > NW_AWDL_CHANSEQ_LEN) return -EINVAL;
  for (size_t i = 0; i < count; i++) {
    if (freqs_mhz[i] != 0 && !nw_awdl_is_supported_channel(freqs_mhz[i]))
      return -EINVAL;
  }
  awdl_lock_ensure();
  lx_shared_spin_lock(&g_awdl_lock);
  g_awdl_cfg.chanseq_count = (uint8_t)count;
  memcpy(g_awdl_cfg.chanseq, freqs_mhz, count * sizeof(uint16_t));
  g_awdl_cfg.have_chanseq = true;
  if (g_awdl_rt) {
    (void)nw_awdl_proto_set_chanseq_mhz(&g_awdl_rt->proto, freqs_mhz, count);
    g_awdl_rt->idle_sweep_count = 0u;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  return 0;
}

void nw_wifi_awdl_sleep_quiesce(void) {
  awdl_lock_ensure();
  struct nw_awdl_eth_slot *drop_early = NULL;
  lx_shared_spin_lock(&g_awdl_lock);
  g_awdl_cfg.enable = false;
  g_awdl_cfg.dirty = true;
  g_awdl_cfg.sleep_quiesced = true;
  drop_early = g_awdl_cfg.early_tx;
  g_awdl_cfg.early_tx = NULL;
  g_awdl_cfg.early_tx_count = 0u;
  if (g_awdl_rt) {
    g_awdl_rt->proto.enabled = false;
    g_awdl_rt->proto.sync_enabled = false;
    g_awdl_rt->tx_head = g_awdl_rt->tx_tail = g_awdl_rt->tx_count = 0;
    g_awdl_rt->af_tx_head = g_awdl_rt->af_tx_tail = g_awdl_rt->af_tx_count = 0;
    g_awdl_rt->tx_kick = false;
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (drop_early) kfree(drop_early);
  awdl_notify_bt_coex(0);
}

int nw_wifi_awdl_tx_action(const uint8_t *dst_mac, uint32_t freq_mhz,
                           const uint8_t *action_body, size_t len) {
  static const uint8_t bcast[6] = { 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu };
  if (!action_body || len < NW_AWDL_VENDOR_HDR_LEN + NW_AWDL_FIXED_BODY_LEN)
    return -EINVAL;
  if (len > NW_AWDL_MAX_FRAME_LEN - NW_IEEE80211_HDR_LEN)
    return -EMSGSIZE;
  if (action_body[0] != NW_WLAN_CATEGORY_VENDOR_SPEC ||
      action_body[1] != NW_AWDL_OUI_0 ||
      action_body[2] != NW_AWDL_OUI_1 ||
      action_body[3] != NW_AWDL_OUI_2 ||
      action_body[4] != NW_AWDL_ACTION_TYPE ||
      action_body[5] == 0u)
    return -EINVAL;
  if (freq_mhz != 0u && !nw_awdl_is_supported_channel(freq_mhz))
    return -EINVAL;

  bool da_is_zero = !dst_mac ||
                    ((dst_mac[0] | dst_mac[1] | dst_mac[2] |
                      dst_mac[3] | dst_mac[4] | dst_mac[5]) == 0u);
  const uint8_t *use_da = da_is_zero ? bcast : dst_mac;

  awdl_lock_ensure();
  lx_shared_spin_lock(&g_awdl_lock);
  struct nw_awdl_runtime *rt = g_awdl_rt;
  if (!rt || !rt->proto.enabled) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return -ENETDOWN;
  }
  if (rt->af_tx_count >= NW_AWDL_ACTION_TX_RING_SLOTS) {
    lx_shared_spin_unlock(&g_awdl_lock);
    return -ENOBUFS;
  }
  struct nw_awdl_action_tx_slot *slot = &rt->af_tx_slots[rt->af_tx_tail];
  memcpy(slot->dst_mac, use_da, 6u);
  slot->len = (uint16_t)len;
  slot->freq_mhz = freq_mhz;
  memcpy(slot->body, action_body, len);
  rt->af_tx_tail = (rt->af_tx_tail + 1u) % NW_AWDL_ACTION_TX_RING_SLOTS;
  rt->af_tx_count++;
  rt->discovery_boost_until_ms = lx_now_ms() + NW_AWDL_DISCOVERY_BOOST_MS;
  rt->tx_kick = true;
  lx_shared_spin_unlock(&g_awdl_lock);
  return 0;
}

int nw_wifi_awdl_set_service_tlvs(const uint8_t *tlvs, size_t len) {
  if (len > NW_AWDL_MAX_SERVICE_TLVS) return -EMSGSIZE;
  if (len > 0u) {
    if (!tlvs || nw_awdl_validate_tlvs(tlvs, len, NULL) != 0) return -EINVAL;
  }

  uint8_t *copy = NULL;
  if (len > 0u) {
    copy = kmalloc(len, GFP_KERNEL);
    if (!copy) return -ENOMEM;
    memcpy(copy, tlvs, len);
  }

  awdl_lock_ensure();
  uint8_t *old = NULL;
  lx_shared_spin_lock(&g_awdl_lock);
  bool changed = (len != (size_t)g_awdl_cfg.service_tlv_len) ||
                 (len > 0u && (!g_awdl_cfg.service_tlvs || memcmp(tlvs, g_awdl_cfg.service_tlvs, len) != 0));
  old = g_awdl_cfg.service_tlvs;
  g_awdl_cfg.service_tlvs = copy;
  g_awdl_cfg.service_tlv_len = (uint16_t)len;
  if (g_awdl_rt) {
    (void)nw_awdl_proto_set_service_tlvs(&g_awdl_rt->proto, copy, len);
    if (changed && len > 0u) {
      uint64_t boost_now = lx_now_ms();
      g_awdl_rt->discovery_boost_until_ms = boost_now + NW_AWDL_DISCOVERY_BOOST_MS;
    }
  }
  lx_shared_spin_unlock(&g_awdl_lock);
  if (old) kfree(old);
  return 0;
}
