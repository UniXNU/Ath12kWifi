/* Start the original cfg80211/mac80211 stack and the board's ath12k transport. */
#include "lx_pci.h"
#include "lx_plat.h"
#include <net/mac80211.h>
#include "core.h"
#include "debug.h"
#include "nw_mhi.h"
#include "nw_qrtr.h"
#include "nw_mainline.h"
#include "nw_awdl_bridge.h"
#include "nw_wifi.h"
#include "nw_board.h"
#include "nw_events.h"
#include "nw_control_endpoint.h"
#include "pci.h"
#include "mhi.h"
#include "hif.h"
#include "wmi.h"
#include "dp_cmn.h"
#include <linux/mhi.h>

int ath12k_wifi7_pci_init(void);
void ath12k_wifi7_pci_exit(void);
int mhi_init_hook(void);
extern unsigned int ath12k_debug_mask;

struct nw_wifi_stats nw_wifi_stats;
static struct ieee80211_hw *g_hw;
void nw_wifi_hw_ready(struct ieee80211_hw *hw) { g_hw = hw; }
int lx_init_cfg80211_init(void);
int lx_init_ieee80211_init(void);
void lx_exit_cfg80211_exit(void);
void lx_exit_ieee80211_exit(void);
static bool cfg_started, mac_started, pci_started, mhi_started, qrtr_started;
extern const struct bus_type mhi_bus_type;

/* The first time the MHI core reports the device's RAM dump state, the boot interface's registers say where the boot stopped. */
static int has_text(const char *s, const char *w) {
  for (; *s; s++) { const char *a = s, *b = w; while (*a && *b && *a == *b) { a++; b++; } if (!*b) return 1; }
  return 0; }
/* The first WMI command that times out: the copy engines' ring positions (host and device side) and the WMI credits are logged, then the device is
 * asked for its RAM dump, which shows where the firmware stands. */
static int g_wmi_stuck;
/* Incremented whenever the firmware/MHI reports a system error or restarts.  A firmware
 * error during WoW leaves the real reset to MHI/ath12k's crash recovery; the WoW resume
 * path must not queue a second reset over it. */
static volatile uint32_t firmware_reset_seq;
static void ring_state(struct ath12k_base *ab, int p) {
  struct ath12k_ce_pipe *pipe = &ab->ce.ce_pipe[p];
  if (pipe->src_ring) {
    struct hal_srng *s = &ab->hal.srng_list[pipe->src_ring->hal_ring_id];
    lx_log(3, "stuck: ce%d src sw %u write %u hp %u reap %u cached-tp %u tp %u", p, pipe->src_ring->sw_index, pipe->src_ring->write_index,
           s->u.src_ring.hp, s->u.src_ring.reap_hp, s->u.src_ring.cached_tp, s->u.src_ring.tp_addr ? *(volatile u32 *)s->u.src_ring.tp_addr : 0xffffffffu);
  }
  if (pipe->dest_ring) {   /* the host fills the buffer ring (a source ring to the host) and reads the status ring */
    struct hal_srng *s = &ab->hal.srng_list[pipe->dest_ring->hal_ring_id];
    lx_log(3, "stuck: ce%d buf sw %u write %u hp %u cached-tp %u tp %u needed %u", p, pipe->dest_ring->sw_index, pipe->dest_ring->write_index,
           s->u.src_ring.hp, s->u.src_ring.cached_tp, s->u.src_ring.tp_addr ? *(volatile u32 *)s->u.src_ring.tp_addr : 0xffffffffu, pipe->rx_buf_needed);
  }
  if (pipe->status_ring) {
    struct hal_srng *s = &ab->hal.srng_list[pipe->status_ring->hal_ring_id];
    lx_log(3, "stuck: ce%d status sw %u tp %u cached-hp %u hp %u", p, pipe->status_ring->sw_index, s->u.dst_ring.tp, s->u.dst_ring.cached_hp,
           s->u.dst_ring.hp_addr ? *s->u.dst_ring.hp_addr : 0xffffffffu);
  }
}
/* The firmware copies its image into the host memory segment of type 1 it asked for over QMI and pages from there (host address = segment +
 * offset in the firmware file). Its read-only pages (code and constants, file offsets below the first writable data) must still equal the file. */
static void ddr_check(struct ath12k_base *ab) {
  const u8 *fw; size_t n;
  if (lx_plat->fw_get("amss.bin", &fw, &n)) return;
  for (int i = 0; i < ab->qmi.mem_seg_count; i++) {
    struct target_mem_chunk *c = &ab->qmi.target_mem[i];
    lx_log(3, "stuck: qmi segment %d type %u at %llx size %x", i, c->type, (unsigned long long)c->paddr, c->size);
    if (c->type != 1 || !c->v.addr) continue;
    const u8 *p = c->v.addr; size_t end = n < c->size ? n : c->size; if (end > 0x3b3000) end = 0x3b3000;
    int bad = 0, shown = 0;
    for (size_t off = 0xe9000; off < end; off += 4096) {
      size_t m = end - off < 4096 ? end - off : 4096;
      if (!memcmp(p + off, fw + off, m)) continue;
      bad++;
      if (shown < 16) {
        size_t k = 0; while (k < m && p[off + k] == fw[off + k]) k++; k &= ~(size_t)15;
        const u32 *q = (const u32 *)(p + off + k);
        lx_log(3, "stuck: ddr page %zx differs at %zx: %08x %08x %08x %08x", off, off + k, q[0], q[1], q[2], q[3]); shown++;
      }
    }
    lx_log(3, "stuck: ddr segment: %d read-only pages of %zu differ from the file", bad, (end - 0xe9000) / 4096);
  }
}
/* What the endpoint's configuration space says about the link and about errors it saw: command and status, the PCI Express device and link
 * registers, and the advanced error reporting registers (uncorrectable and correctable status, first error pointer, header log). */
static void pci_state(void) {
  u32 v, v2, v3, v4;
  if (!nw_board->cfg_read(0x04, 4, &v)) lx_log(3, "stuck: pci command/status %08x", v);
  if (!nw_board->cfg_read(0x80000008, 4, &v) && !nw_board->cfg_read(0x8000000c, 4, &v2) && !nw_board->cfg_read(0x80000010, 4, &v3))
    lx_log(3, "stuck: pcie devctl/sta %08x linkcap %08x linkctl/sta %08x", v, v2, v3);
  for (u32 at = 0x100, guard = 0; at >= 0x100 && at < 0x1000 && guard < 32; guard++) {
    if (nw_board->cfg_read(at, 4, &v)) break;
    if ((v & 0xffff) == 1) {
      u32 ue = 0, uem = 0, ces = 0, cap = 0;
      nw_board->cfg_read(at + 4, 4, &ue); nw_board->cfg_read(at + 8, 4, &uem); nw_board->cfg_read(at + 0x10, 4, &ces); nw_board->cfg_read(at + 0x18, 4, &cap);
      lx_log(3, "stuck: aer at %x ue %08x mask %08x ce %08x cap %08x", at, ue, uem, ces, cap);
      nw_board->cfg_read(at + 0x1c, 4, &v); nw_board->cfg_read(at + 0x20, 4, &v2); nw_board->cfg_read(at + 0x24, 4, &v3); nw_board->cfg_read(at + 0x28, 4, &v4);
      lx_log(3, "stuck: aer header log %08x %08x %08x %08x", v, v2, v3, v4);
      return;
    }
    at = v >> 20;
  }
  lx_log(3, "stuck: no aer capability");
}
static void wmi_stuck(void) {
  if (g_wmi_stuck != 1 || !g_hw) return;
  g_wmi_stuck = 2;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab;
  for (int p = 1; p <= 4; p++) ring_state(ab, p);
  lx_log(3, "stuck: wmi credits %d, mhi ee %d state %d", ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits, ath12k_pci_priv(ab)->mhi_ctrl->ee,
         ath12k_pci_priv(ab)->mhi_ctrl->dev_state);
  pci_state();
  ddr_check(ab);
  lx_log(3, "stuck: asking for the RAM dump: %d", mhi_force_rddm_mode(ath12k_pci_priv(ab)->mhi_ctrl));
}
/* The driver's counts of transmit completions: by the module that released the frame, the firmware's status and the queue manager's reason. */
void nw_wifi_tx_reasons(char *b, int n) {
  b[0] = 0; if (!g_hw) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_device_dp_stats *st = &ath12k_ab_to_dp(ar->ab)->device_stats; int o = 0;
  o += snprintf(b + o, n - o, "src"); for (int i = 0; i < HAL_WBM_REL_SRC_MODULE_MAX && o < n; i++) o += snprintf(b + o, n - o, " %u", st->tx_wbm_rel_source[i]);
  if (o < n) o += snprintf(b + o, n - o, " fw"); for (int i = 0; i < MAX_FW_TX_STATUS && o < n; i++) o += snprintf(b + o, n - o, " %u", st->fw_tx_status[i]);
  if (o < n) o += snprintf(b + o, n - o, " tqm"); for (int i = 0; i < MAX_TQM_RELEASE_REASON && o < n; i++) o += snprintf(b + o, n - o, " %u", st->tqm_rel_reason[i]); }
static u8 nw_rate_phy_mode(const struct rate_info *r, u32 freq_mhz) {
  if (r->flags & RATE_INFO_FLAGS_EHT_MCS) return NW_PHY_11BE;
  if (r->flags & RATE_INFO_FLAGS_HE_MCS) return NW_PHY_11AX;
  if (r->flags & RATE_INFO_FLAGS_VHT_MCS) return NW_PHY_11AC;
  if (r->flags & RATE_INFO_FLAGS_MCS) return NW_PHY_11N;
  if (r->legacy) return freq_mhz >= 4900 ? NW_PHY_11A : (r->legacy <= 110 ? NW_PHY_11B : NW_PHY_11G);
  return NW_PHY_NONE;
}
static u8 nw_rate_bw_code(u8 bw) {
  switch (bw) {
  case RATE_INFO_BW_20: return NW_BW_20;
  case RATE_INFO_BW_40: return NW_BW_40;
  case RATE_INFO_BW_80: return NW_BW_80;
  case RATE_INFO_BW_160: return NW_BW_160;
  case RATE_INFO_BW_320: return NW_BW_320;
  default: return NW_BW_UNKNOWN;
  }
}
void nw_wifi_link_state(char *text, int size) {
  struct nw_wifi_status state; nw_wifi_status_get(&state);
  text[0] = 0;
  if (!g_hw || state.state != NW_STA_UP) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0);
  struct ath12k_dp_link_peer_rate_info info = {};
  ath12k_dp_link_peer_get_sta_rate_info_stats(ath12k_ab_to_dp(ar->ab), state.bssid, &info);
  u32 rate = cfg80211_calculate_bitrate(&info.txrate);
  u8 phy = nw_rate_phy_mode(&info.txrate, state.freq_mhz);
  u8 bw = nw_rate_bw_code(info.txrate.bw);
  u8 nss = info.txrate.nss;
  if (!nss && (info.txrate.flags & RATE_INFO_FLAGS_MCS)) nss = (info.txrate.mcs / 8) + 1;
  nw_mainline_link_info_update(state.bssid, rate, phy, info.txrate.mcs, nss, bw);
  if (info.rssi_comb) {
    int signal = (s8)info.rssi_comb;
    if (!test_bit(WMI_TLV_SERVICE_HW_DB2DBM_CONVERSION_SUPPORT, ar->ab->wmi_ab.svc_map))
      signal += ath12k_pdev_get_noise_floor(ar);
    nw_mainline_signal_update(state.bssid, signal);
  }
  struct nw_wifi_status updated; nw_wifi_status_get(&updated);
  snprintf(text, size, "freq %u rssi %d tx %u.%u Mbps flags %x mcs %u nss %u bw-code %u gi %u",
           state.freq_mhz, updated.signal_dbm, rate / 10, rate % 10, info.txrate.flags, info.txrate.mcs,
           info.txrate.nss, info.txrate.bw, info.txrate.he_gi);
}
/* Entries a ring holds for its consumer (dst: waiting for the host; src: free for the host to fill); -1 for a ring that was never set up. */
static int ring_count(struct ath12k_base *ab, struct dp_srng *r, int dst) {
  if (!r->vaddr) return -1;
  struct hal_srng *s = &ab->hal.srng_list[r->ring_id]; spin_lock_bh(&s->lock);
  int n = dst ? ath12k_hal_srng_dst_num_free(ab, s, true) : ath12k_hal_srng_src_num_free(ab, s, true); spin_unlock_bh(&s->lock); return n; }
/* Every other ring the host empties (exception, release, status, receive DMA errors, transmit completions) and the buffer rings it fills, with
 * the idle link descriptor ring the hardware takes a descriptor from for each received MPDU. */
void nw_wifi_ring_state(char *b, int n) {
  b[0] = 0; if (!g_hw) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab; struct ath12k_dp *dp = ath12k_ab_to_dp(ab);
  snprintf(b, n, "exc %d rel %d st %d dmaerr %d/%d txc %d/%d/%d; free mon %d mac %d/%d idle %d; relsrc %u %u %u %u",
           ring_count(ab, &dp->reo_except_ring, 1), ring_count(ab, &dp->rx_rel_ring, 1), ring_count(ab, &dp->reo_status_ring, 1),
           ring_count(ab, &dp->rxdma_err_dst_ring[0], 1), ring_count(ab, &dp->rxdma_err_dst_ring[1], 1),
           ring_count(ab, &dp->tx_ring[0].tcl_comp_ring, 1), ring_count(ab, &dp->tx_ring[1].tcl_comp_ring, 1), ring_count(ab, &dp->tx_ring[2].tcl_comp_ring, 1),
           ring_count(ab, &dp->rx_mon_status_refill_ring[0].refill_buf_ring, 0), ring_count(ab, &dp->rx_mac_buf_ring[0], 0), ring_count(ab, &dp->rx_mac_buf_ring[1], 0), ring_count(ab, &dp->wbm_idle_ring, 0),
           dp->device_stats.rx_wbm_rel_source[0][0], dp->device_stats.rx_wbm_rel_source[1][0], dp->device_stats.rx_wbm_rel_source[2][0], dp->device_stats.rx_wbm_rel_source[3][0]); }
/* The receive side as the host sees it: frames taken from each destination ring, error counts, free entries of the refill ring, entries waiting in
 * each destination ring, and the frames queued for the station code. */
void nw_wifi_rx_state(char *b, int n) {
  b[0] = 0; if (!g_hw) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab; struct ath12k_dp *dp = ath12k_ab_to_dp(ab);
  struct ath12k_device_dp_stats *st = &dp->device_stats; int o = 0;
  o += snprintf(b + o, n - o, "reo"); for (int i = 0; i < 4 && o < n; i++) o += snprintf(b + o, n - o, " %u", st->reo_rx[i][0]);
  if (o < n) o += snprintf(b + o, n - o, " err %u push", st->err_ring_pkts); for (int i = 0; i < 4 && o < n; i++) o += snprintf(b + o, n - o, " %u", st->hal_reo_error[i]);
  for (int i = 0; i < HAL_REO_ENTR_RING_RXDMA_ECODE_MAX && o < n; i++) if (st->rxdma_error[i]) o += snprintf(b + o, n - o, " dma%d=%u", i, st->rxdma_error[i]);
  for (int i = 0; i < HAL_REO_DEST_RING_ERROR_CODE_MAX && o < n; i++) if (st->reo_error[i]) o += snprintf(b + o, n - o, " reo%d=%u", i, st->reo_error[i]);
  { int f = ring_count(ab, &dp->rx_refill_buf_ring.refill_buf_ring, 0); if (o < n) o += snprintf(b + o, n - o, "; refill free %d; waiting", f); }
  for (int i = 0; i < 4 && o < n; i++) { if (!dp->reo_dst_ring[i].vaddr) continue; struct hal_srng *s = &ab->hal.srng_list[dp->reo_dst_ring[i].ring_id];
    spin_lock_bh(&s->lock); int w = ath12k_hal_srng_dst_num_free(ab, s, true); spin_unlock_bh(&s->lock); o += snprintf(b + o, n - o, " %d", w); }
  if (o < n) snprintf(b + o, n - o, "; queued %u, dropped %u", nw_rx_backlog(), nw_rx_dropped()); }
/* The firmware's own statistics (HTT extended stats; 2 is the radio's receive side): asked for on demand, every block of the answer is
 * logged with its non-zero words. */
void nw_wifi_htt_stats(int type) {
  if (!g_hw) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct htt_ext_stats_cfg_params cfg = {};
  int r = ath12k_dp_tx_htt_h2t_ext_stats_req(ar, type, &cfg, (u64)ATH12K_HTT_STATS_MAGIC_VALUE << 32);
  lx_log(6, "wifi: firmware statistics %d requested: %d", type, r); }
/* One line per run of non-zero words, "index=value", each line short enough for a board log that keeps about 100 characters of a line. */
void nw_htt_ext_stats(struct ath12k_base *ab, struct sk_buff *skb) {
  (void)ab; const struct ath12k_htt_extd_stats_msg *m = (const void *)skb->data;
  if (skb->len < sizeof *m) return;
  u32 len = u32_get_bits(le32_to_cpu(m->info1), ATH12K_HTT_T2H_EXT_STATS_INFO1_LENGTH);
  if (len > skb->len - sizeof *m) len = skb->len - sizeof *m;
  const u8 *p = m->data, *end = m->data + len;
  while (p + 4 <= end) {
    u32 h = get_unaligned_le32(p); u16 tag = h & 0xfff, tl = (h >> 12) & 0xfff; p += 4; if (p + tl > end) break;
    char b[96]; int o = 0;
    for (unsigned i = 0; i + 4 <= tl; i += 4) {
      u32 v = get_unaligned_le32(p + i); if (!v) continue;
      if (!o) o = snprintf(b, sizeof b, "wifi: fw stats t%u:", tag);
      o += snprintf(b + o, sizeof b - o, " %u=%u", i / 4, v);
      if (o > (int)sizeof b - 18) { lx_log(6, "%s", b); o = 0; }
    }
    if (o) lx_log(6, "%s", b);
    p += tl; } }
static void log_tap(int level, const char *line) {
  static int done; (void)level;
  if (has_text(line, "System error detected") || has_text(line, "Requested to power ON"))
    __atomic_fetch_add(&firmware_reset_seq, 1u, __ATOMIC_ACQ_REL);
  if (!g_wmi_stuck && has_text(line, "wmi command") && has_text(line, "timeout")) g_wmi_stuck = 1;
  if (done || !has_text(line, "MHI_CB_EE_RDDM") || !nw_board || !nw_board->bar) return;
  done = 1;
  const volatile u8 *m = nw_board->bar; u32 bhi = readl(m + 0x28);
  if (bhi >= nw_board->bar_len) bhi = 0x100;
  lx_log(3, "rddm: mhistatus %08x mhictrl %08x ee %08x bhi-status %08x err %08x dbg %08x %08x %08x",
         readl(m + 0x48), readl(m + 0x38), readl(m + bhi + 0x28), readl(m + bhi + 0x2c), readl(m + bhi + 0x30), readl(m + bhi + 0x34),
         readl(m + bhi + 0x38), readl(m + bhi + 0x3c)); }

/* The address of a radio whose firmware reports none (or a random default one): the board's file wlan_mac.bin (text, the address as twelve hex digits after the
 * last '='), else a locally administered address made up once. */
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
void nw_board_mac(u8 *a) {
  static u8 made[6]; static int have;
  const u8 *d; size_t n;
  if (!have && lx_plat->fw_get && !lx_plat->fw_get("wlan_mac.bin", &d, &n)) {
    size_t s = 0; for (size_t i = 0; i < n; i++) if (d[i] == '=') s = i + 1;
    u8 m[6]; size_t k = 0;
    for (size_t i = s; i < n && k < 12; i++) { int v = hexval((char)d[i]); if (v < 0) { if (k) break; continue; } m[k / 2] = (u8)(k & 1 ? m[k / 2] << 4 | v : v); k++; }
    if (k == 12 && is_valid_ether_addr(m)) { memcpy(made, m, 6); have = 1; lx_log(6, "wifi: address from wlan_mac.bin"); }
  }
  if (!have) {
    for (int i = 0; i < 6; i++) made[i] = (u8)(lx_random_u32() ^ lx_now_ms() >> (i * 3));
    made[0] = (made[0] & 0xfe) | 0x02; have = 1; lx_log(4, "wifi: the firmware and the board give no address: a made-up one is used");
  }
  memcpy(a, made, 6); }

void nw_wifi_irq_mode(int delivered) { lx_irq_polling(!delivered); }
void nw_wifi_poll(void) { nw_mainline_poll(); nw_wifi_control_poll(); }
void nw_wifi_irq_pending(uint32_t vectors) {
  if (!nw_board) return;
  while (vectors) {
    unsigned bit = __builtin_ctz(vectors); vectors &= vectors - 1;
    lx_irq_raise(nw_board->irq_base + bit);
  }
}
unsigned nw_wifi_wait_ms(unsigned maximum) {
  if (nw_mainline_pending() || nw_wifi_control_pending()) return 0;
  unsigned bounded = nw_mainline_next_wait_ms(maximum);
  return bounded == 0 ? 0 : lx_next_wait_ms(bounded);
}
void nw_wifi_set_platform(const struct lx_platform *p) { lx_plat = p; }
static spinlock_t g_diag_lock;
static bool g_diag_lock_init;
static char g_diag_summary[512];
static char g_country[3] = "XX";

static bool nw_valid_alpha2(const char *a) {
  return a && a[0] >= 'A' && a[0] <= 'Z' && a[1] >= 'A' && a[1] <= 'Z';
}
static void nw_fmt_alpha2(char out[3], const u8 *src) {
  if (src && src[0] >= 0x20 && src[0] < 0x7f && src[1] >= 0x20 && src[1] < 0x7f) {
    out[0] = (char)src[0]; out[1] = (char)src[1]; out[2] = 0;
  } else {
    out[0] = '-'; out[1] = '-'; out[2] = 0;
  }
}
static void diag_refresh(void) {
  if (!g_hw || !g_diag_lock_init) return;
  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0);
  struct ath12k_base *ab = ar ? ar->ab : NULL;
  struct wiphy *wiphy = g_hw->wiphy;
  if (!ar || !ab || !wiphy) return;
  char reg_cc[3] = "--", ar_cc[3] = "--", new_cc[3] = "--";
  const struct ieee80211_regdomain *rd = rcu_dereference_rtnl(wiphy->regd);
  if (rd) nw_fmt_alpha2(reg_cc, (const u8 *)rd->alpha2);
  nw_fmt_alpha2(ar_cc, ar->alpha2);
  nw_fmt_alpha2(new_cc, ab->new_alpha2);
  unsigned ch2g = 0, ch5g = 0, ch5g_noir = 0, ch6g = 0;
  uint32_t ch149_flags = 0, ch149_orig = 0;
  int ch149_pwr = 0, ch149_regpwr = 0;
  for (int b = 0; b < NUM_NL80211_BANDS; b++) {
    struct ieee80211_supported_band *sb = wiphy->bands[b];
    if (!sb) continue;
    for (int i = 0; i < sb->n_channels; i++) {
      struct ieee80211_channel *c = &sb->channels[i];
      if (c->center_freq == 5745) {
        ch149_flags = c->flags; ch149_orig = c->orig_flags;
        ch149_pwr = c->max_power; ch149_regpwr = c->max_reg_power;
      }
      if (c->flags & IEEE80211_CHAN_DISABLED) continue;
      if (b == NL80211_BAND_2GHZ) ch2g++;
      else if (b == NL80211_BAND_5GHZ) {
        ch5g++;
        if (c->flags & IEEE80211_CHAN_NO_IR) ch5g_noir++;
      } else if (b == NL80211_BAND_6GHZ) ch6g++;
    }
  }
  unsigned bss2g = 0, bss5g = 0, bss149 = 0;
  int best5g_rssi = -200; uint32_t best5g_freq = 0; char best5g_ssid[33] = "";
  const int n = nw_wifi_bss_count();
  for (int i = 0; i < n; i++) {
    struct nw_bss_info b;
    if (nw_wifi_bss_get(i, &b)) continue;
    if (b.freq_mhz >= 4900) {
      bss5g++;
      if (b.freq_mhz == 5745) bss149++;
      if (b.signal_dbm > best5g_rssi) {
        best5g_rssi = b.signal_dbm; best5g_freq = b.freq_mhz;
        size_t sl = b.ssid_len < 32 ? b.ssid_len : 32;
        memcpy(best5g_ssid, b.ssid, sl); best5g_ssid[sl] = 0;
      }
    } else bss2g++;
  }
  char buf[512];
  snprintf(buf, sizeof buf,
           "regd: wiphy=%s ar=%s new11d=%s dfs=%u s11d=%u board_id=0x%x\n"
           "chans: 2g=%u 5g=%u(no_ir=%u) 6g=%u ch149(fl=%x orig=%x pwr=%d reg=%d)\n"
           "scan: bss2g=%u bss5g=%u ch149_bss=%u best5g=%uMHz/%ddBm/%s\n",
           reg_cc, ar_cc, new_cc, (unsigned)ab->dfs_region, (unsigned)ar->state_11d, ab->qmi.target.board_id,
           ch2g, ch5g, ch5g_noir, ch6g, ch149_flags, ch149_orig, ch149_pwr, ch149_regpwr,
           bss2g, bss5g, bss149, best5g_freq, best5g_freq ? best5g_rssi : 0, best5g_freq ? best5g_ssid : "-");
  char cc[3] = "XX";
  if (nw_valid_alpha2(reg_cc)) { cc[0] = reg_cc[0]; cc[1] = reg_cc[1]; }
  else if (nw_valid_alpha2(ar_cc)) { cc[0] = ar_cc[0]; cc[1] = ar_cc[1]; }
  lx_shared_spin_lock(&g_diag_lock);
  snprintf(g_diag_summary, sizeof g_diag_summary, "%s", buf);
  memcpy(g_country, cc, 3);
  lx_shared_spin_unlock(&g_diag_lock);
  nw_awdl_bridge_notify_country(cc);
}
size_t nw_wifi_diag_summary(char *text, size_t size) {
  if (!text || !size) return 0;
  if (!g_diag_lock_init) { text[0] = 0; return 0; }
  lx_shared_spin_lock(&g_diag_lock);
  snprintf(text, size, "%s", g_diag_summary);
  lx_shared_spin_unlock(&g_diag_lock);
  return strlen(text);
}
void nw_wifi_country_get(char cc[3]) {
  if (!cc) return;
  if (!g_diag_lock_init) { cc[0] = 'X'; cc[1] = 'X'; cc[2] = 0; return; }
  lx_shared_spin_lock(&g_diag_lock);
  memcpy(cc, g_country, 3);
  lx_shared_spin_unlock(&g_diag_lock);
}

int nw_wifi_start(const struct lx_platform *p, const struct nw_board *b) {
  lx_plat = p; nw_board = b; ath12k_debug_mask = 0; /* Keep info/warnings and counters; skip HTT/WMI debug formatting in normal traffic. */
  if (!g_diag_lock_init) { spin_lock_init(&g_diag_lock); g_diag_lock_init = true; }
  g_diag_summary[0] = 0; g_country[0] = 'X'; g_country[1] = 'X'; g_country[2] = 0;
  nw_wifi_buffer_pool_configure(12 * 1024 * 1024);
  lx_root_init(); lx_log_tap = log_tap; nw_qrtr_init();
  int r = nw_mainline_init(); if (r) goto fail;
  r = lx_init_cfg80211_init(); if (r) goto fail;
  cfg_started = true;
  r = lx_init_ieee80211_init(); if (r) goto fail;
  mac_started = true;
  r = mhi_init_hook(); if (r) goto fail;
  mhi_started = true;
  r = nw_qrtr_mhi_register(); if (r) goto fail;
  qrtr_started = true;
  nw_wifi_stats.stage = 1;
  r = ath12k_wifi7_pci_init();
  if (r) goto fail;
  pci_started = true; nw_wifi_stats.stage = 2; return 0;
fail:
  nw_wifi_stats.last_err = r; nw_wifi_stop(); lx_log(3, "wifi: driver start failed: %d", r); return r;
}
/* A counter line of any length as log lines of at most 80 characters after the prefix, broken at spaces (a board log keeps about
 * 100 characters of a line). */
static void log_counters(const char *prefix, const char *text) {
  while (*text == ' ') text++;
  while (*text) {
    size_t n = strlen(text);
    if (n > 80) { n = 80; while (n > 1 && text[n] != ' ') n--; }
    lx_log(6, "%s %.*s", prefix, (int)n, text);
    text += n; while (*text == ' ') text++;
  }
}
/* Every 30 s while joined, when frames arrived since the last time: the driver's receive counters (frames per destination ring, error
 * pushes by code, where reo0 counts frames that came without a reorder queue; then the free refill entries, the entries waiting and
 * the frames dropped at the boundary). With the board's diagnostics on and at least 20000 frames in that time the firmware's receive
 * statistics are asked for as well, at most once in two minutes; their answer is logged when it comes. */
static void receive_report(void) {
  static u64 next, next_firmware; static unsigned reported;
  u64 now = lx_now_ms(); if (now < next) return;
  next = now + 30000;
  struct nw_wifi_status state; nw_wifi_status_get(&state);
  unsigned frames = nw_wifi_stats.frames, moved = frames - reported; reported = frames;
  if (state.state != NW_STA_UP || !moved) return;
  char text[240]; nw_wifi_rx_state(text, sizeof text);
  char *rings = strchr(text, ';'); if (rings) *rings++ = 0;
  log_counters("wifi: rx", text); if (rings) log_counters("wifi: rx rings", rings);
  if (nw_board && nw_board->diagnostics && moved >= 20000 && now >= next_firmware) { next_firmware = now + 120000; nw_wifi_htt_stats(2); }
}
/* MHI M3 / WoW across platform sleep (nw_abi.h nw_wifi_m3_request). The handshakes are ath12k wow.c's: WMI WoW enable until HTC
 * suspend completes, interrupts off, ath12k_hif_suspend (M3); ath12k_hif_resume (M0), interrupts on, WoW wakeup indication. With
 * the station kept it also arms the keepalive and hardware filter wow.c sets around ath12k_wow_op_suspend, runs while the link
 * stays up, and clears them on resume. MHI stays in M3 during platform sleep instead of waking a firmware that was left at M0. */
extern int ath12k_mac_vif_set_keepalive(struct ath12k_link_vif *arvif,
                                        enum wmi_sta_keepalive_method method, u32 interval);
extern int ath12k_mac_wait_tx_complete(struct ath12k *ar);
static int m3_request;   /* 1 M3 enter, 2 M3 leave, 3 WoW enter, 4 WoW leave, 0 none */
static int m3_state;     /* NW_M3_* or a negative errno */
static volatile uint32_t wow_keep_suspended;
static volatile uint32_t wow_reset_seq_at_suspend;
static uint32_t wow_arp_addrs[2];
static volatile uint32_t wow_arp_count;
static uint8_t wow_ipv6_addrs[WMI_IPV6_MAX_COUNT][16];
static volatile uint32_t wow_ipv6_count;
static volatile uint32_t wow_events = 0;
static volatile uint32_t wow_events_armed;
static volatile uint32_t wow_features = NW_WIFI_WOW_FEATURES_DEFAULT;
static volatile uint32_t wow_features_armed = NW_WIFI_WOW_FEATURES_DEFAULT;
void nw_wifi_set_wow_events(uint32_t events) {
  __atomic_store_n(&wow_events, events & NW_WIFI_WOW_EVENT_MASK, __ATOMIC_RELEASE);
}
void nw_wifi_set_wow_features(uint32_t features) {
  __atomic_store_n(&wow_features, features & NW_WIFI_WOW_FEATURES_MASK, __ATOMIC_RELEASE);
}
void nw_wifi_set_arp_addresses(const uint32_t *addrs, unsigned count) {
  if (count > 2) count = 2;
  if (!addrs) count = 0;
  for (unsigned i = 0; i < count; i++) wow_arp_addrs[i] = addrs[i];
  __atomic_store_n(&wow_arp_count, count, __ATOMIC_RELEASE);
}
void nw_wifi_set_ipv6_addresses(const uint8_t *addrs, unsigned count) {
  if (count > WMI_IPV6_MAX_COUNT) count = WMI_IPV6_MAX_COUNT;
  if (!addrs) count = 0;
  for (unsigned i = 0; i < count; i++) memcpy(wow_ipv6_addrs[i], addrs + i * 16, 16);
  __atomic_store_n(&wow_ipv6_count, count, __ATOMIC_RELEASE);
}
int nw_wifi_m3_request(int enter) {
  const int request = enter == 2 ? 3 : enter == 3 ? 4 : enter ? 1 : 2;
  __atomic_store_n(&m3_state, NW_M3_BUSY, __ATOMIC_RELEASE);
  __atomic_store_n(&m3_request, request, __ATOMIC_RELEASE);
  return 0;
}
int nw_wifi_m3_state(void) { return __atomic_load_n(&m3_state, __ATOMIC_ACQUIRE); }
static int m3_wow_enable(struct ath12k *ar) {
  struct ath12k_base *ab = ar->ab;
  clear_bit(ATH12K_FLAG_HTC_SUSPEND_COMPLETE, &ab->dev_flags);
  /* the firmware may be busy and answer NACK_SUSPEND: up to 10 tries, 200 ms apart */
  for (int i = 0; i < 10; i++) {
    reinit_completion(&ab->htc_suspend);
    int r = ath12k_wmi_wow_enable(ar);
    if (r) return r;
    if (!wait_for_completion_timeout(&ab->htc_suspend, 3 * HZ)) return -ETIMEDOUT;
    if (test_bit(ATH12K_FLAG_HTC_SUSPEND_COMPLETE, &ab->dev_flags)) return 0;
    lx_delay_ms(200);
  }
  return -ETIMEDOUT;
}
static int m3_wow_wakeup(struct ath12k *ar) {
  const uint32_t seq = __atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE);
  reinit_completion(&ar->ab->wow.wakeup_completed);
  int r = ath12k_wmi_wow_host_wakeup_ind(ar);
  if (r) return r;
  for (int i = 0; i < 30; i++) {
    if (wait_for_completion_timeout(&ar->ab->wow.wakeup_completed, HZ / 10)) return 0;
    if (__atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE) != seq) return -EIO;
  }
  return -ETIMEDOUT;
}
static void m3_leave(struct ath12k *ar) {
  ath12k_hif_resume(ar->ab);
  ath12k_hif_ce_irq_enable(ar->ab);
  ath12k_hif_irq_enable(ar->ab);
}
static int m3_run(int enter) {
  struct ath12k *ar = g_hw ? ath12k_ah_to_ar(g_hw->priv, 0) : NULL;
  if (!ar) return -ENODEV;
  struct mhi_controller *mhi = ath12k_pci_priv(ar->ab)->mhi_ctrl;
  if (!enter) {
    if (mhi->dev_state != MHI_STATE_M3) return NW_M3_AWAKE;
    m3_leave(ar);
    int r = m3_wow_wakeup(ar);
    lx_log(6, "wifi: MHI M3 left, state %d, wakeup %d", mhi->dev_state, r);
    return r ? r : NW_M3_AWAKE;
  }
  int r = m3_wow_enable(ar);
  if (r) { lx_log(4, "wifi: firmware refused the host suspend: %d", r); return r; }
  ath12k_hif_irq_disable(ar->ab);
  ath12k_hif_ce_irq_disable(ar->ab);
  ath12k_hif_suspend(ar->ab);
  if (mhi->dev_state != MHI_STATE_M3) {
    lx_log(4, "wifi: MHI stayed in state %d, not M3", mhi->dev_state);
    m3_leave(ar); (void)m3_wow_wakeup(ar);
    return -EIO;
  }
  lx_log(6, "wifi: MHI in M3");
  return NW_M3_SUSPENDED;
}
/* Keep-association WoW suspend: unlike the radio-off M3 above, the station, its interface and the association stay up. The
 * firmware is told the host suspends while it keeps the link (ARP + GTK rekey offload, hardware multicast filter and null-frame
 * keepalive like wow.c), then MHI enters M3 and host interrupts are masked. Resume reverses the order and fetches the replay
 * counter the firmware advanced during a GTK rekey. */
static void wow_keep_protocol_offload(struct ath12k *ar, bool enable, uint32_t features) {
  struct ath12k_link_vif *arvif;
  list_for_each_entry(arvif, &ar->arvifs, list) {
    if (arvif != &arvif->ahvif->deflink) continue;
    if (arvif->ahvif->vdev_type != WMI_VDEV_TYPE_STA) continue;
    if (!arvif->is_up) continue;
    uint32_t n4 = __atomic_load_n(&wow_arp_count, __ATOMIC_ACQUIRE);
    uint32_t n6 = __atomic_load_n(&wow_ipv6_count, __ATOMIC_ACQUIRE);
    if (n4 > 2) n4 = 2;
    if (n6 > WMI_IPV6_MAX_COUNT) n6 = WMI_IPV6_MAX_COUNT;
    if (features & NW_WIFI_WOW_FEATURE_ARP_NS) {
      if (n4 || n6) {
        struct wmi_arp_ns_offload_arg offload = {};
        memcpy(offload.mac_addr, arvif->ahvif->vif->addr, ETH_ALEN);
        for (uint32_t i = 0; i < n4; i++) memcpy(offload.ipv4_addr[i], &wow_arp_addrs[i], 4);
        for (uint32_t i = 0; i < n6; i++) {
          memcpy(offload.ipv6_addr[i], wow_ipv6_addrs[i], 16);
          offload.self_ipv6_addr[i][0] = 0xff;
          offload.self_ipv6_addr[i][1] = 0x02;
          offload.self_ipv6_addr[i][11] = 0x01;
          offload.self_ipv6_addr[i][12] = 0xff;
          memcpy(&offload.self_ipv6_addr[i][13], &wow_ipv6_addrs[i][13], 3);
          offload.ipv6_type[i] = WMI_IPV6_UC_TYPE;
        }
        offload.ipv4_count = n4;
        offload.ipv6_count = n6;
        int r = ath12k_wmi_arp_ns_offload(ar, arvif, &offload, enable);
        if (r) lx_log(4, "wifi: wow arp/ns offload %s vdev %u: %d", enable ? "enable" : "disable", arvif->vdev_id, r);
        else lx_log(6, "wifi: wow arp/ns offload %s vdev %u (v4 %u v6 %u)", enable ? "enabled" : "disabled", arvif->vdev_id, n4, n6);
      } else if (enable) lx_log(6, "wifi: wow arp/ns offload skipped (no IPv4/IPv6)");
    } else if (enable) lx_log(6, "wifi: wow arp/ns offload disabled by features");
    if (features & NW_WIFI_WOW_FEATURE_GTK_REKEY) {
      if (arvif->rekey_data.enable_offload) {
        if (!enable) {
          int r = ath12k_wmi_gtk_rekey_getinfo(ar, arvif);
          if (r) lx_log(4, "wifi: wow gtk getinfo vdev %u: %d", arvif->vdev_id, r);
        }
        int r = ath12k_wmi_gtk_rekey_offload(ar, arvif, enable);
        if (r) lx_log(4, "wifi: wow gtk offload %s vdev %u: %d", enable ? "enable" : "disable", arvif->vdev_id, r);
        else lx_log(6, "wifi: wow gtk offload %s vdev %u", enable ? "enabled" : "disabled", arvif->vdev_id);
      } else if (enable) lx_log(6, "wifi: wow gtk offload skipped (no rekey data)");
    } else if (enable) lx_log(6, "wifi: wow gtk offload disabled by features");
  }
}
static void wow_keep_hw_filter(struct ath12k *ar, bool enable, uint32_t features) {
  if (!(features & NW_WIFI_WOW_FEATURE_HW_FILTER)) return;
  struct ath12k_link_vif *arvif;
  list_for_each_entry(arvif, &ar->arvifs, list) {
    if (arvif != &arvif->ahvif->deflink) continue;
    if (arvif->ahvif->vdev_type != WMI_VDEV_TYPE_STA || !arvif->is_up) continue;
    struct wmi_hw_data_filter_arg arg = {};
    arg.vdev_id = arvif->vdev_id;
    arg.enable = enable;
    arg.hw_filter_bitmap = enable ? WMI_HW_DATA_FILTER_DROP_NON_ICMPV6_MC : 0u;
    int r = ath12k_wmi_hw_data_filter_cmd(ar, &arg);
    if (r) lx_log(4, "wifi: wow filter vdev %u %s: %d", arvif->vdev_id, enable ? "set" : "clear", r);
  }
}
static void wow_keep_keepalive(struct ath12k *ar, bool enable, uint32_t features) {
  if (!(features & NW_WIFI_WOW_FEATURE_KEEPALIVE)) return;
  struct ath12k_link_vif *arvif;
  list_for_each_entry(arvif, &ar->arvifs, list) {
    if (arvif != &arvif->ahvif->deflink) continue;
    if (arvif->ahvif->vdev_type != WMI_VDEV_TYPE_STA || !arvif->is_up) continue;
    int r = ath12k_mac_vif_set_keepalive(arvif, WMI_STA_KEEPALIVE_METHOD_NULL_FRAME,
        enable ? WMI_STA_KEEPALIVE_INTERVAL_DEFAULT : WMI_STA_KEEPALIVE_INTERVAL_DISABLE);
    if (r) lx_log(4, "wifi: wow keepalive vdev %u %s: %d", arvif->vdev_id, enable ? "set" : "clear", r);
  }
}
static uint32_t wow_keep_event_mask(uint32_t events) {
  uint32_t mask = 0;
  if (events & NW_WIFI_WOW_EVENT_DISCONNECT)
    mask |= (1u << WOW_BMISS_EVENT) | (1u << WOW_DEAUTH_RECVD_EVENT) |
            (1u << WOW_DISASSOC_RECVD_EVENT) | (1u << WOW_CSA_IE_EVENT);
  if (events & NW_WIFI_WOW_EVENT_MAGIC_PKT)
    mask |= (1u << WOW_MAGIC_PKT_RECVD_EVENT);
  if (events & NW_WIFI_WOW_EVENT_GTK_REKEY_FAILURE)
    mask |= (1u << WOW_GTK_ERR_EVENT);
  return mask;
}
static void wow_keep_wakeup_events(struct ath12k *ar, bool enable) {
  struct ath12k_link_vif *arvif;
  if (enable) {
    uint32_t mask = wow_keep_event_mask(__atomic_load_n(&wow_events, __ATOMIC_ACQUIRE));
    __atomic_store_n(&wow_events_armed, mask, __ATOMIC_RELEASE);
    if (!mask) {
      lx_log(6, "wifi: wow wake events skipped (none requested)");
      return;
    }
    list_for_each_entry(arvif, &ar->arvifs, list) {
      if (arvif != &arvif->ahvif->deflink) continue;
      if (arvif->ahvif->vdev_type != WMI_VDEV_TYPE_STA || !arvif->is_up) continue;
      unsigned armed = 0;
      for (int i = 0; i < WOW_EVENT_MAX; i++) {
        if (!(mask & (1u << i))) continue;
        int r = ath12k_wmi_wow_add_wakeup_event(ar, arvif->vdev_id, i, 1);
        if (r) lx_log(4, "wifi: wow wake event %s vdev %u enable: %d", wow_wakeup_event(i), arvif->vdev_id, r);
        else armed++;
      }
      lx_log(6, "wifi: wow wake events set vdev %u mask 0x%x armed %u", arvif->vdev_id, mask, armed);
    }
  } else {
    uint32_t mask = __atomic_exchange_n(&wow_events_armed, 0u, __ATOMIC_ACQ_REL);
    if (!mask) return;
    list_for_each_entry(arvif, &ar->arvifs, list) {
      if (arvif != &arvif->ahvif->deflink) continue;
      if (arvif->ahvif->vdev_type != WMI_VDEV_TYPE_STA || !arvif->is_up) continue;
      unsigned cleared = 0;
      for (int i = 0; i < WOW_EVENT_MAX; i++) {
        if (!(mask & (1u << i))) continue;
        int r = ath12k_wmi_wow_add_wakeup_event(ar, arvif->vdev_id, i, 0);
        if (r) lx_log(4, "wifi: wow wake event %s vdev %u disable: %d", wow_wakeup_event(i), arvif->vdev_id, r);
        else cleared++;
      }
      lx_log(6, "wifi: wow wake events cleared vdev %u mask 0x%x cleared %u", arvif->vdev_id, mask, cleared);
    }
  }
}
static void wow_keep_sta_config(struct ath12k *ar, bool enable) {
  uint32_t features;
  if (enable) {
    features = __atomic_load_n(&wow_features, __ATOMIC_ACQUIRE) & NW_WIFI_WOW_FEATURES_MASK;
    __atomic_store_n(&wow_features_armed, features, __ATOMIC_RELEASE);
    lx_log(6, "wifi: wow features 0x%x", features);
    wow_keep_wakeup_events(ar, true);
    wow_keep_protocol_offload(ar, true, features);
    wow_keep_hw_filter(ar, true, features);
    wow_keep_keepalive(ar, true, features);
  } else {
    features = __atomic_load_n(&wow_features_armed, __ATOMIC_ACQUIRE);
    wow_keep_hw_filter(ar, false, features);
    wow_keep_protocol_offload(ar, false, features);
    wow_keep_keepalive(ar, false, features);
    wow_keep_wakeup_events(ar, false);
  }
  lx_log(6, "wifi: wow station config %s done", enable ? "set" : "clear");
}
static int wow_keep_enable(struct ath12k *ar) {
  struct ath12k_base *ab = ar->ab;
  clear_bit(ATH12K_FLAG_HTC_SUSPEND_COMPLETE, &ab->dev_flags);
  for (int i = 0; i < 4; i++) {
    reinit_completion(&ab->htc_suspend);
    int r = ath12k_wmi_wow_enable(ar);
    if (r) return r;
    if (!wait_for_completion_timeout(&ab->htc_suspend, HZ)) return -ETIMEDOUT;
    if (test_bit(ATH12K_FLAG_HTC_SUSPEND_COMPLETE, &ab->dev_flags)) return 0;
    lx_delay_ms(100);
  }
  return -ETIMEDOUT;
}
static int wow_keep_enter(void) {
  struct ath12k *ar = g_hw ? ath12k_ah_to_ar(g_hw->priv, 0) : NULL;
  if (!ar) return -ENODEV;
  struct mhi_controller *mhi = ath12k_pci_priv(ar->ab)->mhi_ctrl;
  lx_log(6, "wifi: wow suspend start, mhi state %d", mhi->dev_state);
  int tx = ath12k_mac_wait_tx_complete(ar);
  if (tx) lx_log(4, "wifi: wow tx drain returned %d", tx);
  wow_keep_sta_config(ar, true);
  int r = wow_keep_enable(ar);
  if (r) {
    lx_log(4, "wifi: wow enable failed: %d", r);
    wow_keep_sta_config(ar, false);
    return r;
  }
  ath12k_hif_irq_disable(ar->ab);
  ath12k_hif_ce_irq_disable(ar->ab);
  r = ath12k_hif_suspend(ar->ab);
  if (r || mhi->dev_state != MHI_STATE_M3) {
    lx_log(4, "wifi: wow hif suspend failed: %d, mhi state %d", r, mhi->dev_state);
    m3_leave(ar);
    (void)m3_wow_wakeup(ar);
    wow_keep_sta_config(ar, false);
    return r ? r : -EIO;
  }
  __atomic_store_n(&wow_reset_seq_at_suspend, __atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
  __atomic_store_n(&wow_keep_suspended, 1u, __ATOMIC_RELEASE);
  lx_log(6, "wifi: wow suspended, mhi state %d", mhi->dev_state);
  return NW_M3_SUSPENDED;
}
/* The firmware can stop answering after a long WoW sleep: MHI does not return to M0 or the WoW wakeup
 * indication is never confirmed.  The station then still scans but cannot associate until the chip is
 * reset.  Queue the same crash recovery a firmware RAM dump uses (ath12k_core_reset), first clearing
 * the suspend state bit a failed resume leaves behind so its power-down step can run. */
static void wow_keep_recover(struct ath12k *ar, const char *why) {
  struct ath12k_base *ab = ar->ab;
  struct ath12k_pci *ab_pci = ath12k_pci_priv(ab);
  struct mhi_controller *mhi = ab_pci->mhi_ctrl;
  lx_log(4, "wifi: wow resume failed (%s), resetting firmware (mhi %d dev %d pm %u)", why,
         (int)mhi_get_mhi_state(mhi), mhi->dev_state, mhi->pm_state);
  clear_bit(ATH12K_MHI_SUSPEND, &ab_pci->mhi_state);
  set_bit(ATH12K_FLAG_CRASH_FLUSH, &ab->dev_flags);
  set_bit(ATH12K_FLAG_RECOVERY, &ab->dev_flags);
  queue_work(ab->workqueue_aux, &ab->reset_work);
}
static bool mhi_awake_state(enum mhi_state state) {
  return state == MHI_STATE_M0 || state == MHI_STATE_M1 || state == MHI_STATE_M2;
}
/* Like ath11k_mhi_resume: a device that left M3 on its own is still functional, while the normal
 * mhi_pm_resume refuses it ("Resuming from non M3 state") and leaves the host side suspended. */
static int m3_force_resume(struct ath12k *ar, struct mhi_controller *mhi) {
  struct ath12k_pci *ab_pci = ath12k_pci_priv(ar->ab);
  int r = mhi_pm_resume_force(mhi);
  if (r) return r;
  clear_bit(ATH12K_MHI_SUSPEND, &ab_pci->mhi_state);
  ath12k_hif_ce_irq_enable(ar->ab);
  ath12k_hif_irq_enable(ar->ab);
  return 0;
}
static int wow_keep_leave(void) {
  struct ath12k *ar = g_hw ? ath12k_ah_to_ar(g_hw->priv, 0) : NULL;
  if (!ar) return -ENODEV;
  struct ath12k_pci *ab_pci = ath12k_pci_priv(ar->ab);
  struct mhi_controller *mhi = ab_pci->mhi_ctrl;
  const bool was_suspended = __atomic_exchange_n(&wow_keep_suspended, 0u, __ATOMIC_ACQ_REL) != 0u;
  const uint32_t reset_seq = was_suspended
      ? __atomic_load_n(&wow_reset_seq_at_suspend, __ATOMIC_ACQUIRE)
      : __atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE);
  if (mhi->dev_state != MHI_STATE_M3) {
    lx_log(4, "wifi: wow resume without M3, mhi state %d (suspended %d)", mhi->dev_state, was_suspended);
    if (was_suspended && __atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE) != reset_seq) {
      lx_log(4, "wifi: wow resume interrupted by firmware reset");
      return -EIO;
    }
    if (!was_suspended || mhi_awake_state(mhi->dev_state)) return NW_M3_AWAKE;
  } else {
    m3_leave(ar);
  }
  const enum mhi_state live = mhi_get_mhi_state(mhi);
  if (test_bit(ATH12K_MHI_SUSPEND, &ab_pci->mhi_state) || !mhi_awake_state(live)) {
    int fr = m3_force_resume(ar, mhi);
    if (fr) {
      lx_log(4, "wifi: forced MHI resume failed: %d (live %d dev %d pm %u)", fr, (int)live, mhi->dev_state, mhi->pm_state);
      if (__atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE) != reset_seq) {
        lx_log(4, "wifi: wow resume interrupted by firmware reset");
        return -EIO;
      }
      wow_keep_recover(ar, "MHI resume failed");
      return -EIO;
    }
    lx_log(6, "wifi: forced MHI resume ok (live %d dev %d)", (int)mhi_get_mhi_state(mhi), mhi->dev_state);
  }
  int r = m3_wow_wakeup(ar);
  if (r) {
    lx_log(4, "wifi: wow wakeup failed: %d (live %d dev %d pm %u)", r, (int)mhi_get_mhi_state(mhi), mhi->dev_state, mhi->pm_state);
    if (__atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE) != reset_seq) {
      lx_log(4, "wifi: wow resume interrupted by firmware reset (seq %u -> %u)", reset_seq,
             __atomic_load_n(&firmware_reset_seq, __ATOMIC_ACQUIRE));
      return r;
    }
    wow_keep_recover(ar, "wakeup not confirmed");
    return r;
  }
  wow_keep_sta_config(ar, false);
  lx_log(6, "wifi: wow resumed (wakeup 0, mhi state %d)", mhi->dev_state);
  return NW_M3_AWAKE;
}

/* Returns nonzero while traffic moves (frames arrived or frames wait to be sent): the board then calls again at once instead of sleeping.
 * lx_pump's own result is no guide, every handler is offered a look on each call. */
int nw_wifi_step(void) {
  const int m3 = __atomic_exchange_n(&m3_request, 0, __ATOMIC_ACQ_REL);
  if (m3) {
    const int r = m3 == 3 ? wow_keep_enter() : m3 == 4 ? wow_keep_leave() : m3_run(m3 == 1);
    __atomic_store_n(&m3_state, r, __ATOMIC_RELEASE);
    if (m3 == 3 && r == NW_M3_SUSPENDED) return 0;
  }
  if (__atomic_load_n(&wow_keep_suspended, __ATOMIC_ACQUIRE) != 0u) return 0;
  static unsigned last_frames; nw_wifi_control_poll(); lx_pump(); nw_mainline_run(); wmi_stuck();
  static u64 next_signal;
  if (g_hw && lx_now_ms() >= next_signal) {
    next_signal = lx_now_ms() + 1000;
    char link[128]; nw_wifi_link_state(link, sizeof(link));
    diag_refresh();
    receive_report();
  }
  const unsigned f = nw_wifi_stats.frames; const int moved = f != last_frames; last_frames = f;
  return moved || nw_mainline_pending() || nw_wifi_control_pending() || lx_next_wait_ms(1000) == 0; }
void nw_wifi_stop(void) {
  nw_mainline_shutdown(); nw_wifi_control_shutdown();
  if (pci_started) {
    /* The cold-sleep path cuts the WCN rails right after this returns, so the
     * firmware does not need to answer a QMI mode-off (which waits 10 s). */
    if (g_hw) {
      struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0);
      if (ar && ar->ab) set_bit(ATH12K_FLAG_CRASH_FLUSH, &ar->ab->dev_flags);
    }
    ath12k_wifi7_pci_exit(); pci_started = false;
  }
  if (qrtr_started) { nw_qrtr_mhi_unregister(); qrtr_started = false; }
  if (mhi_started) { bus_unregister(&mhi_bus_type); mhi_started = false; }
  if (mac_started) { lx_exit_ieee80211_exit(); mac_started = false; }
  if (cfg_started) { lx_exit_cfg80211_exit(); cfg_started = false; }
  g_hw = NULL; nw_wifi_buffer_pool_configure(0);
}
