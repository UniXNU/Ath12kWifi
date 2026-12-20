/* Board requests/status and Ethernet ownership. Wireless state is exclusively
 * cfg80211/mac80211; password authentication is exclusively wpa_supplicant. */
#include "lx_pci.h"
#include <net/mac80211.h>
#include "cfg80211/core.h"
#include "nw_mainline.h"
#include "nw_cfg80211_control.h"
#include "nw_events.h"
#include "nw_p2p_awdl.h"
#include "nw_awdl_bridge.h"

#define UI_BSS_MAX 128
static spinlock_t boundary_lock;
static struct nw_wifi_status status;
static struct nw_bss_info *bsses;
static unsigned bss_count, rx_drops;
static struct nw_wifi_channel *channels_snap;
static unsigned channel_snap_count;
static char reg_alpha2[3] = "00";
static u64 next_chan_refresh;
static uint32_t last_chan_sig;
/* When each held network was last heard, in ms of the clock that counts sleep: its age is taken from this at the read.
 * cfg80211 stamps a frame with jiffies, which stand still while the system sleeps. The lead of the sleep-counting clock
 * over jiffies is kept for the last few wakes, so a frame from before a sleep is as old as that sleep and more.
 * cfg80211 keeps every network it has heard, the oldest first; one not heard for HELD_MS when a scan ends is not held,
 * so the networks in range find a place among the UI_BSS_MAX. */
#define HELD_MS 120000
#define WAKES_MAX 8
#define WAKE_LEAD_MS 1000 /* the two clocks are read one after the other; less than this is not a sleep */
static u64 bss_heard[UI_BSS_MAX];
static struct { u64 since; s64 lead; } wakes[WAKES_MAX];
static unsigned wake_count;
static s64 lead_before; /* the lead before wakes[0] */
static s64 clock_lead(u64 now) { return (s64)(lx_boottime_ns() / 1000000ULL) - (s64)now; }
static void note_wake(void) {
  u64 now = lx_now_ms(); s64 lead = clock_lead(now);
  if (lead - (wake_count ? wakes[wake_count - 1].lead : lead_before) < WAKE_LEAD_MS) return;
  if (wake_count == WAKES_MAX) { lead_before = wakes[0].lead; memmove(wakes, wakes + 1, (--wake_count) * sizeof(wakes[0])); }
  wakes[wake_count].since = now; wakes[wake_count++].lead = lead;
}
static u64 heard_at(unsigned long stamp) {
  s64 lead = lead_before;
  for (unsigned i = 0; i < wake_count && wakes[i].since <= stamp; i++) lead = wakes[i].lead;
  return (u64)((s64)stamp + lead);
}
struct ui_request { unsigned operation, frequency; u8 ssid[32], ssid_length, bssid[6], has_bssid; char password[64]; u8 password_length, enabled, external_eap;
                   u32 scan_frequencies[NW_WIFI_SCAN_FREQUENCIES_MAX]; u8 scan_frequency_count; };
static struct ui_request ui;
static struct ui_request queued_scan;
static struct { bool pending, enabled; unsigned revision; } radio;
static u64 scan_deadline;
static bool scan_waiting, active_scan_unscoped;
static u64 join_deadline;
static bool join_waiting;
static bool external_eap_active;
static u8 pending_pmk[32];
static u8 pending_pmk_len;
#define NW_TX_RING_SLOTS 2048u
#define NW_TX_RING_MASK  (NW_TX_RING_SLOTS - 1u)
#define NW_TX_MAX_BYTES  (4u * 1024u * 1024u)
struct tx_slot {
  unsigned length, epoch;
  u32 csum_flags;
  u8 is_eapol;
  void *context;
  nw_packet_reader reader;
  void (*release)(void *);
  u8 *copy;
};
static struct tx_slot *tx_ring;
static unsigned tx_head, tx_tail, tx_count, tx_bytes, epoch;
static unsigned tx_max_packets = NW_TX_RING_SLOTS, tx_max_bytes = NW_TX_MAX_BYTES;
static unsigned tx_peak_packets, tx_peak_bytes;
static u64 tx_enqueued, tx_dequeued, tx_refused_down, tx_refused_full, tx_batches, tx_batch_packets;
static bool stopping;
static bool teardown_active;
static bool scan_ack_pending;
static struct nw_vdev_table p2p_vdevs;
static struct nw_sta_coex_state p2p_coex;
static struct nw_roc_engine p2p_roc;
static enum nw_roc_end_reason p2p_preempt_reason;
#define NW_STA_ACTIVITY_WINDOW_MS    250u
#define NW_STA_ACTIVITY_HOLD_MS      1000u
#define NW_STA_INTERACTIVE_THRESHOLD 2u
#define NW_STA_ACTIVITY_THRESHOLD    16u
#define NW_STA_BULK_THRESHOLD        500u
static u64 sta_tx_frames;
static u64 sta_activity_window_ms;
static u64 sta_activity_sample_frames;
static u64 sta_interactive_until_ms;
static u64 sta_high_throughput_until_ms;
static u64 sta_bulk_throughput_until_ms;
static struct work_struct transmit_work;
static u8 g_passive_11d_cc[2];
__attribute__((weak)) void ath12k_nw_apply_country(struct ieee80211_hw *hw, const u8 alpha2[2]) {
  (void)hw; (void)alpha2;
}
static void apply_country_from_scan(struct net_device *dev) {
  if (!dev || !dev->ieee80211_ptr || !dev->ieee80211_ptr->wiphy || g_passive_11d_cc[0]) return;
  struct ieee80211_hw *hw = wiphy_to_ieee80211_hw(dev->ieee80211_ptr->wiphy);
  if (!hw) return;
  u8 cc[2] = {0, 0};
  int best = -200;
  lx_shared_spin_lock(&boundary_lock);
  for (unsigned i = 0; i < bss_count; i++) {
    const struct nw_bss_info *b = &bsses[i];
    if (b->signal_dbm <= best) continue;
    for (unsigned o = 0; o + 2 <= b->ie_len && o + 2 + b->ie[o + 1] <= b->ie_len; o += 2 + b->ie[o + 1]) {
      if (b->ie[o] == WLAN_EID_COUNTRY && b->ie[o + 1] >= 2 &&
          b->ie[o + 2] >= 'A' && b->ie[o + 2] <= 'Z' &&
          b->ie[o + 3] >= 'A' && b->ie[o + 3] <= 'Z' &&
          !(b->ie[o + 2] == 'X' && b->ie[o + 3] == 'X')) {
        cc[0] = b->ie[o + 2]; cc[1] = b->ie[o + 3]; best = b->signal_dbm; break;
      }
    }
  }
  lx_shared_spin_unlock(&boundary_lock);
  if (cc[0] && cc[1]) {
    g_passive_11d_cc[0] = cc[0]; g_passive_11d_cc[1] = cc[1];
    ath12k_nw_apply_country(hw, cc);
  }
}
static void transmit(void);
static void transmit_run(struct work_struct *work) {
  (void)work; transmit(); nw_mainline_poll();
}

static void sync_p2p_coex_locked(void) {
  struct net_device *primary_dev = nw_cfg80211_primary();
  bool hw_scanning = primary_dev && primary_dev->ieee80211_ptr && primary_dev->ieee80211_ptr->wiphy &&
                     READ_ONCE(wiphy_to_rdev(primary_dev->ieee80211_ptr->wiphy)->scan_req) != NULL;
  p2p_coex.radio_enabled = radio.enabled && !radio.pending && !stopping;
  p2p_coex.sleeping = stopping || !radio.enabled || radio.pending;
  p2p_coex.scanning = scan_waiting || hw_scanning || status.state == NW_STA_SCANNING;
  p2p_coex.authenticating = join_waiting || teardown_active ||
      ui.operation == NW_CONTROL_DISCONNECT_REQUEST ||
      (status.state >= NW_STA_AUTH && status.state < NW_STA_UP);
  p2p_coex.connected = status.state == NW_STA_UP;
  p2p_coex.home_freq_mhz = status.state == NW_STA_UP ? status.freq_mhz : 0u;
  if (p2p_coex.connected) {
    u64 now_ms = lx_now_ms();
    u64 total_frames = (u64)READ_ONCE(nw_wifi_stats.frames) + sta_tx_frames;
    u64 delta = total_frames >= sta_activity_sample_frames ? (total_frames - sta_activity_sample_frames) : 0ULL;
    if (delta >= NW_STA_INTERACTIVE_THRESHOLD)
      sta_interactive_until_ms = now_ms + NW_STA_ACTIVITY_HOLD_MS;
    if (delta >= NW_STA_ACTIVITY_THRESHOLD)
      sta_high_throughput_until_ms = now_ms + NW_STA_ACTIVITY_HOLD_MS;
    if (delta >= NW_STA_BULK_THRESHOLD)
      sta_bulk_throughput_until_ms = now_ms + NW_STA_ACTIVITY_HOLD_MS;
    if (sta_activity_window_ms == 0 || now_ms < sta_activity_window_ms ||
        now_ms - sta_activity_window_ms >= NW_STA_ACTIVITY_WINDOW_MS) {
      sta_activity_window_ms = now_ms;
      sta_activity_sample_frames = total_frames;
    }
    p2p_coex.sta_active = sta_interactive_until_ms > now_ms;
    p2p_coex.high_throughput = sta_high_throughput_until_ms > now_ms;
    p2p_coex.bulk_throughput = sta_bulk_throughput_until_ms > now_ms;
  } else {
    sta_interactive_until_ms = 0;
    sta_high_throughput_until_ms = 0;
    sta_bulk_throughput_until_ms = 0;
    p2p_coex.sta_active = false;
    p2p_coex.high_throughput = false;
    p2p_coex.bulk_throughput = false;
  }
  nw_vdev_set_primary_state(&p2p_vdevs, p2p_coex.connected, p2p_coex.home_freq_mhz);
}

static void before_radio_stop(void) {
  nw_awdl_bridge_quiesce_p2p_device(NW_ROC_END_PREEMPT_SLEEP);
}

static void before_begin_attempt(void) {
  nw_awdl_bridge_quiesce_p2p_device(NW_ROC_END_PREEMPT_ROAM);
  if (p2p_roc.state != NW_ROC_IDLE)
    (void)nw_roc_preempt(&p2p_roc, NW_ROC_END_PREEMPT_ROAM);
}

static void before_sta_scan(void) {
  nw_awdl_bridge_preempt_roc(NW_ROC_END_PREEMPT_SCAN);
}

static void request_p2p_preempt_locked(enum nw_roc_end_reason reason) {
  if (p2p_roc.state == NW_ROC_IDLE) return;
  if (p2p_preempt_reason == NW_ROC_END_NONE || reason == NW_ROC_END_PREEMPT_SLEEP)
    p2p_preempt_reason = reason;
}

static int status_result(int result) {
  switch (result) {
  case NW_CONTROL_OK: return NW_RES_OK;
  case NW_CONTROL_AUTH_FAILED: return NW_RES_BAD_KEY;
  case NW_CONTROL_TIMED_OUT: return NW_RES_TIMEOUT;
  case NW_CONTROL_NOT_FOUND: return NW_RES_NOT_FOUND;
  case NW_CONTROL_UNSUPPORTED: return NW_RES_UNSUPPORTED;
  default: return NW_RES_FAILED;
  }
}
static void scan_snapshot(struct net_device *dev) {
  struct cfg80211_registered_device *rdev = wiphy_to_rdev(dev->ieee80211_ptr->wiphy);
  struct cfg80211_internal_bss *entry;
  rcu_read_lock(); spin_lock_bh(&rdev->bss_lock);
  cfg80211_bss_expire(rdev);
  lx_shared_spin_lock(&boundary_lock);
  bss_count = 0;
  u64 now = lx_boottime_ns() / 1000000ULL;
  list_for_each_entry(entry, &rdev->bss_list, list) {
    const struct cfg80211_bss_ies *ies = rcu_dereference(entry->pub.ies);
    if (!ies || !entry->pub.channel) continue;
    /* The joined network always has a place: the last one when the list is full. */
    bool joined = status.state >= NW_STA_AUTH && ether_addr_equal(entry->pub.bssid, status.bssid);
    u64 heard = heard_at(entry->ts);
    if (!joined && (bss_count == UI_BSS_MAX || (now > heard && now - heard > HELD_MS))) continue;
    unsigned place = bss_count == UI_BSS_MAX ? UI_BSS_MAX - 1 : bss_count++;
    struct nw_bss_info *out = &bsses[place]; memset(out, 0, sizeof(*out)); bss_heard[place] = heard;
    memcpy(out->bssid, entry->pub.bssid, ETH_ALEN);
    out->freq_mhz = entry->pub.channel->center_freq;
    out->signal_dbm = rdev->wiphy.signal_type == CFG80211_SIGNAL_TYPE_MBM ? entry->pub.signal / 100 : entry->pub.signal;
    out->caps = entry->pub.capability; out->beacon_int = entry->pub.beacon_interval;
    out->ie_len = min_t(size_t, ies->len, sizeof(out->ie)); memcpy(out->ie, ies->data, out->ie_len);
    const struct element *ssid = cfg80211_find_elem(WLAN_EID_SSID, ies->data, ies->len);
    if (ssid && ssid->datalen <= 32) { out->ssid_len = ssid->datalen; memcpy(out->ssid, ssid->data, ssid->datalen); }
  }
  nw_wifi_stats.bss_seen = bss_count;
  lx_shared_spin_unlock(&boundary_lock); spin_unlock_bh(&rdev->bss_lock); rcu_read_unlock();
}
static uint32_t map_channel_flags(u32 f) {
  uint32_t out = 0;
  if (f & IEEE80211_CHAN_DISABLED)    out |= NW_CHAN_DISABLED;
  if (f & IEEE80211_CHAN_NO_IR)       out |= NW_CHAN_NO_IR;
  if (f & IEEE80211_CHAN_RADAR)       out |= NW_CHAN_RADAR;
  if (f & IEEE80211_CHAN_NO_HT40PLUS) out |= NW_CHAN_NO_HT40P;
  if (f & IEEE80211_CHAN_NO_HT40MINUS)out |= NW_CHAN_NO_HT40M;
  if (f & IEEE80211_CHAN_NO_80MHZ)    out |= NW_CHAN_NO_80MHZ;
  if (f & IEEE80211_CHAN_NO_160MHZ)   out |= NW_CHAN_NO_160MHZ;
  if (f & IEEE80211_CHAN_NO_20MHZ)    out |= NW_CHAN_NO_20MHZ;
  if (f & IEEE80211_CHAN_INDOOR_ONLY) out |= NW_CHAN_INDOOR;
  if (f & IEEE80211_CHAN_NO_HE)       out |= NW_CHAN_NO_HE;
  return out;
}
static bool is_alpha2_char(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
static void channels_snapshot(struct net_device *dev) {
  if (!dev || !dev->ieee80211_ptr || !dev->ieee80211_ptr->wiphy || !channels_snap) return;
  struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;
  char a0 = '0', a1 = '0';
  rcu_read_lock();
  const struct ieee80211_regdomain *rd = rcu_dereference(wiphy->regd);
  if (rd && is_alpha2_char(rd->alpha2[0]) && is_alpha2_char(rd->alpha2[1])) {
    a0 = rd->alpha2[0];
    a1 = rd->alpha2[1];
  }
  rcu_read_unlock();

  static const enum nl80211_band kBands[3] = { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ };
  static const uint8_t kNwBands[3] = { NW_BAND_2GHZ, NW_BAND_5GHZ, NW_BAND_6GHZ };
  unsigned total = 0, enabled = 0, n2g = 0, n5g = 0, ndfs = 0, n6g = 0;

  lx_shared_spin_lock(&boundary_lock);
  reg_alpha2[0] = a0; reg_alpha2[1] = a1; reg_alpha2[2] = '\0';
  for (unsigned b = 0; b < 3; b++) {
    struct ieee80211_supported_band *sb = wiphy->bands[kBands[b]];
    if (!sb || !sb->channels) continue;
    for (int i = 0; i < sb->n_channels && total < NW_WIFI_CHANNELS_MAX; i++) {
      const struct ieee80211_channel *ch = &sb->channels[i];
      struct nw_wifi_channel *dst = &channels_snap[total++];
      dst->freq_mhz = ch->center_freq;
      dst->flags = map_channel_flags(ch->flags);
      dst->orig_flags = map_channel_flags(ch->orig_flags);
      dst->band = kNwBands[b];
      dst->hw_value = (uint8_t)ch->hw_value;
      dst->max_power = (int8_t)ch->max_power;
      dst->reserved = 0;
      if (!(dst->flags & (NW_CHAN_DISABLED | NW_CHAN_NO_20MHZ))) {
        enabled++;
        if (b == 0) n2g++;
        else if (b == 1) {
          n5g++;
          if (dst->flags & NW_CHAN_RADAR) ndfs++;
        } else n6g++;
      }
    }
  }
  channel_snap_count = total;
  status.channels = enabled ? enabled : total;
  uint32_t sig = ((uint32_t)(uint8_t)a0 << 24) | ((uint32_t)(uint8_t)a1 << 16) |
                 ((enabled & 0xffu) << 8) | ((ndfs & 0xfu) ^ ((n6g & 0xfu) << 4));
  bool changed = (sig != last_chan_sig);
  if (changed) last_chan_sig = sig;
  lx_shared_spin_unlock(&boundary_lock);

  if (changed) {
    lx_log(6, "wifi: regdom %c%c channels: hw=%u active=%u (2g=%u 5g=%u dfs=%u 6g=%u)",
           a0, a1, total, enabled, n2g, n5g, ndfs, n6g);
  }
}
static int packet_read(void *context, size_t offset, void *destination, size_t length) {
  struct sk_buff *packet = context;
  if (offset > packet->len || length > packet->len - offset) return -EINVAL;
  return skb_copy_bits(packet, offset, destination, length);
}
static int input(struct net_device *dev, struct sk_buff *packet) {
  (void)dev;
  if (!skb_mac_header_was_set(packet) || skb_headroom(packet) < ETH_HLEN ||
      skb_mac_header(packet) != packet->data - ETH_HLEN) { rx_drops++; kfree_skb(packet); return -EINVAL; }
  skb_push(packet, ETH_HLEN);
  const u32 csum_flags = packet->ip_summed == CHECKSUM_UNNECESSARY ? NW_CSUM_RX_VALID : 0u;
  if (nw_events.rx_packet_ex) {
    nw_wifi_stats.frames++; nw_events.rx_packet_ex(packet, packet->len, packet_read, csum_flags);
    kfree_skb(packet); return 0;
  }
  if (nw_events.rx_packet) {
    nw_wifi_stats.frames++; nw_events.rx_packet(packet, packet->len, packet_read);
    kfree_skb(packet); return 0;
  }
  if (skb_linearize(packet)) { rx_drops++; kfree_skb(packet); return -ENOMEM; }
  nw_wifi_stats.frames++;
  if (nw_events.rx) nw_events.rx(packet->data, packet->len); else rx_drops++;
  kfree_skb(packet); return 0;
}
static void input_flush(struct net_device *dev) { (void)dev; if (nw_events.rx_flush) nw_events.rx_flush(); }
static void ready(struct net_device *dev) {
  dev->input = input; dev->input_flush = input_flush;
  lx_shared_spin_lock(&boundary_lock);
  memcpy(status.mac, dev->dev_addr, ETH_ALEN); status.state = NW_STA_IDLE;
  status.channels = ieee80211_get_num_supported_channels(dev->ieee80211_ptr->wiphy);
  (void)nw_vdev_table_init(&p2p_vdevs, dev->dev_addr, 0u);
  sync_p2p_coex_locked();
  unsigned max_pkts = tx_max_packets, max_b = tx_max_bytes;
  lx_shared_spin_unlock(&boundary_lock);
  if (dev->tx_queue_len < max_pkts) dev->tx_queue_len = max_pkts;
  if (dev->tx_memory_limit < max_b) dev->tx_memory_limit = max_b;
  channels_snapshot(dev);
  nw_wifi_hw_ready(wiphy_to_ieee80211_hw(dev->ieee80211_ptr->wiphy));
  nw_wifi_stats.stage = 4;
}
static void clear_connection(unsigned state) {
  status.tx_rate_100kbps = 0;
  status.phy_mode = NW_PHY_NONE; status.mcs = 0; status.nss = 0; status.bw_code = NW_BW_UNKNOWN;
  status.state = state; memset(status.bssid, 0, sizeof(status.bssid));
  status.ssid_len = 0; memset(status.ssid, 0, sizeof(status.ssid)); status.freq_mhz = 0; status.signal_dbm = 0;
  sta_interactive_until_ms = 0;
  sta_high_throughput_until_ms = 0;
  sta_bulk_throughput_until_ms = 0;
  if (state <= NW_STA_IDLE || state == NW_STA_OFF) {
    external_eap_active = false;
    memzero_explicit(pending_pmk, sizeof(pending_pmk));
    pending_pmk_len = 0;
  }
}
static void promote_queued_scan_locked(void) {
  if (queued_scan.operation != NW_CONTROL_SCAN_REQUEST || ui.operation ||
      !radio.enabled || radio.pending || status.state >= NW_STA_AUTH) return;
  ui = queued_scan; memzero_explicit(&queued_scan, sizeof(queued_scan));
  active_scan_unscoped = false; scan_waiting = true; scan_deadline = lx_now_ms() + 20000;
}
static void event(unsigned operation, int result, const struct nw_control_view *view) {
  if (stopping) return;
  struct net_device *dev = nw_cfg80211_primary();
  uint32_t value; size_t length;
  if (operation == NW_CONTROL_SCAN_DONE) {
    if (dev) {
      scan_snapshot(dev);
      apply_country_from_scan(dev);
      channels_snapshot(dev);
    }
    lx_shared_spin_lock(&boundary_lock);
    scan_waiting = false; active_scan_unscoped = false;
    if (status.state == NW_STA_SCANNING) status.state = NW_STA_IDLE;
    promote_queued_scan_locked();
    sync_p2p_coex_locked();
    lx_shared_spin_unlock(&boundary_lock);
    nw_wifi_stats.scans++; if (nw_events.scan_done) nw_events.scan_done(); return;
  }
  lx_shared_spin_lock(&boundary_lock);
  if (radio.pending || ui.operation == NW_CONTROL_JOIN_REQUEST || ui.operation == NW_CONTROL_DISCONNECT_REQUEST) {
    lx_shared_spin_unlock(&boundary_lock); return;
  }
  switch (operation) {
  case NW_CONTROL_AUTHENTICATE: {
    status.state = NW_STA_AUTH;
    const void *ssid = nw_control_get(view, NW_CONTROL_ATTR_SSID, &length);
    if (ssid && length <= 32) { status.ssid_len = length; memcpy(status.ssid, ssid, length); }
    break;
  }
  case NW_CONTROL_ASSOC_RESULT: {
    if (nw_control_get_u32(view, NW_CONTROL_ATTR_STATUS_CODE, &value) || value) {
      join_waiting = false;
      if (!ui.operation) { memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_DISCONNECT_REQUEST; }
      clear_connection(NW_STA_IDLE); status.result = NW_RES_REJECTED;
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock); if (nw_events.connect_done) nw_events.connect_done(NW_RES_REJECTED); return;
    }
    status.state = NW_STA_KEYS;
    const void *address = nw_control_get(view, NW_CONTROL_ATTR_BSSID, &length);
    if (address && length == ETH_ALEN) memcpy(status.bssid, address, ETH_ALEN);
    if (!nw_control_get_u32(view, NW_CONTROL_ATTR_FREQUENCY, &value)) status.freq_mhz = value;
    for (unsigned i = 0; i < bss_count; i++) if (ether_addr_equal(bsses[i].bssid, status.bssid)) { status.signal_dbm = bsses[i].signal_dbm; break; }
    if (!nw_control_get_u32(view, NW_CONTROL_ATTR_SIGNAL, &value) && (s32)value >= -127 && (s32)value < 0)
      status.signal_dbm = (s32)value;
    if (external_eap_active) {
      join_waiting = false;
      status.result = NW_RES_OK;
      lx_shared_spin_unlock(&boundary_lock);
      if (nw_events.connect_done) nw_events.connect_done(NW_RES_OK);
      return;
    }
    break;
  }
  case NW_CONTROL_SET_PORT:
    if (result && status.state != NW_STA_UP) {
      bool notify = !external_eap_active;
      join_waiting = false;
      status.state = NW_STA_UP; status.result = NW_RES_OK;
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock);
      if (notify && nw_events.connect_done) nw_events.connect_done(NW_RES_OK);
      else lx_log(6, "wifi: 802.1X port authorized (NW_STA_UP)");
      return;
    }
    if (!result && status.state == NW_STA_UP) {
      clear_connection(NW_STA_IDLE); epoch++;
      sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
      lx_shared_spin_unlock(&boundary_lock);
      if (nw_events.link_lost) nw_events.link_lost(WLAN_REASON_UNSPECIFIED);
      return;
    }
    break;
  case NW_CONTROL_SET_OPERSTATE:
    if (!result && status.state == NW_STA_UP) {
      clear_connection(NW_STA_IDLE); epoch++;
      sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
      lx_shared_spin_unlock(&boundary_lock);
      if (nw_events.link_lost) nw_events.link_lost(WLAN_REASON_UNSPECIFIED);
      return;
    }
    break;
  case NW_CONTROL_DISCONNECTED: {
    bool notify = status.state == NW_STA_UP;
    bool failed_join = join_waiting; join_waiting = false;
    if ((notify || failed_join || status.state >= NW_STA_AUTH) && !ui.operation) {
      memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_DISCONNECT_REQUEST;
      memzero_explicit(&queued_scan, sizeof(queued_scan));
    }
    clear_connection(status.state == NW_STA_OFF ? NW_STA_OFF : NW_STA_IDLE); epoch++;
    sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
    lx_shared_spin_unlock(&boundary_lock);
    if (notify && nw_events.link_lost) {
      value = 0; nw_control_get_u32(view, NW_CONTROL_ATTR_REASON, &value); nw_events.link_lost(value);
    }
    if (failed_join && nw_events.connect_done) nw_events.connect_done(NW_RES_REJECTED);
    return;
  }
  case NW_CONTROL_REPORT_RESULT:
    if (!nw_control_get_u32(view, NW_CONTROL_ATTR_REASON, &value) && value == NW_CONTROL_SCAN_REQUEST) {
      scan_waiting = false; active_scan_unscoped = false;
      if (status.state == NW_STA_SCANNING) status.state = NW_STA_IDLE;
      promote_queued_scan_locked();
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock); if (nw_events.scan_done) nw_events.scan_done(); return;
    }
    if (result) {
      join_waiting = false;
      if (!ui.operation) { memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_DISCONNECT_REQUEST; }
      clear_connection(NW_STA_IDLE); status.result = status_result(result);
      int completion = status.result;
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock);
      if (nw_events.connect_done) nw_events.connect_done(completion); return;
    }
    break;
  }
  sync_p2p_coex_locked();
  lx_shared_spin_unlock(&boundary_lock);
}
int nw_mainline_init(void) {
  spin_lock_init(&boundary_lock); memset(&status, 0, sizeof(status)); stopping = false; teardown_active = false;
  memzero_explicit(&ui, sizeof(ui)); memzero_explicit(&queued_scan, sizeof(queued_scan));
  bss_count = rx_drops = 0; scan_ack_pending = false;
  memset(&radio, 0, sizeof(radio)); radio.enabled = true;
  scan_waiting = false; active_scan_unscoped = false; scan_deadline = 0;
  join_waiting = false; join_deadline = 0; wake_count = 0; lead_before = clock_lead(lx_now_ms());
  memset(&p2p_vdevs, 0, sizeof(p2p_vdevs));
  memset(&p2p_coex, 0, sizeof(p2p_coex)); p2p_coex.radio_enabled = true;
  nw_roc_init(&p2p_roc, NULL, NULL);
  p2p_preempt_reason = NW_ROC_END_NONE;
  sta_tx_frames = 0;
  sta_activity_window_ms = lx_now_ms();
  sta_activity_sample_frames = (u64)READ_ONCE(nw_wifi_stats.frames);
  sta_interactive_until_ms = 0;
  sta_high_throughput_until_ms = 0;
  sta_bulk_throughput_until_ms = 0;
  tx_head = tx_tail = tx_count = tx_bytes = 0;
  tx_peak_packets = tx_peak_bytes = 0;
  tx_enqueued = tx_dequeued = tx_refused_down = tx_refused_full = tx_batches = tx_batch_packets = 0;
  channel_snap_count = 0; last_chan_sig = 0; next_chan_refresh = 0;
  reg_alpha2[0] = '0'; reg_alpha2[1] = '0'; reg_alpha2[2] = '\0';
  nw_awdl_rx_hook_unbind(NULL);
  nw_awdl_bridge_init();
  INIT_WORK(&transmit_work, transmit_run);
  /* Keep the UI snapshot and TX ring outside the kernel collection's fixed data gap. */
  bsses = kcalloc(UI_BSS_MAX, sizeof(*bsses), GFP_KERNEL);
  if (!bsses) return -ENOMEM;
  channels_snap = kcalloc(NW_WIFI_CHANNELS_MAX, sizeof(*channels_snap), GFP_KERNEL);
  if (!channels_snap) { kfree(bsses); bsses = NULL; return -ENOMEM; }
  tx_ring = kcalloc(NW_TX_RING_SLOTS, sizeof(*tx_ring), GFP_KERNEL);
  if (!tx_ring) { kfree(channels_snap); channels_snap = NULL; kfree(bsses); bsses = NULL; return -ENOMEM; }
  const struct nw_cfg80211_observer callbacks = {
    .ready = ready,
    .event = event,
    .before_radio_stop = before_radio_stop,
    .before_begin_attempt = before_begin_attempt,
    .before_sta_scan = before_sta_scan,
  };
  nw_cfg80211_observe(&callbacks);
  return 0;
}
int nw_wifi_scan(const u8 *ssid, size_t length) { return nw_wifi_scan_frequencies(ssid, length, NULL, 0); }
int nw_wifi_scan_frequencies(const u8 *ssid, size_t length, const u32 *mhz, size_t count) {
  if (length > 32 || (length && !ssid) || count > NW_WIFI_SCAN_FREQUENCIES_MAX || (count && !mhz)) return -EINVAL;
  for (size_t i = 0; i < count; i++) if (mhz[i] < 2400 || mhz[i] > 7125) return -EINVAL;
  lx_shared_spin_lock(&boundary_lock);
  if (stopping || !radio.enabled) { lx_shared_spin_unlock(&boundary_lock); return -ENETDOWN; }
  if (scan_waiting) {
    /* Never drop a targeted UI scan behind an unassociated all-band scan. */
    if (count && status.state < NW_STA_AUTH) {
      if (ui.operation == NW_CONTROL_SCAN_REQUEST && !ui.scan_frequency_count) {
        ui.ssid_length = length; memset(ui.ssid, 0, sizeof(ui.ssid)); if (length) memcpy(ui.ssid, ssid, length);
        ui.scan_frequency_count = count; for (size_t i = 0; i < count; i++) ui.scan_frequencies[i] = mhz[i];
        active_scan_unscoped = false; scan_deadline = lx_now_ms() + 20000;
      } else if (active_scan_unscoped) {
        memzero_explicit(&queued_scan, sizeof(queued_scan)); queued_scan.operation = NW_CONTROL_SCAN_REQUEST;
        queued_scan.ssid_length = length; if (length) memcpy(queued_scan.ssid, ssid, length);
        queued_scan.scan_frequency_count = count; for (size_t i = 0; i < count; i++) queued_scan.scan_frequencies[i] = mhz[i];
      }
    }
    lx_shared_spin_unlock(&boundary_lock); return 0;
  }
  if (!ui.operation || ui.operation == NW_CONTROL_SCAN_REQUEST) {
    memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_SCAN_REQUEST;
    ui.ssid_length = length; if (length) memcpy(ui.ssid, ssid, length);
    ui.scan_frequency_count = count; for (size_t i = 0; i < count; i++) ui.scan_frequencies[i] = mhz[i];
    memzero_explicit(&queued_scan, sizeof(queued_scan));
    scan_waiting = true; active_scan_unscoped = !count; scan_deadline = lx_now_ms() + 20000;
    sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_SCAN);
  } else scan_ack_pending = true;
  lx_shared_spin_unlock(&boundary_lock); return 0;
}
int nw_wifi_connect(const u8 *ssid, size_t length, const u8 *address, const char *password, size_t password_length) {
  if (!ssid || !length || length > 32 || password_length > 64 ||
      (password && password_length < 8) || (!password && password_length)) return -EINVAL;
  lx_shared_spin_lock(&boundary_lock);
  if (stopping || !radio.enabled) { lx_shared_spin_unlock(&boundary_lock); return -ENETDOWN; }
  if (scan_waiting) { scan_waiting = false; scan_ack_pending = true; }
  active_scan_unscoped = false; memzero_explicit(&queued_scan, sizeof(queued_scan));
  memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_JOIN_REQUEST;
  memcpy(ui.ssid, ssid, length); ui.ssid_length = length;
  if (address) { ui.has_bssid = 1; memcpy(ui.bssid, address, ETH_ALEN); }
  /* The Settings list already identifies candidate channels. Limit only the
   * first scan, leaving upstream free to expand its search on a later retry. */
  int best_signal = -200;
  for (unsigned i = 0; i < bss_count; i++) {
    const struct nw_bss_info *bss = &bsses[i];
    if (bss->ssid_len != length || memcmp(bss->ssid, ssid, length) ||
        (address && !ether_addr_equal(address, bss->bssid)) || bss->signal_dbm <= best_signal) continue;
    best_signal = bss->signal_dbm; ui.frequency = bss->freq_mhz;
  }
  if (password) { ui.password_length = password_length; memcpy(ui.password, password, password_length); }
  external_eap_active = false;
  memzero_explicit(pending_pmk, sizeof(pending_pmk));
  pending_pmk_len = 0;
  clear_connection(NW_STA_AUTH); status.ssid_len = length; memcpy(status.ssid, ssid, length); epoch++;
  join_waiting = true; join_deadline = lx_now_ms() + 30000;
  sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
  lx_shared_spin_unlock(&boundary_lock); return 0;
}
int nw_wifi_connect_enterprise(const u8 *ssid, size_t length, const u8 *address) {
  if (!ssid || !length || length > 32) return -EINVAL;
  lx_shared_spin_lock(&boundary_lock);
  if (stopping || !radio.enabled) { lx_shared_spin_unlock(&boundary_lock); return -ENETDOWN; }
  if (scan_waiting) { scan_waiting = false; scan_ack_pending = true; }
  active_scan_unscoped = false; memzero_explicit(&queued_scan, sizeof(queued_scan));
  memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_JOIN_REQUEST; ui.external_eap = 1;
  memcpy(ui.ssid, ssid, length); ui.ssid_length = length;
  if (address) { ui.has_bssid = 1; memcpy(ui.bssid, address, ETH_ALEN); }
  int best_signal = -200;
  for (unsigned i = 0; i < bss_count; i++) {
    const struct nw_bss_info *bss = &bsses[i];
    if (bss->ssid_len != length || memcmp(bss->ssid, ssid, length) ||
        (address && !ether_addr_equal(address, bss->bssid)) || bss->signal_dbm <= best_signal) continue;
    best_signal = bss->signal_dbm; ui.frequency = bss->freq_mhz;
  }
  external_eap_active = true;
  memzero_explicit(pending_pmk, sizeof(pending_pmk));
  pending_pmk_len = 0;
  clear_connection(NW_STA_AUTH); status.ssid_len = length; memcpy(status.ssid, ssid, length); epoch++;
  join_waiting = true; join_deadline = lx_now_ms() + 30000;
  sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
  lx_shared_spin_unlock(&boundary_lock); return 0;
}
int nw_wifi_set_pmk(const u8 *pmk, size_t length) {
  if (!pmk || length < 32) return -EINVAL;
  lx_shared_spin_lock(&boundary_lock);
  if (stopping || !external_eap_active) { lx_shared_spin_unlock(&boundary_lock); return -ENOTCONN; }
  memcpy(pending_pmk, pmk, 32);
  pending_pmk_len = 32;
  lx_shared_spin_unlock(&boundary_lock);
  return 0;
}
int nw_wifi_external_eap_active(void) {
  lx_shared_spin_lock(&boundary_lock);
  int active = external_eap_active ? 1 : 0;
  lx_shared_spin_unlock(&boundary_lock);
  return active;
}
void nw_wifi_disconnect(void) {
  lx_shared_spin_lock(&boundary_lock); memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_DISCONNECT_REQUEST;
  join_waiting = false; active_scan_unscoped = false; memzero_explicit(&queued_scan, sizeof(queued_scan));
  if (scan_waiting) { scan_waiting = false; scan_ack_pending = true; }
  clear_connection(radio.enabled ? NW_STA_IDLE : NW_STA_OFF); epoch++;
  sync_p2p_coex_locked(); request_p2p_preempt_locked(NW_ROC_END_PREEMPT_ROAM);
  lx_shared_spin_unlock(&boundary_lock);
}
int nw_wifi_teardown_pending(void) {
  lx_shared_spin_lock(&boundary_lock);
  int pending = !stopping && (radio.pending || teardown_active || ui.operation == NW_CONTROL_DISCONNECT_REQUEST);
  lx_shared_spin_unlock(&boundary_lock);
  return pending;
}
void nw_wifi_power(int enabled) {
  lx_shared_spin_lock(&boundary_lock); memzero_explicit(&ui, sizeof(ui));
  memzero_explicit(&queued_scan, sizeof(queued_scan)); active_scan_unscoped = false;
  radio.pending = true; radio.enabled = !!enabled; radio.revision++;
  join_waiting = false;
  if (scan_waiting) { scan_waiting = false; scan_ack_pending = true; }
  clear_connection(enabled ? NW_STA_IDLE : NW_STA_OFF); epoch++;
  sync_p2p_coex_locked();
  if (!enabled) request_p2p_preempt_locked(NW_ROC_END_PREEMPT_SLEEP);
  lx_shared_spin_unlock(&boundary_lock);
  /* switching Wi-Fi off is the way out of the AWDL-only diagnostic mode */
  if (!enabled) nw_awdl_bridge_radio_off();
}
int nw_wifi_bss_count(void) { lx_shared_spin_lock(&boundary_lock); unsigned count = bss_count; lx_shared_spin_unlock(&boundary_lock); return count; }
int nw_wifi_bss_get(int index, struct nw_bss_info *out) {
  if (!out) return -EINVAL; lx_shared_spin_lock(&boundary_lock);
  int result = index < 0 || (unsigned)index >= bss_count ? -ENOENT : 0;
  if (!result) {
    *out = bsses[index];
    /* The joined network is heard for as long as the link is up: mac80211 ends the link when its beacons stop. */
    bool joined = status.state >= NW_STA_AUTH && ether_addr_equal(out->bssid, status.bssid);
    u64 now = lx_boottime_ns() / 1000000ULL, age = joined || now < bss_heard[index] ? 0 : now - bss_heard[index];
    out->age_ms = min_t(u64, age, U32_MAX);
  }
  lx_shared_spin_unlock(&boundary_lock); return result;
}
void nw_wifi_status_get(struct nw_wifi_status *out) { lx_shared_spin_lock(&boundary_lock); *out = status; lx_shared_spin_unlock(&boundary_lock); }
int nw_wifi_channels_get(struct nw_wifi_channel *out, int max_count, char *alpha2_out) {
  lx_shared_spin_lock(&boundary_lock);
  if (alpha2_out) {
    alpha2_out[0] = reg_alpha2[0];
    alpha2_out[1] = reg_alpha2[1];
    alpha2_out[2] = '\0';
  }
  unsigned n = 0;
  if (out && max_count > 0 && channels_snap) {
    n = min_t(unsigned, channel_snap_count, (unsigned)max_count);
    if (n) memcpy(out, channels_snap, n * sizeof(*out));
  } else if (!out && max_count == 0) {
    n = channel_snap_count;
  }
  lx_shared_spin_unlock(&boundary_lock);
  return (int)n;
}
void nw_wifi_tx_queue_configure(unsigned max_packets, size_t max_bytes) {
  if (max_packets < 16u) max_packets = 16u;
  if (max_packets > NW_TX_RING_SLOTS) max_packets = NW_TX_RING_SLOTS;
  if (max_bytes < 64u * 1024u) max_bytes = 64u * 1024u;
  if (max_bytes > 8u * 1024u * 1024u) max_bytes = 8u * 1024u * 1024u;
  lx_shared_spin_lock(&boundary_lock);
  tx_max_packets = max_packets;
  tx_max_bytes = (unsigned)max_bytes;
  lx_shared_spin_unlock(&boundary_lock);
  struct net_device *dev = nw_cfg80211_primary();
  if (dev) {
    if (dev->tx_queue_len < max_packets) dev->tx_queue_len = max_packets;
    if (dev->tx_memory_limit < max_bytes) dev->tx_memory_limit = max_bytes;
  }
}
void nw_wifi_tx_queue_stats_get(struct nw_tx_queue_stats *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  struct lx_netdev_tx_stats ns = {};
  struct net_device *dev = nw_cfg80211_primary();
  if (dev) lx_netdev_tx_stats_get(dev, &ns);
  lx_shared_spin_lock(&boundary_lock);
  out->queued_packets = tx_count;
  out->queued_bytes = tx_bytes;
  out->max_packets = tx_max_packets;
  out->max_bytes = tx_max_bytes;
  out->peak_packets = tx_peak_packets;
  out->peak_bytes = tx_peak_bytes;
  out->enqueued = tx_enqueued;
  out->dequeued = tx_dequeued;
  out->refused_down = tx_refused_down;
  out->refused_full = tx_refused_full;
  out->batches = tx_batches;
  out->batch_packets = tx_batch_packets;
  lx_shared_spin_unlock(&boundary_lock);
  out->netdev_busy = ns.busy;
  out->netdev_qfull = ns.queue_full;
  out->netdev_peak_packets = ns.peak_packets;
}
void nw_mainline_rate_update(const u8 *bssid, unsigned rate) {
  lx_shared_spin_lock(&boundary_lock);
  if (status.state == NW_STA_UP && ether_addr_equal(status.bssid, bssid)) status.tx_rate_100kbps = rate;
  lx_shared_spin_unlock(&boundary_lock);
}
void nw_mainline_link_info_update(const u8 *bssid, unsigned rate, u8 phy_mode, u8 mcs, u8 nss, u8 bw_code) {
  lx_shared_spin_lock(&boundary_lock);
  if (status.state == NW_STA_UP && ether_addr_equal(status.bssid, bssid)) {
    status.tx_rate_100kbps = rate;
    status.phy_mode = phy_mode; status.mcs = mcs; status.nss = nss; status.bw_code = bw_code;
  }
  lx_shared_spin_unlock(&boundary_lock);
}
void nw_mainline_signal_update(const u8 *bssid, int signal) {
  if (signal < -127 || signal >= 0) return;
  struct nw_wifi_status snapshot; bool changed = false;
  lx_shared_spin_lock(&boundary_lock);
  if (status.state == NW_STA_UP && ether_addr_equal(status.bssid, bssid) &&
      (!status.signal_dbm || signal - status.signal_dbm >= 3 || status.signal_dbm - signal >= 3)) {
    status.signal_dbm = signal; snapshot = status; changed = true;
  }
  lx_shared_spin_unlock(&boundary_lock);
  if (changed && nw_events.link_update) nw_events.link_update(&snapshot);
}
static int queue_slot(const struct tx_slot *slot, int *wake_needed) {
  lx_shared_spin_lock(&boundary_lock);
  bool ok_state = status.state == NW_STA_UP ||
                  (external_eap_active && slot->is_eapol && status.state >= NW_STA_ASSOC);
  if (stopping || !ok_state || !tx_ring) {
    tx_refused_down++;
    lx_shared_spin_unlock(&boundary_lock);
    if (wake_needed) *wake_needed = 0;
    return -ENOBUFS;
  }
  if (tx_count >= tx_max_packets || tx_count >= NW_TX_RING_SLOTS || tx_bytes + slot->length > tx_max_bytes) {
    tx_refused_full++;
    lx_shared_spin_unlock(&boundary_lock);
    if (wake_needed) *wake_needed = 0;
    return -ENOBUFS;
  }
  struct tx_slot *dst = &tx_ring[tx_tail];
  *dst = *slot;
  dst->epoch = epoch;
  tx_tail = (tx_tail + 1u) & NW_TX_RING_MASK;
  tx_count++;
  tx_bytes += slot->length;
  tx_enqueued++;
  if (tx_count > tx_peak_packets) tx_peak_packets = tx_count;
  if (tx_bytes > tx_peak_bytes) tx_peak_bytes = tx_bytes;
  sta_tx_frames++;
  if (wake_needed) *wake_needed = (tx_count == 1u) ? 1 : 0;
  lx_shared_spin_unlock(&boundary_lock);
  return 0;
}
int nw_wifi_tx(const u8 *bytes, size_t length) {
  if (!bytes || length < ETH_HLEN || length > 2000) return -EINVAL;
  u8 *copy = lx_alloc(length, 0);
  if (!copy) return -ENOMEM;
  memcpy(copy, bytes, length);
  struct tx_slot slot = {
    .length = (unsigned)length,
    .is_eapol = (bytes[12] == 0x88 && bytes[13] == 0x8e) ? 1u : 0u,
    .copy = copy,
  };
  int r = queue_slot(&slot, NULL);
  if (r) lx_free(copy);
  return r;
}
int nw_wifi_tx_packet_ex(void *context, size_t length, nw_packet_reader reader, void (*release)(void *),
                         uint32_t csum_flags, int *wake_needed) {
  if (wake_needed) *wake_needed = 0;
  if (!context || !reader || !release || length < ETH_HLEN || length > 2000) return -EINVAL;
  u8 is_eapol = 0;
  if (external_eap_active) {
    u8 etype[2] = { 0, 0 };
    if (reader(context, 12, etype, 2) == 0 && etype[0] == 0x88 && etype[1] == 0x8e) is_eapol = 1;
  }
  struct tx_slot slot = {
    .length = (unsigned)length,
    .csum_flags = csum_flags,
    .is_eapol = is_eapol,
    .context = context,
    .reader = reader,
    .release = release,
  };
  return queue_slot(&slot, wake_needed);
}
int nw_wifi_tx_packet(void *context, size_t length, nw_packet_reader reader, void (*release)(void *)) {
  return nw_wifi_tx_packet_ex(context, length, reader, release, 0u, NULL);
}
static void apply_tx_csum(struct sk_buff *packet, u32 csum_flags) {
  if (!csum_flags || packet->len < ETH_HLEN) return;
  const u8 *d = packet->data;
  const u16 eth_type = get_unaligned_be16(d + 12);
  if (eth_type == ETH_P_IP && (csum_flags & (NW_CSUM_TX_TCP4 | NW_CSUM_TX_UDP4))) {
    if (packet->len < ETH_HLEN + 20u) return;
    const u8 *ip = d + ETH_HLEN;
    const unsigned ihl = (unsigned)(ip[0] & 0x0fu) * 4u;
    const u16 frag = get_unaligned_be16(ip + 6);
    if ((ip[0] >> 4) != 4u || ihl < 20u || (frag & 0x3fffu) != 0u) return;
    const unsigned l4_off = ETH_HLEN + ihl;
    const u8 proto = ip[9];
    if (proto == 6u && (csum_flags & NW_CSUM_TX_TCP4) && packet->len >= l4_off + 20u) {
      skb_set_transport_header(packet, (int)l4_off);
      packet->ip_summed = CHECKSUM_PARTIAL;
      packet->csum_start = (u16)(skb_headroom(packet) + l4_off);
      packet->csum_offset = 16u;
    } else if (proto == 17u && (csum_flags & NW_CSUM_TX_UDP4) && packet->len >= l4_off + 8u) {
      skb_set_transport_header(packet, (int)l4_off);
      packet->ip_summed = CHECKSUM_PARTIAL;
      packet->csum_start = (u16)(skb_headroom(packet) + l4_off);
      packet->csum_offset = 6u;
    }
    return;
  }
  if (eth_type == ETH_P_IPV6 && (csum_flags & (NW_CSUM_TX_TCP6 | NW_CSUM_TX_UDP6))) {
    if (packet->len < ETH_HLEN + 40u) return;
    const u8 *ip6 = d + ETH_HLEN;
    if ((ip6[0] >> 4) != 6u) return;
    u8 nexthdr = ip6[6];
    unsigned off = ETH_HLEN + 40u;
    bool has_ext = false;
    /* Walk standard IPv6 extension headers so non-plain packets still get a valid L4 sum. */
    for (unsigned guard = 0; guard < 8 && (nexthdr == 0u || nexthdr == 43u || nexthdr == 60u); guard++) {
      if (packet->len < off + 8u) return;
      unsigned ext_len = ((unsigned)d[off + 1] + 1u) * 8u;
      if (packet->len < off + ext_len) return;
      nexthdr = d[off];
      off += ext_len;
      has_ext = true;
    }
    if (nexthdr == 6u && (csum_flags & NW_CSUM_TX_TCP6) && packet->len >= off + 20u) {
      skb_set_transport_header(packet, (int)off);
      packet->ip_summed = CHECKSUM_PARTIAL;
      packet->csum_start = (u16)(skb_headroom(packet) + off);
      packet->csum_offset = 16u;
      if (has_ext) (void)skb_csum_hwoffload_help(packet, 0);
    } else if (nexthdr == 17u && (csum_flags & NW_CSUM_TX_UDP6) && packet->len >= off + 8u) {
      skb_set_transport_header(packet, (int)off);
      packet->ip_summed = CHECKSUM_PARTIAL;
      packet->csum_start = (u16)(skb_headroom(packet) + off);
      packet->csum_offset = 6u;
      if (has_ext) (void)skb_csum_hwoffload_help(packet, 0);
    }
  }
}
static void transmit(void) {
  u64 started = lx_now_ns();
  unsigned sent_this_batch = 0;
  for (unsigned budget = 0; budget < 512; budget++) {
    struct tx_slot item = { 0 };
    bool have = false, allowed = false, eap_ctrl = false, no_encrypt = false;
    u8 bssid[ETH_ALEN];
    lx_shared_spin_lock(&boundary_lock);
    if (tx_count && tx_ring) {
      item = tx_ring[tx_head];
      tx_head = (tx_head + 1u) & NW_TX_RING_MASK;
      tx_count--;
      tx_bytes -= item.length;
      tx_dequeued++;
      sent_this_batch++;
      have = true;
      eap_ctrl = external_eap_active && item.is_eapol;
      allowed = !stopping && item.epoch == epoch &&
                (status.state == NW_STA_UP || (eap_ctrl && status.state >= NW_STA_ASSOC));
      no_encrypt = status.state != NW_STA_UP;
      memcpy(bssid, status.bssid, ETH_ALEN);
    }
    lx_shared_spin_unlock(&boundary_lock);
    if (!have) break;
    struct net_device *dev = nw_cfg80211_primary();
    if (allowed && eap_ctrl && item.length > ETH_HLEN) {
      u8 *frame = kmalloc(item.length, GFP_KERNEL);
      if (frame) {
        int error = item.reader ? item.reader(item.context, 0, frame, item.length) : 0;
        if (!item.reader) memcpy(frame, item.copy, item.length);
        if (!error) {
          const u8 *dest = is_multicast_ether_addr(frame) ? bssid : frame;
          nw_cfg80211_tx_external_eapol(dest, frame + ETH_HLEN, item.length - ETH_HLEN, no_encrypt);
        }
        memzero_explicit(frame, item.length); kfree(frame);
      }
    } else if (allowed && dev && netif_running(dev)) {
      unsigned reserve = dev->needed_headroom + 64;
      struct sk_buff *packet = alloc_skb(reserve + item.length + dev->needed_tailroom, GFP_KERNEL);
      if (packet) {
        skb_reserve(packet, reserve); void *destination = skb_put(packet, item.length);
        int error = item.reader ? item.reader(item.context, 0, destination, item.length) : 0;
        if (!item.reader) memcpy(destination, item.copy, item.length);
        if (error) { kfree_skb(packet); packet = NULL; }
      }
      if (packet) {
        packet->dev = dev; packet->protocol = get_unaligned((__be16 *)(packet->data + 12));
        skb_reset_mac_header(packet); skb_set_network_header(packet, ETH_HLEN); packet->ip_summed = CHECKSUM_NONE;
        if (item.csum_flags) apply_tx_csum(packet, item.csum_flags);
        dev_queue_xmit(packet);
      }
    }
    if (item.release) item.release(item.context);
    if (item.copy) lx_free(item.copy);
    if (lx_now_ns() - started >= 4000000ULL) break;
  }
  if (sent_this_batch) {
    lx_shared_spin_lock(&boundary_lock);
    tx_batches++;
    tx_batch_packets += sent_this_batch;
    lx_shared_spin_unlock(&boundary_lock);
  }
}
void nw_mainline_run(void) {
  bool timed_out = false;
  enum nw_roc_end_reason roc_preempt = NW_ROC_END_NONE;
  bool roc_active = false;
  /* Drain latched WMI scan completions before evaluating ROC preempt/timeout
   * so already-completed HW ROCs never trigger a redundant cancel. */
  nw_awdl_bridge_drain_scan_events();
  lx_shared_spin_lock(&boundary_lock);
  note_wake();
  if (join_waiting && lx_now_ms() >= join_deadline) {
    join_waiting = false; timed_out = true;
    memzero_explicit(&ui, sizeof(ui)); ui.operation = NW_CONTROL_DISCONNECT_REQUEST;
    memzero_explicit(&queued_scan, sizeof(queued_scan));
    clear_connection(NW_STA_IDLE); status.result = NW_RES_TIMEOUT; epoch++;
  }
  sync_p2p_coex_locked();
  roc_preempt = p2p_preempt_reason; p2p_preempt_reason = NW_ROC_END_NONE;
  roc_active = p2p_roc.state != NW_ROC_IDLE;
  lx_shared_spin_unlock(&boundary_lock);
  if (roc_preempt != NW_ROC_END_NONE) nw_roc_preempt(&p2p_roc, roc_preempt);
  else if (roc_active) (void)nw_roc_tick(&p2p_roc, lx_now_ms());
  nw_awdl_bridge_step();
  if (timed_out && nw_events.connect_done) nw_events.connect_done(NW_RES_TIMEOUT);
  bool power_pending, power_enabled; unsigned power_revision;
  lx_shared_spin_lock(&boundary_lock); power_pending = radio.pending; power_enabled = radio.enabled; power_revision = radio.revision; lx_shared_spin_unlock(&boundary_lock);
  if (power_pending) {
    int result = nw_cfg80211_set_power(power_enabled);
    if (!result) {
      lx_shared_spin_lock(&boundary_lock);
      if (radio.revision == power_revision) radio.pending = false;
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock);
      u8 bytes[64]; struct nw_control_builder b;
      if (!nw_cfg80211_event_begin(&b, bytes, sizeof(bytes), NW_CONTROL_POWER_REQUEST, 0) &&
          !nw_control_put_u32(&b, NW_CONTROL_ATTR_OPERSTATE, power_enabled)) nw_cfg80211_event_send(&b);
      lx_log(6, "wifi: radio %s applied", power_enabled ? "on" : "off");
    } else {
      nw_wifi_stats.last_err = result;
      /* An unsuccessful enable remains off; a new UI request can retry it. */
      lx_shared_spin_lock(&boundary_lock);
      if (radio.revision == power_revision) { radio.pending = false; radio.enabled = false; clear_connection(NW_STA_OFF); }
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock); lx_log(4, "wifi: radio request failed: %d", result);
    }
  }
  struct net_device *scan_dev = nw_cfg80211_primary();
  bool hw_scanning = scan_dev && scan_dev->ieee80211_ptr &&
                     READ_ONCE(wiphy_to_rdev(scan_dev->ieee80211_ptr->wiphy)->scan_req) != NULL;
  struct ui_request pending;
  lx_shared_spin_lock(&boundary_lock);
  if (scan_waiting && lx_now_ms() >= scan_deadline) {
    scan_waiting = false; scan_ack_pending = true;
    if (ui.operation == NW_CONTROL_SCAN_REQUEST) memzero_explicit(&ui, sizeof(ui));
    if (status.state == NW_STA_SCANNING) status.state = NW_STA_IDLE;
    if (!hw_scanning) { active_scan_unscoped = false; promote_queued_scan_locked(); }
  }
  bool scan_ack = scan_ack_pending; scan_ack_pending = false;
  pending = ui; bool power_changing = radio.pending; lx_shared_spin_unlock(&boundary_lock);
  if (scan_ack && nw_events.scan_done) nw_events.scan_done();
  if (power_changing) { memzero_explicit(&pending, sizeof(pending)); nw_mainline_poll(); return; }
  if (pending.operation) {
    u8 bytes[512]; struct nw_control_builder b;
    int result = nw_cfg80211_event_begin(&b, bytes, sizeof(bytes), pending.operation, 0);
    if (!result && pending.operation == NW_CONTROL_JOIN_REQUEST) {
      result = nw_cfg80211_begin_attempt();
      if (!result) {
        nw_cfg80211_event_begin(&b, bytes, sizeof(bytes), pending.operation, 0);
        result = nw_control_put(&b, NW_CONTROL_ATTR_SSID, pending.ssid, pending.ssid_length) ||
          nw_control_put(&b, NW_CONTROL_ATTR_PASSWORD, pending.password, pending.password_length) ||
          (pending.external_eap && nw_control_put_u32(&b, NW_CONTROL_ATTR_EXTERNAL_EAP, 1)) ||
          (pending.frequency && nw_control_put_u32(&b, NW_CONTROL_ATTR_FREQUENCY, pending.frequency)) ||
          (pending.has_bssid && nw_control_put(&b, NW_CONTROL_ATTR_BSSID, pending.bssid, ETH_ALEN));
      }
    } else if (!result && pending.operation == NW_CONTROL_DISCONNECT_REQUEST) {
      lx_shared_spin_lock(&boundary_lock); teardown_active = true; lx_shared_spin_unlock(&boundary_lock);
      result = nw_cfg80211_begin_attempt();
      if (!result) nw_cfg80211_event_begin(&b, bytes, sizeof(bytes), pending.operation, 0);
    } else if (!result && pending.operation == NW_CONTROL_SCAN_REQUEST) {
      if (pending.ssid_length) result = nw_control_put(&b, NW_CONTROL_ATTR_SSID, pending.ssid, pending.ssid_length);
      if (!result && pending.scan_frequency_count) {
        /* The channels the UI asked for: a scan of every band takes about 16 s on WCN7850, longer than the UI waits for it. */
        u8 frequencies[NW_WIFI_SCAN_FREQUENCIES_MAX * 4];
        for (unsigned i = 0; i < pending.scan_frequency_count; i++) put_unaligned_le32(pending.scan_frequencies[i], frequencies + i * 4);
        result = nw_control_put(&b, NW_CONTROL_ATTR_SCAN_FREQUENCIES, frequencies, pending.scan_frequency_count * 4u);
      }
    }
    if (!result) result = nw_cfg80211_event_send(&b);
    bool clear_ui = !result ||
                    (pending.operation == NW_CONTROL_DISCONNECT_REQUEST && (result == -ENOTCONN || result == -ERFKILL));
    if (clear_ui || pending.operation == NW_CONTROL_DISCONNECT_REQUEST) {
      lx_shared_spin_lock(&boundary_lock);
      if (pending.operation == NW_CONTROL_DISCONNECT_REQUEST) teardown_active = false;
      if (clear_ui && !memcmp(&ui, &pending, sizeof(ui))) {
        memzero_explicit(&ui, sizeof(ui));
        if (!result && pending.operation == NW_CONTROL_SCAN_REQUEST && status.state == NW_STA_IDLE) status.state = NW_STA_SCANNING;
        if (!result && pending.operation == NW_CONTROL_JOIN_REQUEST) { status.state = NW_STA_AUTH; status.result = NW_RES_OK; epoch++; }
      }
      sync_p2p_coex_locked();
      lx_shared_spin_unlock(&boundary_lock);
    }
    memzero_explicit(bytes, sizeof(bytes));
  }
  u8 pmk[32], pmk_bssid[ETH_ALEN]; u8 have_pmk = 0;
  lx_shared_spin_lock(&boundary_lock);
  if (pending_pmk_len == 32 && external_eap_active) {
    memcpy(pmk, pending_pmk, 32); memcpy(pmk_bssid, status.bssid, ETH_ALEN);
    memzero_explicit(pending_pmk, sizeof(pending_pmk)); pending_pmk_len = 0;
    have_pmk = 1;
  }
  lx_shared_spin_unlock(&boundary_lock);
  if (have_pmk) {
    u8 bytes[128]; struct nw_control_builder b;
    if (!nw_cfg80211_event_begin(&b, bytes, sizeof(bytes), NW_CONTROL_SET_PMK, 0) &&
        !nw_control_put(&b, NW_CONTROL_ATTR_KEY, pmk, 32) &&
        !nw_control_put(&b, NW_CONTROL_ATTR_BSSID, pmk_bssid, ETH_ALEN)) {
      nw_cfg80211_event_send(&b);
      lx_log(6, "wifi: forwarded 32-byte PMK from eapolclient to supplicant");
    }
    memzero_explicit(bytes, sizeof(bytes));
    memzero_explicit(pmk, sizeof(pmk));
  }
  memzero_explicit(&pending, sizeof(pending));
  u64 now_ch = lx_now_ms();
  if (now_ch >= next_chan_refresh) {
    next_chan_refresh = now_ch + 2000;
    struct net_device *dev = nw_cfg80211_primary();
    if (dev) channels_snapshot(dev);
  }
  nw_mainline_poll();
}
static int nw_mainline_tx_pending(void) {
  lx_shared_spin_lock(&boundary_lock);
  bool pending = tx_count != 0;
  lx_shared_spin_unlock(&boundary_lock);
  return pending ? 1 : 0;
}
void nw_mainline_poll(void) {
  /* ndo_start_xmit is a nonblocking softirq entry in Linux. Let data move
   * through firmware/control waits; it never acquires the wiphy mutex.
   * Only queue transmit_work for STA Ethernet TX — AWDL bridge events are
   * drained by nw_mainline_run() and must not spin transmit_work inside lx_pump(). */
  if (nw_mainline_tx_pending() && !stopping) queue_work(system_bh_wq, &transmit_work);
}
void nw_mainline_shutdown(void) {
  lx_shared_spin_lock(&boundary_lock); stopping = true; teardown_active = false; join_waiting = false; active_scan_unscoped = false;
  memzero_explicit(&ui, sizeof(ui)); memzero_explicit(&queued_scan, sizeof(queued_scan));
  clear_connection(NW_STA_OFF); epoch++;
  sync_p2p_coex_locked(); p2p_preempt_reason = NW_ROC_END_NONE;
  lx_shared_spin_unlock(&boundary_lock);
  nw_roc_preempt(&p2p_roc, NW_ROC_END_PREEMPT_SLEEP);
  nw_awdl_bridge_shutdown();
  nw_awdl_rx_hook_unbind(NULL);
  cancel_work_sync(&transmit_work);
  while (nw_mainline_tx_pending()) transmit();
  lx_shared_spin_lock(&boundary_lock);
  struct nw_bss_info *snapshot = bsses; bsses = NULL; bss_count = 0;
  struct nw_wifi_channel *csnap = channels_snap; channels_snap = NULL; channel_snap_count = 0;
  struct tx_slot *ring = tx_ring; tx_ring = NULL; tx_head = tx_tail = tx_count = tx_bytes = 0;
  lx_shared_spin_unlock(&boundary_lock);
  kfree(snapshot);
  kfree(csnap);
  kfree(ring);
}
unsigned nw_mainline_next_wait_ms(unsigned maximum) {
  lx_shared_spin_lock(&boundary_lock);
  if (p2p_preempt_reason != NW_ROC_END_NONE) { lx_shared_spin_unlock(&boundary_lock); return 0; }
  uint32_t wait = p2p_roc.state != NW_ROC_IDLE ? nw_roc_next_wait_ms(&p2p_roc, lx_now_ms()) : UINT32_MAX;
  lx_shared_spin_unlock(&boundary_lock);
  unsigned best = wait < maximum ? (unsigned)wait : maximum;
  return nw_awdl_bridge_next_wait_ms(best);
}
struct nw_vdev_table *nw_mainline_p2p_vdevs(void) { return &p2p_vdevs; }
void nw_mainline_p2p_coex_get(struct nw_sta_coex_state *out) {
  if (!out) return;
  lx_shared_spin_lock(&boundary_lock); sync_p2p_coex_locked(); *out = p2p_coex; lx_shared_spin_unlock(&boundary_lock);
}
struct nw_roc_engine *nw_mainline_p2p_roc(void) { return &p2p_roc; }
int nw_mainline_pending(void) { return nw_mainline_tx_pending() || nw_awdl_bridge_pending(); }
unsigned nw_rx_backlog(void) { return 0; } /* Input is delivered at the NAPI boundary, without another RX queue. */
unsigned nw_rx_dropped(void) { return rx_drops; }
