/* Execute original subsystem/device lifecycle with simulated radio operations. */
#include "lx_pci.h"
#include "lx_plat.h"
#include <net/mac80211.h>
#include "nw_abi.h"
#include "nw_awdl_proto.h"
#include "nw_mainline.h"
#include "nw_cfg80211_control.h"
#include "nw_control_endpoint.h"
#include <net/genetlink.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/nw_mainline.c"
int backtrace(void **, int);
void backtrace_symbols_fd(void *const *, int, int);
struct nw_wifi_stats nw_wifi_stats;
static u64 ticks;
static unsigned allocations, frees, ready_count, starts, stops, interfaces;
static unsigned preemption_depth, scan_completions, warn_count;
static unsigned hw_roc_starts, hw_roc_cancels, hw_roc_last_duration, hw_roc_min_duration;
static bool hw_roc_running;
static u32 hw_roc_freq;
static unsigned mock_roc_switch_delay_ms;
static bool mock_roc_defer_ready;
static unsigned tx_frames, wake_tx_calls;
static u8 last_tx_frame[NW_AWDL_MAX_FRAME_LEN];
static size_t last_tx_len;
static u8 last_p2p_vif_addr[6];
static unsigned tx_action_frames;
static int awdl_rx_filter_state;
static unsigned awdl_rx_filter_calls;
static void disable_preemption(void) { preemption_depth++; }
static void enable_preemption(void) { assert(preemption_depth); preemption_depth--; }
static struct ieee80211_hw *expected_hw;
static unsigned reads, releases, receives, wireless_events;
static bool fail_allocation;
static u8 ethernet[1600], last_wireless[8192];
static size_t last_wireless_length;
static u8 last_scan_request[512];
static size_t last_scan_request_length;
static unsigned scan_requests_sent;
static struct { void *allocation, *stack[8]; size_t length; int depth; } live[4096];
static void *allocate(size_t length) {
  if (fail_allocation) return NULL;
  void *p = malloc(length); if (!p) return NULL; allocations++;
  for (unsigned i = 0; i < ARRAY_SIZE(live); i++) if (!live[i].allocation) {
    live[i].allocation = p; live[i].length = length; live[i].depth = backtrace(live[i].stack, 8); return p;
  }
  abort();
}
static void release(void *p) {
  if (p) { frees++; for (unsigned i = 0; i < ARRAY_SIZE(live); i++) if (live[i].allocation == p) { live[i].allocation = NULL; break; } }
  free(p);
}
static void *dma_allocate(size_t length, u64 *bus) { void *p = calloc(1, length); *bus = (uintptr_t)p; return p; }
static void dma_release(size_t length, void *p, u64 bus) { (void)length; (void)bus; free(p); }
static u64 now(void) { return ticks; }
static u64 asleep; /* ms asleep so far: the clock that counts sleep leads the running one by this much */
static u64 boot_ns(void) { return (ticks + asleep) * 1000000ULL; }
static void sleep_ms(unsigned ms) { assert(!preemption_depth); ticks += ms; }
static void poll(void) { nw_mainline_poll(); }
static void halt(void) { abort(); }
static void log_line(int level, const char *text) {
  if (strstr(text, "warning at ")) warn_count++;
  if (level <= 4) fprintf(stderr, "%s\n", text);
}
static int firmware(const char *name, const u8 **bytes, size_t *length) { (void)name; (void)bytes; (void)length; return -ENOENT; }
static const struct lx_platform platform = { .now_ms = now, .sleep_ms = sleep_ms, .poll = poll,
  .halt = halt, .log = log_line, .alloc = allocate, .free = release, .dma_alloc = dma_allocate,
  .dma_free = dma_release, .fw_get = firmware, .preempt_disable = disable_preemption, .preempt_enable = enable_preemption,
  .boottime_ns = boot_ns };
void nw_wifi_hw_ready(struct ieee80211_hw *hw) { assert(hw == expected_hw); ready_count++; }
static int transport_send(void *context, uint64_t owner, const void *bytes, size_t length) {
  (void)context; (void)owner; struct nw_control_view view; assert(!nw_control_decode(bytes, length, &view));
  if (view.header.operation == NW_CONTROL_WIRELESS_EVENT) {
    assert(length <= sizeof(last_wireless)); memcpy(last_wireless, bytes, length); last_wireless_length = length; wireless_events++;
  }
  if (view.header.operation == NW_CONTROL_SCAN_REQUEST) {
    assert(length <= sizeof(last_scan_request)); memcpy(last_scan_request, bytes, length); last_scan_request_length = length; scan_requests_sent++;
  }
  return NW_CONTROL_SEND_OK;
}
static void wake(void *context) { (void)context; }
static int start(struct ieee80211_hw *hw) { assert(hw == expected_hw); starts++; return 0; }
static void stop(struct ieee80211_hw *hw, bool suspend) { (void)suspend; assert(hw == expected_hw); stops++; }
static int add_interface(struct ieee80211_hw *hw, struct ieee80211_vif *vif) {
  assert(hw == expected_hw && (vif->type == NL80211_IFTYPE_STATION || vif->type == NL80211_IFTYPE_P2P_DEVICE));
  if (vif->type == NL80211_IFTYPE_P2P_DEVICE)
    memcpy(last_p2p_vif_addr, vif->addr, sizeof(last_p2p_vif_addr));
  interfaces++; return 0;
}
static void remove_interface(struct ieee80211_hw *hw, struct ieee80211_vif *vif) { (void)hw; (void)vif; assert(interfaces); interfaces--; }
static void tx(struct ieee80211_hw *hw, struct ieee80211_tx_control *control, struct sk_buff *skb) {
  (void)control;
  tx_frames++;
  if (skb && skb->len > 0 && skb->len <= sizeof(last_tx_frame)) {
    memcpy(last_tx_frame, skb->data, skb->len);
    last_tx_len = skb->len;
    if (skb->len >= 24 && skb->data[0] == 0xd0 && skb->data[1] == 0x00)
      tx_action_frames++;
  }
  ieee80211_free_txskb(hw, skb);
}
static int config(struct ieee80211_hw *hw, u32 changed) { (void)hw; (void)changed; return 0; }
static void changed(struct ieee80211_hw *hw, struct ieee80211_vif *vif, struct ieee80211_bss_conf *conf, u64 flags) { (void)hw; (void)vif; (void)conf; (void)flags; }
static void filter(struct ieee80211_hw *hw, unsigned changed, unsigned *total, u64 multicast) { (void)hw; (void)changed; (void)multicast; *total = 0; }
static void wake_tx(struct ieee80211_hw *hw, struct ieee80211_txq *txq) { (void)hw; (void)txq; wake_tx_calls++; }
static int rts(struct ieee80211_hw *hw, u32 threshold) { (void)hw; (void)threshold; return 0; }
static int mock_remain_on_channel(struct ieee80211_hw *hw, struct ieee80211_vif *vif,
                                  struct ieee80211_channel *chan, int duration,
                                  enum ieee80211_roc_type type) {
  (void)vif; (void)type;
  assert(hw == expected_hw && chan && duration > 0);
  hw_roc_starts++;
  hw_roc_last_duration = (unsigned)duration;
  if (!hw_roc_min_duration || (unsigned)duration < hw_roc_min_duration)
    hw_roc_min_duration = (unsigned)duration;
  hw_roc_running = true;
  hw_roc_freq = chan->center_freq;
  if (mock_roc_switch_delay_ms) ticks += mock_roc_switch_delay_ms;
  ieee80211_ready_on_channel(hw);
  if (!mock_roc_defer_ready)
    nw_awdl_scan_event_hook(chan->center_freq, 1, 0, 0);
  return 0;
}
static int mock_cancel_remain_on_channel(struct ieee80211_hw *hw, struct ieee80211_vif *vif) {
  (void)vif;
  assert(hw == expected_hw);
  hw_roc_cancels++;
  if (hw_roc_running) {
    hw_roc_running = false;
    nw_awdl_scan_event_hook(hw_roc_freq, 0, 1, 0);
  }
  return 0;
}
static int awdl_mon_vdev_modes[16];
static unsigned awdl_mon_vdev_mode_n;
static int mock_awdl_rx_filter(void *ctx, int mode) {
  (void)ctx;
  /* Modes 16..20 drive the standalone monitor vdev, not the ring selection. */
  if (mode >= 16) {
    if (awdl_mon_vdev_mode_n < 16u) awdl_mon_vdev_modes[awdl_mon_vdev_mode_n++] = mode;
    return 0;
  }
  awdl_rx_filter_calls++;
  awdl_rx_filter_state = mode;
  return 0;
}
static void simulate_hw_roc_expire(void) {
  assert(hw_roc_running);
  hw_roc_running = false;
  ieee80211_remain_on_channel_expired(expected_hw);
  nw_awdl_scan_event_hook(hw_roc_freq, 0, 1, 0);
}
static const struct ieee80211_ops ops = { .start = start, .stop = stop, .add_interface = add_interface,
  .remove_interface = remove_interface, .tx = tx, .config = config, .bss_info_changed = changed, .configure_filter = filter,
  .wake_tx_queue = wake_tx, .set_rts_threshold = rts, .add_chanctx = ieee80211_emulate_add_chanctx,
  .remove_chanctx = ieee80211_emulate_remove_chanctx, .change_chanctx = ieee80211_emulate_change_chanctx,
  .remain_on_channel = mock_remain_on_channel, .cancel_remain_on_channel = mock_cancel_remain_on_channel };
int lx_init_cfg80211_init(void); int lx_init_ieee80211_init(void);
void lx_exit_cfg80211_exit(void); void lx_exit_ieee80211_exit(void);
static int read_packet(void *context, size_t offset, void *target, size_t length) {
  assert(context == ethernet && offset <= sizeof(ethernet) && length <= sizeof(ethernet) - offset);
  reads++; memcpy(target, ethernet + offset, length); return 0;
}
static void release_packet(void *context) { assert(context == ethernet); releases++; }
static void receive_packet(void *context, size_t length, nw_packet_reader reader) {
  u8 bytes[1600]; assert(length == sizeof(bytes) && !reader(context, 0, bytes, length));
  assert(!memcmp(bytes, ethernet, length));
  assert(!reader(context, 20, bytes, 100) && !memcmp(bytes, ethernet + 20, 100)); receives++;
}
static void authorized_fixture(void) {
  /* Simulate port authorization; the original MAC still has no radio peer. */
  memzero_explicit(&ui, sizeof(ui)); /* This fixture's new request has been consumed. */
  u8 bytes[64]; struct nw_control_builder b; struct nw_control_view view;
  assert(!nw_control_begin(&b, bytes, sizeof(bytes), NW_CONTROL_REQUEST, NW_CONTROL_SET_PORT, 1, 1, 1, 0));
  assert(!nw_control_decode(bytes, b.length, &view)); event(NW_CONTROL_SET_PORT, 1, &view);
}
static void data_boundary(struct net_device *dev) {
  for (unsigned i = 0; i < sizeof(ethernet); i++) ethernet[i] = (u8)i;
  ethernet[0] = 2; ethernet[6] = 2; ethernet[12] = 8; ethernet[13] = 0;
  authorized_fixture();
  assert(!nw_wifi_tx_packet(ethernet, 60, read_packet, release_packet));
  wiphy_lock(dev->ieee80211_ptr->wiphy); nw_mainline_poll(); lx_pump(); wiphy_unlock(dev->ieee80211_ptr->wiphy);
  assert(reads == 1 && releases == 1 && !nw_mainline_pending());
  assert(!nw_wifi_tx_packet(ethernet, 60, read_packet, release_packet));
  nw_wifi_disconnect(); nw_mainline_poll(); lx_pump();
  assert(reads == 1 && releases == 2); /* A previous connection's payload is never copied or sent. */
  assert(nw_wifi_tx_packet(ethernet, 60, read_packet, release_packet) == -ENOBUFS && releases == 2);
  authorized_fixture();
  unsigned allocs_before_tx = allocations;
  for (unsigned i = 0; i < NW_TX_RING_SLOTS; i++) {
    int wake_needed = -1;
    assert(!nw_wifi_tx_packet_ex(ethernet, 60, read_packet, release_packet, 0u, &wake_needed));
    assert(wake_needed == (i == 0 ? 1 : 0));
  }
  assert(allocations == allocs_before_tx); /* Fixed-ring TX must perform zero heap allocations per enqueue. */
  int wake_overflow = -1;
  assert(nw_wifi_tx_packet_ex(ethernet, 60, read_packet, release_packet, 0u, &wake_overflow) == -ENOBUFS && wake_overflow == 0);
  nw_wifi_disconnect(); nw_mainline_poll(); for (unsigned i = 0; i < 16; i++) lx_pump();
  assert(!nw_mainline_pending() && reads == 1 && releases == NW_TX_RING_SLOTS + 2u);
  struct sk_buff *parent = alloc_skb(1632, GFP_KERNEL), *child = alloc_skb(64, GFP_KERNEL); assert(parent && child);
  skb_reserve(parent, 32); memcpy(skb_put(parent, 1600), ethernet, 1600);
  skb_reserve(child, 32); memcpy(skb_put(child, 32), ethernet, 32);
  struct page *page = virt_to_head_page(parent->head); get_page(page);
  skb_add_rx_frag(child, 0, page, (int)(parent->data + 32 - parent->head), 1568, 1568); kfree_skb(parent);
  struct nw_wifi_events events = { .rx_packet = receive_packet }; nw_wifi_set_events(&events);
  child->protocol = eth_type_trans(child, dev);
  struct nw_buffer_stats before, after; nw_wifi_buffer_stats_get(&before);
  assert(!dev->input(dev, child) && receives == 1); nw_wifi_buffer_stats_get(&after);
  assert(before.dma_allocations == after.dma_allocations && after.live_dma + 2 == before.live_dma);
}
static int copy_message(void *source, void *target, size_t length) { memcpy(target, source, length); return 0; }
static bool last_scan_success;
static void scan_completed(int success) { scan_completions++; last_scan_success = success != 0; }
static unsigned join_completions, signal_updates, link_losses;
static int join_result, last_link_loss_reason;
static void joined(int result) { join_completions++; join_result = result; }
static void lost_link(int reason) { link_losses++; last_link_loss_reason = reason; }
static void signal_changed(const struct nw_wifi_status *copy) { assert(copy->state == NW_STA_UP && copy->signal_dbm < 0); signal_updates++; }
static void join_completion_and_signal(void) {
  const struct nw_wifi_events callbacks = {.connect_done = joined, .link_lost = lost_link, .link_update = signal_changed}; nw_wifi_set_events(&callbacks);
  const u8 name[] = "timeout", address[] = {2,3,4,5,6,7}, other[] = {2,3,4,5,6,8};
  assert(!nw_wifi_connect(name, sizeof(name) - 1, NULL, NULL, 0));
  ticks += 29999; nw_mainline_run(); assert(join_waiting && !join_completions);
  ticks++; nw_mainline_run(); assert(!join_waiting && join_completions == 1 && join_result == NW_RES_TIMEOUT && status.state == NW_STA_IDLE);
  nw_mainline_run(); assert(join_completions == 1);
  assert(!nw_wifi_connect(name, sizeof(name) - 1, NULL, NULL, 0)); nw_wifi_disconnect();
  ticks += 30001; nw_mainline_run(); assert(!join_waiting && join_completions == 1);
  memzero_explicit(&ui, sizeof(ui)); status.state = NW_STA_AUTH;
  u8 bytes[256]; struct nw_control_builder builder; struct nw_control_view view;
  assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_EVENT, NW_CONTROL_ASSOC_RESULT, 0, 1, 1, 0));
  assert(!nw_control_put_u32(&builder, NW_CONTROL_ATTR_STATUS_CODE, 0));
  assert(!nw_control_put(&builder, NW_CONTROL_ATTR_BSSID, address, sizeof(address)));
  assert(!nw_control_put_u32(&builder, NW_CONTROL_ATTR_FREQUENCY, 5180));
  assert(!nw_control_put_u32(&builder, NW_CONTROL_ATTR_SIGNAL, (u32)-46));
  assert(!nw_control_decode(bytes, builder.length, &view)); event(NW_CONTROL_ASSOC_RESULT, 0, &view);
  assert(status.state == NW_STA_KEYS && status.signal_dbm == -46 && !bss_count);
  authorized_fixture(); assert(join_completions == 2);
  nw_mainline_signal_update(address, -40); assert(signal_updates == 1 && status.signal_dbm == -40);
  nw_mainline_signal_update(address, -41); nw_mainline_signal_update(other, -60);
  nw_mainline_signal_update(address, 0); nw_mainline_signal_update(address, -200);
  assert(signal_updates == 1 && status.signal_dbm == -40);
  ticks += 30001; nw_mainline_run(); assert(join_completions == 2 && status.state == NW_STA_UP);
  /* Involuntary disconnect notifies link_lost and queues DISCONNECT_REQUEST to stop standby scan storms. */
  assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_EVENT, NW_CONTROL_DISCONNECTED, 0, 1, 1, 0));
  assert(!nw_control_put_u32(&builder, NW_CONTROL_ATTR_REASON, 4));
  assert(!nw_control_decode(bytes, builder.length, &view)); event(NW_CONTROL_DISCONNECTED, 0, &view);
  assert(link_losses == 1 && last_link_loss_reason == 4 && status.state == NW_STA_IDLE && ui.operation == NW_CONTROL_DISCONNECT_REQUEST);
  nw_wifi_disconnect(); nw_mainline_run();
}
static void join_channel_hint(void) {
  const u8 name[] = "hint", first[] = {2,3,4,5,6,7}, second[] = {2,3,4,5,6,8};
  bss_count = 2;
  for (unsigned i = 0; i < bss_count; i++) {
    memset(&bsses[i], 0, sizeof(bsses[i])); bsses[i].ssid_len = sizeof(name) - 1;
    memcpy(bsses[i].ssid, name, sizeof(name) - 1);
  }
  memcpy(bsses[0].bssid, first, ETH_ALEN); bsses[0].signal_dbm = -60; bsses[0].freq_mhz = 2412;
  memcpy(bsses[1].bssid, second, ETH_ALEN); bsses[1].signal_dbm = -40; bsses[1].freq_mhz = 5180;
  assert(!nw_wifi_connect(name, sizeof(name) - 1, NULL, NULL, 0) && ui.frequency == 5180);
  u8 bytes[64]; struct nw_control_builder builder; struct nw_control_view view;
  assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_REQUEST, NW_CONTROL_SET_PORT, 1, 1, 1, 0));
  assert(!nw_control_decode(bytes, builder.length, &view)); event(NW_CONTROL_SET_PORT, 1, &view);
  assert(status.state == NW_STA_AUTH); /* Old authorization cannot complete a queued new join. */
  assert(!nw_wifi_connect(name, sizeof(name) - 1, first, NULL, 0) && ui.frequency == 2412);
  assert(!nw_wifi_connect((const u8 *)"missing", 7, NULL, NULL, 0) && !ui.frequency);
  memcpy(status.bssid, first, ETH_ALEN); status.state = NW_STA_UP;
  nw_mainline_rate_update(first, 12010); nw_mainline_rate_update(second, 999);
  struct nw_wifi_status copy; nw_wifi_status_get(&copy); assert(copy.tx_rate_100kbps == 12010);
  nw_wifi_power(1); nw_mainline_run(); nw_wifi_status_get(&copy);
  assert(!copy.tx_rate_100kbps); bss_count = 0;
  authorized_fixture(); event(NW_CONTROL_SET_PORT, 0, &view); nw_wifi_status_get(&copy);
  assert(copy.state == NW_STA_IDLE && !copy.ssid_len && !copy.freq_mhz && !copy.tx_rate_100kbps);
  authorized_fixture(); event(NW_CONTROL_SET_OPERSTATE, 0, &view); nw_wifi_status_get(&copy);
  assert(copy.state == NW_STA_IDLE && !copy.ssid_len);
}
static void power_and_scan_ordering(struct net_device *dev) {
  struct nw_wifi_events callbacks = {.scan_done = scan_completed}; nw_wifi_set_events(&callbacks);
  nw_wifi_power(0); assert(nw_wifi_scan(NULL, 0) == -ENETDOWN); nw_mainline_run();
  assert(!netif_running(dev) && !radio.pending && !radio.enabled);
  nw_wifi_power(1); assert(!nw_wifi_scan(NULL, 0));
  assert(radio.pending && ui.operation == NW_CONTROL_SCAN_REQUEST); /* Scan cannot replace the power vote. */
  nw_mainline_run(); assert(netif_running(dev) && !radio.pending && radio.enabled);
  assert(scan_waiting && ui.operation == NW_CONTROL_SCAN_REQUEST); /* No user daemon has connected yet. */
  assert(!nw_wifi_scan(NULL, 0)); ticks += 20001; nw_mainline_run();
  assert(!scan_waiting && !ui.operation && scan_completions == 1);
  nw_wifi_disconnect(); assert(nw_wifi_teardown_pending() && !nw_wifi_scan(NULL, 0) && ui.operation == NW_CONTROL_DISCONNECT_REQUEST);
  nw_mainline_run(); assert(scan_completions == 2 && !nw_wifi_teardown_pending()); /* Scan cannot replace a queued disconnect either. */
  nw_wifi_power(1); assert(nw_wifi_teardown_pending()); nw_mainline_run(); assert(!nw_wifi_teardown_pending());
}
static void notification_boundary(struct net_device *dev) {
  uint64_t session; assert(!nw_wifi_control_attach(&session));
  u8 bytes[64]; struct nw_control_builder info;
  assert(!nw_control_begin(&info, bytes, sizeof(bytes), NW_CONTROL_REQUEST, NW_CONTROL_INFO, 1, session, 0, 0));
  assert(!nw_wifi_control_receive(session, info.length, copy_message, bytes)); nw_wifi_control_poll(); lx_pump();
  cfg80211_cqm_beacon_loss_notify(dev, GFP_KERNEL); nw_wifi_control_poll(); lx_pump();
  assert(wireless_events == 1);
  struct nw_control_view view; size_t length;
  assert(!nw_control_decode(last_wireless, last_wireless_length, &view));
  const u8 *encoded = nw_control_get(&view, NW_CONTROL_ATTR_FRAME, &length);
  assert(encoded && length >= 20 && get_unaligned_le32(encoded) == length && encoded[16] == NL80211_CMD_NOTIFY_CQM);
  unsigned remaining = length - 20; const u8 *at = encoded + 20; bool found = false;
  while (remaining >= 4) {
    unsigned size = get_unaligned_le16(at), aligned = NLA_ALIGN(size);
    assert(size >= 4 && aligned <= remaining);
    if ((get_unaligned_le16(at + 2) & NLA_TYPE_MASK) == NL80211_ATTR_CQM) {
      assert(size == 8 && get_unaligned_le16(at + 4) == 4 &&
        get_unaligned_le16(at + 6) == NL80211_ATTR_CQM_BEACON_LOSS_EVENT); found = true;
    }
    at += aligned; remaining -= aligned;
  }
  assert(found && !remaining);
  /* With a live control owner, disconnect stays pending until nw_mainline_run drains begin_attempt + event_send. */
  nw_wifi_disconnect();
  assert(nw_wifi_teardown_pending() && ui.operation == NW_CONTROL_DISCONNECT_REQUEST);
  nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  assert(!nw_wifi_teardown_pending() && !ui.operation);
  struct sk_buff *old = nlmsg_new(32, GFP_KERNEL); assert(old);
  const struct genl_family family = {.id = 0x13, .version = 1};
  void *header = genlmsg_put(old, 0, 0, &family, 0, NL80211_CMD_NOTIFY_CQM); assert(header); genlmsg_end(old, header);
  nw_wifi_control_detach(session); nw_wifi_control_poll(); lx_pump();
  assert(genlmsg_unicast(NULL, old, 1) == -ESTALE && wireless_events == 1);
}
/* The channels airportd asks for reach the supplicant: a scan of every band takes about 16 s on WCN7850, past the 12 s the UI waits. */
static const u8 *sent_scan_attribute(unsigned type, size_t *length) {
  static struct nw_control_view view; assert(!nw_control_decode(last_scan_request, last_scan_request_length, &view));
  return nw_control_get(&view, type, length);
}
static void scan_frequencies_reach_the_supplicant(void) {
  const u32 two[] = {2437, 5180}; size_t length = 0;
  unsigned before = scan_requests_sent;
  /* Disconnect requests with no attached control owner drain immediately instead of wedging the UI slot. */
  assert(!ui.operation && !nw_wifi_teardown_pending() && !scan_waiting);
  uint64_t session; assert(!nw_wifi_control_attach(&session));
  u8 bytes[64]; struct nw_control_builder info;
  assert(!nw_control_begin(&info, bytes, sizeof(bytes), NW_CONTROL_REQUEST, NW_CONTROL_INFO, 1, session, 0, 0));
  assert(!nw_wifi_control_receive(session, info.length, copy_message, bytes)); nw_wifi_control_poll(); lx_pump();
  assert(!nw_wifi_scan_frequencies(NULL, 0, two, ARRAY_SIZE(two))); nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  assert(scan_requests_sent == before + 1);
  const u8 *frequencies = sent_scan_attribute(NW_CONTROL_ATTR_SCAN_FREQUENCIES, &length);
  assert(frequencies && length == 8 && get_unaligned_le32(frequencies) == 2437 && get_unaligned_le32(frequencies + 4) == 5180);
  assert(!sent_scan_attribute(NW_CONTROL_ATTR_SSID, &length));
  ticks += 20001; nw_mainline_run();
  const u8 name[] = "hidden";
  assert(!nw_wifi_scan_frequencies(name, 6, two, 1)); nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  frequencies = sent_scan_attribute(NW_CONTROL_ATTR_SCAN_FREQUENCIES, &length);
  assert(frequencies && length == 4 && get_unaligned_le32(frequencies) == 2437);
  const u8 *ssid = sent_scan_attribute(NW_CONTROL_ATTR_SSID, &length); assert(ssid && length == 6 && !memcmp(ssid, name, 6));
  ticks += 20001; nw_mainline_run();
  /* A plain scan names no channel; a targeted scan arriving while an all-band scan is running is queued, not dropped. */
  assert(!nw_wifi_scan(NULL, 0)); nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  assert(!sent_scan_attribute(NW_CONTROL_ATTR_SCAN_FREQUENCIES, &length) && scan_waiting && active_scan_unscoped);
  assert(!nw_wifi_scan_frequencies(name, 6, two, ARRAY_SIZE(two)));
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(scan_waiting && !active_scan_unscoped && ui.operation == NW_CONTROL_SCAN_REQUEST);
  nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  frequencies = sent_scan_attribute(NW_CONTROL_ATTR_SCAN_FREQUENCIES, &length);
  assert(frequencies && length == 8 && get_unaligned_le32(frequencies) == 2437 && get_unaligned_le32(frequencies + 4) == 5180);
  ssid = sent_scan_attribute(NW_CONTROL_ATTR_SSID, &length); assert(ssid && length == 6 && !memcmp(ssid, name, 6));
  ticks += 20001; nw_mainline_run();
  /* All 64 frequencies reach the supplicant; 65 are refused so the caller scans every band instead. */
  u32 max_freqs[NW_WIFI_SCAN_FREQUENCIES_MAX];
  for (unsigned i = 0; i < ARRAY_SIZE(max_freqs); i++) max_freqs[i] = 2412 + 5 * (i % 13) + (i >= 13 ? 2768 + 20 * (i - 13) : 0);
  assert(!nw_wifi_scan_frequencies(NULL, 0, max_freqs, ARRAY_SIZE(max_freqs)));
  nw_mainline_run(); nw_wifi_control_poll(); lx_pump();
  frequencies = sent_scan_attribute(NW_CONTROL_ATTR_SCAN_FREQUENCIES, &length);
  assert(frequencies && length == NW_WIFI_SCAN_FREQUENCIES_MAX * 4 && get_unaligned_le32(frequencies) == max_freqs[0] &&
         get_unaligned_le32(frequencies + (NW_WIFI_SCAN_FREQUENCIES_MAX - 1) * 4) == max_freqs[NW_WIFI_SCAN_FREQUENCIES_MAX - 1]);
  ticks += 20001; nw_mainline_run();
  u32 many[NW_WIFI_SCAN_FREQUENCIES_MAX + 1]; for (unsigned i = 0; i < ARRAY_SIZE(many); i++) many[i] = 2412 + 5 * (i % 13);
  assert(nw_wifi_scan_frequencies(NULL, 0, many, ARRAY_SIZE(many)) == -EINVAL);
  assert(nw_wifi_scan_frequencies(NULL, 0, NULL, 1) == -EINVAL);
  nw_wifi_control_detach(session); nw_wifi_control_poll(); lx_pump();
}
/* A held network's age is the time since it was last heard, as of the read. The list is taken when a scan ends, and a board
 * that answers the system from it while joined asks for no scan: an age taken with the list stood still, and so did every
 * network in it. The time asleep counts, also between the frame and the list: the running clock stands still there. */
static void pass(unsigned ms) { ticks += ms; (void)lx_now_ms(); nw_mainline_run(); }
static void hear(const u8 *bssid) {
  struct wiphy *wiphy = expected_hw->wiphy; struct ieee80211_channel *channel = ieee80211_get_channel(wiphy, 5180); assert(channel);
  static const u8 elements[] = {WLAN_EID_SSID, 4, 'h', 'e', 'l', 'd'};
  struct cfg80211_bss *bss = cfg80211_inform_bss(wiphy, channel, CFG80211_BSS_FTYPE_PRESP, bssid, 0, WLAN_CAPABILITY_ESS, 100,
                                                 elements, sizeof(elements), 0, GFP_KERNEL);
  assert(bss); cfg80211_put_bss(wiphy, bss);
}
static bool held(const u8 *bssid, u32 *age) {
  struct nw_bss_info info;
  for (int i = 0; i < nw_wifi_bss_count(); i++) {
    assert(!nw_wifi_bss_get(i, &info)); if (memcmp(info.bssid, bssid, ETH_ALEN)) continue;
    if (age) *age = info.age_ms; return true;
  }
  return false;
}
static u32 held_age(const u8 *bssid) { u32 age = 0; assert(held(bssid, &age)); return age; }
static void held_age_is_taken_at_the_read(void) {
  const u8 near[] = {2, 9, 9, 9, 9, 1}, before_sleep[] = {2, 9, 9, 9, 9, 2};
  pass(1); hear(near);
  pass(3000); event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(held_age(near) == 3000);
  ticks += 5000; assert(held_age(near) == 8000);    /* no scan since: it is still 5 s older */
  asleep += 20000; assert(held_age(near) == 28000); /* nor does the sleep leave it as it was */
  /* Heard, then asleep, then listed: the sleep lies between the frame and the list. */
  pass(1000); hear(before_sleep);
  pass(500); asleep += 30000; pass(2000);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(held_age(before_sleep) == 32500 && held_age(near) == 61500);
  /* The joined network is heard for as long as the link is up: mac80211 ends the link when its beacons stop. */
  lx_shared_spin_lock(&boundary_lock); memcpy(status.bssid, near, ETH_ALEN); status.state = NW_STA_UP; lx_shared_spin_unlock(&boundary_lock);
  ticks += 40000; assert(!held_age(near) && held_age(before_sleep) == 72500);
  lx_shared_spin_lock(&boundary_lock); clear_connection(NW_STA_IDLE); lx_shared_spin_unlock(&boundary_lock);
  assert(held_age(near) == 101500);
  /* More wakes than are kept between the frame and the list: the sleeps of the kept wakes count, the ones before them do not. */
  const u8 many_wakes[] = {2, 9, 9, 9, 9, 3};
  pass(100); hear(many_wakes);
  for (unsigned i = 0; i < WAKES_MAX + 3; i++) { asleep += 10000; pass(100); }
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(held_age(many_wakes) == (WAKES_MAX + 3) * 100 + WAKES_MAX * 10000);
}
/* cfg80211 keeps every network it has heard, the oldest first, and the list has 128 places: a network not heard for two
 * minutes when the scan ends is left out, so the ones in range find a place. The joined network always has one. */
static void held_list_leaves_out_long_unheard(void) {
  const u8 gone[] = {2, 8, 8, 8, 8, 1}, joined[] = {2, 8, 8, 8, 8, 2}, here[] = {2, 8, 8, 8, 8, 3};
  pass(1); hear(gone); hear(joined);
  asleep += HELD_MS; pass(1000); hear(here);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(!held(gone, NULL) && !held(joined, NULL) && held_age(here) == 0 && nw_wifi_bss_count() == 1);
  lx_shared_spin_lock(&boundary_lock); memcpy(status.bssid, joined, ETH_ALEN); status.state = NW_STA_UP; lx_shared_spin_unlock(&boundary_lock);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(!held(gone, NULL) && held(joined, NULL) && held(here, NULL) && nw_wifi_bss_count() == 2);
  /* More networks in range than places, the joined one heard last of all: it takes the last place. */
  const u8 late[] = {2, 8, 8, 8, 8, 4}; u8 crowd[ETH_ALEN] = {2, 7, 7, 7, 0, 0};
  for (unsigned i = 0; i < UI_BSS_MAX + 4; i++) { crowd[4] = i >> 8; crowd[5] = i; hear(crowd); }
  hear(late);
  lx_shared_spin_lock(&boundary_lock); memcpy(status.bssid, late, ETH_ALEN); lx_shared_spin_unlock(&boundary_lock);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  assert(nw_wifi_bss_count() == UI_BSS_MAX && held(late, NULL));
  lx_shared_spin_lock(&boundary_lock); clear_connection(NW_STA_IDLE); lx_shared_spin_unlock(&boundary_lock);
}
static unsigned p2p_roc_stops, p2p_roc_ends;
static enum nw_roc_end_reason p2p_last_end_reason;
static int p2p_mock_stop_roc(void *ctx, uint8_t vdev_id, uint32_t scan_id) {
  (void)ctx; (void)vdev_id; (void)scan_id; p2p_roc_stops++; return 0;
}
static void p2p_mock_on_ended(void *ctx, uint64_t cookie, uint32_t freq_mhz,
                              uint32_t home_freq_mhz, enum nw_roc_end_reason reason) {
  (void)ctx; (void)cookie; (void)freq_mhz; (void)home_freq_mhz;
  p2p_roc_ends++; p2p_last_end_reason = reason;
}
static void p2p_mainline_coex_and_preemption(void) {
  /* Default idle state: next_wait returns maximum untouched, primary VDEV initialized. */
  assert(nw_mainline_next_wait_ms(1000) == 1000);
  struct nw_vdev_table *vdevs = nw_mainline_p2p_vdevs();
  struct nw_roc_engine *roc = nw_mainline_p2p_roc();
  struct nw_sta_coex_state coex;
  nw_mainline_p2p_coex_get(&coex);
  assert(vdevs->initialized && coex.radio_enabled && !coex.sleeping && !coex.scanning);
  const struct nw_roc_ops roc_ops = { .stop_hw_roc = p2p_mock_stop_roc, .on_ended = p2p_mock_on_ended };
  nw_roc_init(roc, &roc_ops, NULL);
  uint8_t awdl_vdev = NW_P2P_VDEV_INVALID;
  struct nw_vdev_wmi_create_desc cdesc;
  assert(!nw_vdev_create_secondary(vdevs, NW_VDEV_ROLE_AWDL, NULL, &coex, &awdl_vdev, &cdesc));
  uint64_t cookie = 0;
  /* Start ROC on AWDL ch 149 -> next_wait bounds to remaining dwell; STA scan preempts cleanly. */
  assert(!nw_roc_request(roc, vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, 64, ticks, &cookie));
  assert(!nw_roc_on_foreign_chan(roc, NW_AWDL_SOCIAL_CH_149_MHZ, ticks));
  assert(nw_mainline_next_wait_ms(1000) == 64);
  assert(!nw_wifi_scan(NULL, 0));
  assert(nw_mainline_next_wait_ms(1000) == 0);
  nw_mainline_run();
  assert(p2p_roc_stops == 1 && roc->state == NW_ROC_CANCELLING);
  nw_roc_on_scan_complete(roc, false);
  assert(p2p_roc_ends == 1 && p2p_last_end_reason == NW_ROC_END_PREEMPT_SCAN && roc->state == NW_ROC_IDLE);
  /* Finish scan so coex allows ROC again, then verify power-off preempts with PREEMPT_SLEEP. */
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  nw_mainline_p2p_coex_get(&coex); assert(!coex.scanning);
  assert(!nw_roc_request(roc, vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_44_MHZ, 64, ticks, &cookie));
  assert(!nw_roc_on_foreign_chan(roc, NW_AWDL_SOCIAL_CH_44_MHZ, ticks));
  nw_wifi_power(0); nw_mainline_run();
  assert(p2p_roc_stops == 2 && roc->state == NW_ROC_CANCELLING);
  nw_roc_on_scan_complete(roc, false);
  assert(p2p_roc_ends == 2 && p2p_last_end_reason == NW_ROC_END_PREEMPT_SLEEP && roc->state == NW_ROC_IDLE);
  /* Restore radio on and clean up secondary VDEV so teardown matches default idle state. */
  nw_wifi_power(1); nw_mainline_run();
  struct nw_vdev_wmi_delete_desc ddesc;
  assert(!nw_vdev_delete_guarded(vdevs, roc, awdl_vdev, &ddesc));
  assert(nw_mainline_next_wait_ms(1000) == 1000);
}
static void awdl_live_bridge_bugs_bcd_regression(struct net_device *dev) {
  (void)dev;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  awdl_rx_filter_state = 0; awdl_rx_filter_calls = 0;
  warn_count = 0;

  /* Prepare a single-channel 5180 MHz AWDL schedule so all slots hit expected_hw's 5180 MHz channel. */
  uint16_t seq5180[16];
  for (unsigned i = 0; i < 16; i++) seq5180[i] = 5180u;
  assert(!nw_wifi_awdl_set_chanseq(seq5180, 16));

  /* Bug D (1): STA scanning & authenticating must prevent P2P_DEVICE creation. */
  assert(!nw_wifi_scan(NULL, 0));
  assert(!nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL));
  nw_mainline_run();
  assert(interfaces == 1 && awdl_rx_filter_state == 0 && hw_roc_starts == 0);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  const u8 join_ssid[] = "test-awdl-coex";
  assert(!nw_wifi_connect(join_ssid, sizeof(join_ssid) - 1, NULL, NULL, 0));
  nw_mainline_run();
  assert(interfaces == 1 && awdl_rx_filter_state == 0 && hw_roc_starts == 0);
  authorized_fixture();

  /* STA is now UP -> AWDL creates P2P_DEVICE, sets 3-mode RXDMA filter to mode 1
   * (ACTION/ACTION_NOACK mgmt only, zero MD/MO data), starts HW ROC, and coalesces PSF/MIF TX. */
  nw_mainline_run();
  assert(interfaces == 2 && awdl_rx_filter_state == 1 && hw_roc_starts == 1);
  assert(hw_roc_last_duration >= 36u && hw_roc_min_duration >= 36u);
  assert(p2p_roc.state == NW_ROC_ON_CHANNEL && warn_count == 0);

  /* Duty-cycled monitor vdev (diagnostic bit 13): created once, started while the ROC holds an AWDL channel off
   * en0's, deleted when the bit is cleared (the ROC keeps running for the checks below). */
  awdl_mon_vdev_mode_n = 0;
  assert(nw_awdl_diag_rxcfg(1, 8192 | 8) == (8192 | 8));
  nw_mainline_run();
  assert(awdl_mon_vdev_mode_n >= 2u && awdl_mon_vdev_modes[0] == 18 && awdl_mon_vdev_modes[1] == 19);
  assert(nw_awdl_diag_rxcfg(1, 0) == 0);
  /* ROC scan variants live in bits 16 and 17. */
  assert(nw_awdl_rxcfg_roc_flags() == 0);
  assert(nw_awdl_diag_rxcfg(1, NW_AWDL_RXCFG_ROC_NO_PROMISC | NW_AWDL_RXCFG_STICKY) ==
         (NW_AWDL_RXCFG_ROC_NO_PROMISC | NW_AWDL_RXCFG_STICKY));
  assert(nw_awdl_rxcfg_roc_flags() == 1);
  assert(nw_awdl_diag_rxcfg(1, NW_AWDL_RXCFG_ROC_NO_PROMISC | NW_AWDL_RXCFG_ROC_ACTIVE | NW_AWDL_RXCFG_STICKY) ==
         (NW_AWDL_RXCFG_ROC_NO_PROMISC | NW_AWDL_RXCFG_ROC_ACTIVE | NW_AWDL_RXCFG_STICKY));
  assert(nw_awdl_rxcfg_roc_flags() == 3);
  assert(nw_awdl_diag_rxcfg(1, NW_AWDL_RXCFG_MAX + 1) == -EINVAL);
  assert(nw_awdl_diag_rxcfg(1, 0) == 0);
  assert(nw_awdl_rxcfg_roc_flags() == 0);
  nw_mainline_run();
  assert(awdl_mon_vdev_mode_n >= 1u && awdl_mon_vdev_modes[awdl_mon_vdev_mode_n - 1u] == 16);
  awdl_mon_vdev_mode_n = 0;

  /* Peer discovery (peer_count 0 -> 1) promotes RXDMA filter from mode 1 to mode 2 (+ MD/MO data). */
  const u8 peer_mac_bcd[6] = {0x02, 0x33, 0x44, 0x55, 0x66, 0x77};
  const u8 bcast_bcd[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  u8 psf_body_bcd[16] = {0x7fu, 0x00u, 0x17u, 0xf2u, 0x08u, 0x10u, NW_AWDL_SUBTYPE_PSF, 0};
  u8 psf_dot11_bcd[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len_bcd = 0;
  assert(nw_awdl_wrap_raw_action_frame(bcast_bcd, peer_mac_bcd, NULL, 1u, psf_body_bcd,
                                       sizeof(psf_body_bcd), psf_dot11_bcd,
                                       sizeof(psf_dot11_bcd), &psf_len_bcd) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf_dot11_bcd, psf_len_bcd, 5180u, -45, 50000ULL) == 1);
  nw_mainline_run();
  /* Mode 2 needs the peer AND a ready ROC off the home channel: one more step lets the ROC come up. */
  nw_mainline_run();
  assert(awdl_rx_filter_state == 2);

  /* Bug C: AWDL data TX with >= 20 ms remaining coalesces onto active ROC (no secondary 10 ms ROC). */
  uint8_t eth_ip6[60];
  memset(eth_ip6, 0, sizeof(eth_ip6));
  eth_ip6[0] = 0x33; eth_ip6[1] = 0x33; eth_ip6[5] = 0xfb;
  eth_ip6[6] = 0x02; eth_ip6[7] = 0x11; eth_ip6[11] = 0x22;
  eth_ip6[12] = 0x86; eth_ip6[13] = 0xdd; eth_ip6[14] = 0x60;
  struct nw_wifi_awdl_status st_before, st_after;
  nw_wifi_awdl_status_get(&st_before);
  assert(!nw_wifi_awdl_tx(eth_ip6, sizeof(eth_ip6)));
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st_after);
  assert(st_after.tx_data == st_before.tx_data + 1u);
  assert(hw_roc_starts == 1 && hw_roc_min_duration >= 36u && warn_count == 0);

  /* Advance close to HW ROC expiry (remaining = 5 ms < 20 ms TX margin and < 10 ms mac80211 coalesce floor):
   * outgoing data frame must be HELD without spawning an untracked 10 ms secondary ROC! */
  ticks += hw_roc_last_duration - 5u;
  assert(!nw_wifi_awdl_tx(eth_ip6, sizeof(eth_ip6)));
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st_after);
  assert(st_after.tx_data == st_before.tx_data + 1u);
  assert(hw_roc_starts == 1 && hw_roc_min_duration >= 36u && warn_count == 0);

  /* Bug B (1): At HW dwell expiry, SW watchdog grace prevents premature cancel while HW expires. */
  ticks += 5u;
  nw_mainline_run();
  assert(hw_roc_cancels == 0 && p2p_roc.state == NW_ROC_ON_CHANNEL && warn_count == 0);

  /* Simulate HW expiry queueing local->hw_roc_done + latching scan_ev_complete WITHOUT pumping first,
   * while a STA scan concurrently requests ROC preemption -> drain-before-preempt avoids cancel & WARN_ON! */
  simulate_hw_roc_expire();
  assert(!nw_wifi_scan(NULL, 0));
  nw_mainline_run();
  lx_pump();
  assert(hw_roc_cancels == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
  assert(hw_roc_starts == 1 && hw_roc_min_duration >= 36u);

  /* Finish scan -> next ROC starts cleanly and drains the previously held AWDL data frame! */
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st_after);
  assert(hw_roc_starts == 2 && hw_roc_min_duration >= 36u);
  assert(st_after.tx_data == st_before.tx_data + 2u && warn_count == 0);

  /* Bug B (2): Even if HW expired (hw_roc_done queued on wiphy_work_list) AND scan_ev_complete is
   * NOT delivered before awdl_hw_stop_roc_cb runs, wiphy_work_flush retires the expired ROC before
   * rdev_cancel_remain_on_channel, preventing UAF & offchannel.c:790 WARN_ON(found)! */
  hw_roc_running = false;
  ieee80211_remain_on_channel_expired(expected_hw);
  nw_awdl_bridge_preempt_roc(NW_ROC_END_PREEMPT_SCAN);
  assert(hw_roc_cancels == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);

  /* Start a live ROC again so Bug D tests exercise teardown with an active ROC. */
  nw_mainline_run();
  assert(hw_roc_starts == 3 && p2p_roc.state == NW_ROC_ON_CHANNEL && interfaces == 2);

  /* Bug D (2): nw_cfg80211_begin_attempt() (STA join) cancels active ROC, tears down p2p_wdev,
   * restores stock RX filter, and drops open_count to 0 so ops.stop() runs cleanly! */
  uint64_t session;
  assert(!nw_wifi_control_attach(&session));
  u8 info_bytes[64]; struct nw_control_builder info;
  assert(!nw_control_begin(&info, info_bytes, sizeof(info_bytes), NW_CONTROL_REQUEST, NW_CONTROL_INFO, 1, session, 0, 0));
  assert(!nw_wifi_control_receive(session, info.length, copy_message, info_bytes));
  nw_wifi_control_poll(); lx_pump();
  unsigned stops_before = stops, cancels_before = hw_roc_cancels;
  assert(!nw_cfg80211_begin_attempt());
  assert(stops == stops_before + 1u);
  assert(hw_roc_cancels == cancels_before + 1u);
  assert(interfaces == 1 && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);

  /* Once STA is idle again, AWDL automatically re-creates p2p_wdev and resumes ROC (peer still live -> mode 2). */
  nw_mainline_run();
  nw_mainline_run();
  assert(interfaces == 2 && awdl_rx_filter_state == 2 && hw_roc_starts == 4 && p2p_roc.state == NW_ROC_ON_CHANNEL);

  /* Bug D (3): Wi-Fi OFF (nw_wifi_power(0)) tears down p2p_wdev BEFORE dev_close(primary) so
   * local->open_count drops to 0, ops.stop() runs, RX filter resets, and interfaces drops to 0. */
  stops_before = stops;
  nw_wifi_power(0);
  nw_mainline_run();
  assert(stops == stops_before + 1u);
  assert(interfaces == 0 && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);

  /* Wi-Fi ON (nw_wifi_power(1)) reopens primary; when unassociated & idle (no active STA scan/join),
   * AWDL automatically enables solo awdl-only mode (monitor vdev on ch 149 + ROC) so peer-to-peer
   * AirDrop works out-of-the-box without an AP. Any STA scan immediately preempts ROC & removes mon_vdev. */
  awdl_mon_vdev_mode_n = 0;
  unsigned starts_before = starts;
  nw_wifi_power(1);
  nw_mainline_run();
  assert(starts == starts_before + 1u && interfaces == 1);
  nw_mainline_run();
  nw_mainline_run();
  nw_mainline_run();
  assert(interfaces == 2 && p2p_roc.state != NW_ROC_IDLE && warn_count == 0);
  {
    bool solo = false;
    for (unsigned k = 0; k < awdl_mon_vdev_mode_n; k++)
      if (awdl_mon_vdev_modes[k] == (int)(NW_AWDL_MON_VDEV_SOLO | NW_AWDL_ONLY_MON_FREQ_MHZ)) solo = true;
    assert(solo);
  }
  /* STA scan preemption immediately releases ROC and deletes solo monitor vdev so STA never hits EBUSY. */
  awdl_mon_vdev_mode_n = 0;
  nw_awdl_bridge_preempt_roc(NW_ROC_END_PREEMPT_SCAN);
  assert(p2p_roc.state == NW_ROC_IDLE && !hw_roc_running && awdl_rx_filter_state == 0 && warn_count == 0);
  assert(awdl_mon_vdev_mode_n >= 1u && awdl_mon_vdev_modes[awdl_mon_vdev_mode_n - 1u] == 16);
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE && !hw_roc_running);
  ticks += 1600u;
  nw_mainline_run();
  nw_mainline_run();
  assert(interfaces == 2 && p2p_roc.state != NW_ROC_IDLE && warn_count == 0);

  /* Explicit rxcfg bit 15 still outlives awdl0 sleep and clears on radio power-off. */
  awdl_mon_vdev_mode_n = 0;
  assert(nw_awdl_diag_rxcfg(1, NW_AWDL_RXCFG_AWDL_ONLY) == NW_AWDL_RXCFG_AWDL_ONLY);
  nw_mainline_run();
  assert(!nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL));
  nw_mainline_run();
  assert(nw_awdl_diag_rxcfg(0, 0) == (NW_AWDL_RXCFG_AWDL_ONLY | NW_AWDL_RXCFG_STICKY));
  assert(!nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL));
  nw_mainline_run();
  assert(nw_awdl_diag_rxcfg(0, 0) == (NW_AWDL_RXCFG_AWDL_ONLY | NW_AWDL_RXCFG_STICKY));
  nw_mainline_run();
  nw_mainline_run();
  assert(interfaces == 2 && p2p_roc.state != NW_ROC_IDLE);
  nw_wifi_power(0);
  nw_mainline_run();
  assert(nw_awdl_diag_rxcfg(0, 0) == 0);
  nw_wifi_power(1);
  nw_mainline_run();
  nw_mainline_run();
  nw_mainline_run();
  assert(interfaces == 2 && p2p_roc.state != NW_ROC_IDLE && warn_count == 0);
  awdl_mon_vdev_mode_n = 0;

  /* Clean AWDL disable + control detach leaves zero leaks and balanced start/stop. */
  assert(!nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL));
  nw_mainline_run();
  assert(interfaces == 1 && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE);
  nw_wifi_control_detach(session); nw_wifi_control_poll(); lx_pump();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(warn_count == 0);
}
static unsigned cd88l_state_events, cd88l_action_rx_events;
static struct nw_wifi_awdl_action_meta cd88l_last_af_meta;
static u8 cd88l_last_af_body[NW_AWDL_MAX_FRAME_LEN];
static size_t cd88l_last_af_len;
static void cd88l_on_state_changed(const struct nw_wifi_awdl_status *st) {
  (void)st;
  cd88l_state_events++;
}
static void cd88l_on_action_rx(const struct nw_wifi_awdl_action_meta *meta,
                               const uint8_t *body, size_t len) {
  cd88l_action_rx_events++;
  cd88l_last_af_meta = *meta;
  assert(len <= sizeof(cd88l_last_af_body));
  memcpy(cd88l_last_af_body, body, len);
  cd88l_last_af_len = len;
}
static bool raw_frame_has_tlv(const u8 *frame, size_t len, u8 type, u16 *out_len) {
  if (len < NW_AWDL_MIN_ACTION_FRAME_LEN) return false;
  size_t pos = NW_AWDL_MIN_ACTION_FRAME_LEN;
  while (pos + 3u <= len) {
    u8 t = frame[pos];
    u16 l = (u16)((u16)frame[pos + 1u] | ((u16)frame[pos + 2u] << 8));
    pos += 3u;
    if (l > len - pos) return false;
    if (t == type) { if (out_len) *out_len = l; return true; }
    pos += l;
  }
  return false;
}
static void awdl_cd88l_fixes_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  mock_roc_switch_delay_ms = 0; mock_roc_defer_ready = false;
  tx_action_frames = 0; last_tx_len = 0;
  cd88l_state_events = 0; cd88l_action_rx_events = 0; cd88l_last_af_len = 0;
  warn_count = 0;

  const struct nw_wifi_awdl_events ev = {
    .state_changed = cd88l_on_state_changed,
    .action_rx = cd88l_on_action_rx,
  };
  nw_wifi_awdl_set_events(&ev);

  /* Bug 4C: Service TLVs configured BEFORE AWDL enable persist into initial PSF/MIF! */
  const u8 svc_tlvs[] = {
    0x02u, 0x09u, 0x00u, /* AWDL_SERVICE_RESPONSE_TLV (0x02, 9 B) */
    0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u, 0x09u,
  };
  assert(nw_wifi_awdl_set_service_tlvs(svc_tlvs, sizeof(svc_tlvs)) == 0);
  /* Alternating schedule [5220, 0, 5220, 0, ...] to exercise slot_freq toggles. */
  uint16_t alt_seq[16];
  for (unsigned i = 0; i < 16; i++) alt_seq[i] = (i & 1u) ? 0u : 5220u;
  assert(nw_wifi_awdl_set_chanseq(alt_seq, 16) == 0);

  /* Associate STA on 5180 MHz so AWDL 5220 MHz is genuinely off-channel. */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5180u;
  lx_shared_spin_unlock(&boundary_lock);

  /* Bug 2 (1): Even with 25 ms ROC channel-switch latency, awdl_hw_on_roc_ready
   * records real switch latency (>= 25 ms) AND PSF/MIF TX succeeds inside remaining slot! */
  mock_roc_switch_delay_ms = 25u;
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();
  mock_roc_switch_delay_ms = 0u;
  struct nw_awdl_ua_stats ua_lat;
  assert(nw_awdl_bridge_ua_stats_get(&ua_lat) == 0);
  assert(ua_lat.roc_lat_n >= 1u && ua_lat.roc_lat_max_ms >= 25u);
  struct nw_wifi_awdl_status st;
  nw_wifi_awdl_status_get(&st);
  assert(st.enabled == 1u && st.tx_psf >= 1u && st.tx_mif >= 1u);
  /* The P2P_DEVICE vif passed to the driver must carry awdl0's own MAC (params.macaddr), not perm_addr,
   * otherwise firmware creates the scan vdev with en0's MAC and RXPCU never ACKs frames to awdl0. */
  assert(memcmp(last_p2p_vif_addr, st.self_mac, 6u) == 0);
  /* Verify last transmitted PSF/MIF carries 0x12 ChanSeq, 0x06 ServiceParams (9 B), AND 0x02 ServiceResponse! */
  u16 tlv_len = 0;
  assert(raw_frame_has_tlv(last_tx_frame, last_tx_len, NW_AWDL_TLV_CHANSEQ, &tlv_len) && tlv_len == 38u);
  assert(raw_frame_has_tlv(last_tx_frame, last_tx_len, NW_AWDL_TLV_SERVICE_PARAMS, &tlv_len) && tlv_len == 9u);
  assert(raw_frame_has_tlv(last_tx_frame, last_tx_len, NW_AWDL_TLV_SERVICE_RESPONSE, &tlv_len) && tlv_len == 9u);
  assert(cd88l_state_events == 1u);

  /* Bug 1: Advance across 32 alternating AW slots (5220 <-> 0 = 32 slot_freq toggles):
   * state_changed MUST NOT fire on slot_freq toggles (zero 60 Hz event storm)! */
  for (unsigned s = 0; s < 32u; s++) {
    ticks += 16u;
    if (hw_roc_running && (s % 3u) == 2u) simulate_hw_roc_expire();
    nw_mainline_run();
  }
  assert(cd88l_state_events == 1u);

  /* Bug 4A: Action-Frame RX delivery (PSF, MIF, and auxiliary subtype 0x02) + self-echo filter. */
  const u8 peer_mac[6] = {0x02, 0x77, 0x88, 0x99, 0xaa, 0xbb};
  const u8 bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  u8 body[16 + sizeof(svc_tlvs)];
  memset(body, 0, sizeof(body));
  body[0] = 0x7fu; body[1] = 0x00u; body[2] = 0x17u; body[3] = 0xf2u;
  body[4] = 0x08u; body[5] = 0x10u; body[6] = NW_AWDL_SUBTYPE_PSF;
  memcpy(body + 16u, svc_tlvs, sizeof(svc_tlvs));
  u8 rx_dot11[NW_AWDL_MAX_FRAME_LEN];
  size_t rx_len = 0;
  /* Self-echoed frame must NOT fire action_rx. */
  assert(nw_awdl_wrap_raw_action_frame(bcast, st.self_mac, NULL, 1u, body, sizeof(body),
                                       rx_dot11, sizeof(rx_dot11), &rx_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(rx_dot11, rx_len, 5220u, -40, 100001ULL) == 1);
  /* Peer PSF, MIF, and auxiliary subtype 0x02 must ALL fire action_rx with exact meta & body! */
  const u8 subtypes[3] = { NW_AWDL_SUBTYPE_PSF, NW_AWDL_SUBTYPE_MIF, 0x02u };
  for (unsigned i = 0; i < 3u; i++) {
    body[6] = subtypes[i];
    assert(nw_awdl_wrap_raw_action_frame(bcast, peer_mac, NULL, (uint16_t)(10u + i),
                                         body, sizeof(body),
                                         rx_dot11, sizeof(rx_dot11), &rx_len) == 0);
    assert(nw_awdl_mgmt_rx_hook(rx_dot11, rx_len, 5220u, -47, 200000ULL + i) == 1);
  }
  nw_mainline_run();
  assert(cd88l_action_rx_events == 3u);
  assert(memcmp(cd88l_last_af_meta.src_mac, peer_mac, 6u) == 0);
  assert(memcmp(cd88l_last_af_meta.dst_mac, bcast, 6u) == 0);
  assert(memcmp(cd88l_last_af_meta.bssid, nw_awdl_default_bssid, 6u) == 0);
  assert(cd88l_last_af_meta.rssi_dbm == -47 && cd88l_last_af_meta.subtype == 0x02u);
  assert(cd88l_last_af_meta.freq_mhz == 5220u && cd88l_last_af_meta.rx_ts_us == 200002ULL);
  assert(cd88l_last_af_len == sizeof(body) && memcmp(cd88l_last_af_body, body, sizeof(body)) == 0);
  /* Peer discovery changed peer_count 0 -> 1, so state_changed fired once cleanly. */
  assert(cd88l_state_events == 2u);

  /* Switch to continuous 5220 MHz schedule so subsequent Bug 2 (async) / Bug 4B / Bug 5
   * checks deterministically land on an active 5220 MHz slot at any tick. */
  uint16_t all_5220[16];
  for (unsigned i = 0; i < 16; i++) all_5220[i] = 5220u;
  assert(nw_wifi_awdl_set_chanseq(all_5220, 16) == 0);

  /* Bug 2 (2) + Bug 4B: Async delayed FOREIGN_CHAN (25 ms after ROC start) refreshes hw_roc_start_ms
   * and transmits queued nw_wifi_awdl_tx_action frames with exact 802.11 Action header! */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE);
  ticks += 300u; /* clear any off-channel home gap */
  mock_roc_defer_ready = true;
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_STARTING);
  /* Audit regression (busy-spin): queueing AF while ROC is STARTING wakes once
   * (next_wait == 0), then after nw_mainline_run() cannot TX yet, next_wait MUST
   * be > 0 so the kernel Wi-Fi worker sleeps in msiWait() instead of spinning! */
  body[6] = 0x02u;
  assert(nw_wifi_awdl_tx_action(peer_mac, 5220u, body, sizeof(body)) == 0);
  assert(nw_awdl_bridge_next_wait_ms(1000u) == 0u);
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_STARTING);
  assert(nw_awdl_bridge_next_wait_ms(1000u) > 0u);

  ticks += 25u; /* 25 ms async channel-switch latency */
  nw_awdl_scan_event_hook(5220u, 1, 0, 0);
  mock_roc_defer_ready = false;
  /* Validate nw_wifi_awdl_tx_action rejections & framing once ROC is ready */
  assert(nw_wifi_awdl_tx_action(peer_mac, 5220u, NULL, 16u) == -EINVAL);
  assert(nw_wifi_awdl_tx_action(peer_mac, 9999u, body, sizeof(body)) == -EINVAL);
  unsigned af_tx_before = tx_action_frames;
  nw_mainline_run();
  assert(tx_action_frames > af_tx_before);
  assert(last_tx_len == NW_IEEE80211_HDR_LEN + sizeof(body));
  assert(last_tx_frame[0] == 0xd0u && last_tx_frame[1] == 0x00u);
  assert(memcmp(last_tx_frame + 4, peer_mac, 6u) == 0);
  assert(memcmp(last_tx_frame + 10, st.self_mac, 6u) == 0);
  assert(memcmp(last_tx_frame + 16, nw_awdl_default_bssid, 6u) == 0);
  assert(memcmp(last_tx_frame + 24, body, sizeof(body)) == 0);

  /* Audit regression (mismatched channel busy-spin): queued AF for ch 6 (2437 MHz)
   * while active slot is 5220 MHz cannot TX now -> next_wait MUST be > 0! */
  assert(nw_wifi_awdl_tx_action(peer_mac, 2437u, body, sizeof(body)) == 0);
  nw_mainline_run();
  assert(nw_awdl_bridge_next_wait_ms(1000u) > 0u);
  /* Clear mismatched AF via sleep quiesce: Bug 2A regression — sleep_quiesced MUST be
   * consumed when !enable so nw_awdl_bridge_pending() & nw_mainline_pending() drop to 0
   * and the worker returns to sleeping instead of busy-spinning at 100% CPU! */
  nw_wifi_awdl_sleep_quiesce();
  assert(nw_awdl_bridge_pending() == 1 && nw_mainline_pending() == 1);
  /* Bug 2B regression: AWDL pending with tx_count==0 must NOT queue transmit_work! */
  nw_mainline_poll();
  assert(!work_pending(&transmit_work));
  nw_mainline_run();
  assert(nw_awdl_bridge_pending() == 0 && nw_mainline_pending() == 0);
  assert(nw_awdl_bridge_next_wait_ms(1000u) == 1000u);
  assert(awdl_rx_filter_state == 0);
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  /* Audit regression (STA scan busy-spin): queued AWDL data while STA is scanning
   * cannot TX -> next_wait MUST be > 0 after stepping! */
  assert(!nw_wifi_scan(NULL, 0));
  u8 dummy_eth[60];
  memset(dummy_eth, 0, sizeof(dummy_eth));
  dummy_eth[0] = 0x33; dummy_eth[1] = 0x33; dummy_eth[12] = 0x86; dummy_eth[13] = 0xdd;
  assert(nw_wifi_awdl_tx(dummy_eth, sizeof(dummy_eth)) == 0);
  nw_mainline_run();
  assert(nw_awdl_bridge_next_wait_ms(1000u) > 0u);
  event(NW_CONTROL_SCAN_DONE, 0, NULL);
  ticks += 200u; /* let the 128 ms STA gap elapse so held AWDL data drains cleanly */
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st);
  assert(st.tx_data == 1u);
  /* The drained frame is IPv6 multicast: counted as a group data submit, not unicast. */
  struct nw_awdl_ua_stats ua;
  assert(nw_awdl_bridge_ua_stats_get(&ua) == 0);
  assert(ua.txd_group == 1u && ua.txd_uc == 0u && ua.txd_uc_peer_on == 0u);

  /* A unicast AWDL data frame must reach the driver too. The P2P device has no associated station for an AWDL
   * peer, and mac80211's check_assoc TX handler drops unicast data to unassociated stations unless the interface
   * type has no association (OCB, and the P2P device that carries AWDL). */
  {
    unsigned frames_before = tx_frames;
    u8 uc_eth[60];
    memset(uc_eth, 0, sizeof(uc_eth));
    uc_eth[0] = 0x46; uc_eth[1] = 0x34; uc_eth[2] = 0xad; uc_eth[5] = 0x01; /* unicast peer awdl0 MAC */
    uc_eth[12] = 0x86; uc_eth[13] = 0xdd;
    assert(nw_wifi_awdl_tx(uc_eth, sizeof(uc_eth)) == 0);
    nw_mainline_run();
    struct nw_awdl_ua_stats ua_uc;
    assert(nw_awdl_bridge_ua_stats_get(&ua_uc) == 0);
    assert(ua_uc.txd_uc == 1u);
    assert(tx_frames == frames_before + 1u);
    assert(last_tx_len >= 24u && (last_tx_frame[0] & 0x0cu) == 0x08u);
    assert(memcmp(last_tx_frame + 4, uc_eth, 6) == 0);
  }

  /* Test 8-slot bounded action TX queue cap while ROC is IDLE/held */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  for (unsigned i = 0; i < 8u; i++)
    assert(nw_wifi_awdl_tx_action(NULL, 5220u, body, sizeof(body)) == 0);
  assert(nw_wifi_awdl_tx_action(NULL, 5220u, body, sizeof(body)) == -ENOBUFS);
  /* Drain queued broadcast action frames */
  ticks += 300u;
  nw_mainline_run();
  assert(last_tx_len == NW_IEEE80211_HDR_LEN + sizeof(body));
  assert(memcmp(last_tx_frame + 4, bcast, 6u) == 0);

  /* Bug 5 + cd88m Bug 3D + cd88ax: STA-throughput off-channel ROC home-channel return gap!
   * STA is connected on 5180 MHz, AWDL runs off-channel on 5220 MHz.
   * With !sta_active (zero STA traffic), idle discovery enforces 192 ms gap and >= 56 ms dwell;
   * with settled interactive sta_active (ping/SSH), enforces 960 ms quiet gap and <= 36 ms dwell;
   * a fresh changed set_service_tlvs() re-arms discovery boost (192 ms gap), while identical
   * set_service_tlvs() does NOT re-arm boost. */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE);
  /* Expire escalation window and 3000 ms discovery boost so settled behavior applies. */
  ticks += 6000u;
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE);
  unsigned starts_after_end = hw_roc_starts;
  /* Pure idle (!sta_active): 128 ms (< 192 ms) deferred, 192 ms allowed with >= 56 ms dwell. */
  ticks += 128u;
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end && p2p_roc.state == NW_ROC_IDLE);
  ticks += 64u;
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end + 1u && p2p_roc.state == NW_ROC_ON_CHANNEL);
  assert(hw_roc_last_duration >= 56u);
  simulate_hw_roc_expire();
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE);
  /* Re-sending identical service_tlvs must NOT re-arm discovery boost during interactive sta_active. */
  assert(nw_wifi_awdl_set_service_tlvs(svc_tlvs, sizeof(svc_tlvs)) == 0);
  nw_wifi_stats.frames += 4u; /* interactive ping -> sta_active=true, high_throughput=false */
  starts_after_end = hw_roc_starts;
  ticks += 500u; /* < 960 ms settled interactive quiet gap -> deferred! */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end && p2p_roc.state == NW_ROC_IDLE);
  nw_wifi_stats.frames += 4u; /* keep sta_active alive */
  ticks += 480u; /* >= 960 ms -> allowed with <= 36 ms dwell! */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end + 1u && p2p_roc.state == NW_ROC_ON_CHANNEL);
  assert(hw_roc_last_duration <= 36u);
  simulate_hw_roc_expire();
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_IDLE);
  /* Changed non-empty service_tlvs re-arms 3000 ms discovery boost even while sta_active. */
  u8 svc_tlvs_v2[6] = { 0x02u, 0x03u, 0x00u, 0x09u, 0x0au, 0x0bu };
  assert(nw_wifi_awdl_set_service_tlvs(svc_tlvs_v2, sizeof(svc_tlvs_v2)) == 0);
  nw_wifi_stats.frames += 4u;
  starts_after_end = hw_roc_starts;
  ticks += 128u; /* < 192 ms discovery boost gap -> deferred */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end && p2p_roc.state == NW_ROC_IDLE);
  ticks += 64u; /* >= 192 ms discovery boost gap -> allowed! */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end + 1u && p2p_roc.state == NW_ROC_ON_CHANNEL);
  /* Expire sta_active (1000 ms hold + window rollover) so baseline threshold checks start clean. */
  simulate_hw_roc_expire();
  ticks += 300u;
  nw_mainline_run(); /* rolls over 250 ms sample window */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks += 1100u;
  nw_mainline_run(); /* expires 1000 ms hold with delta == 0 */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  ticks += 200u;
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_ON_CHANNEL);
  /* WMI mgmt TX completions are counted by frame class (unicast data, unicast management, group addressed) and
   * status (0 sent/acked, 1 discarded, 3 no ACK, anything else); a completion without a frame only feeds the totals. */
  {
    struct nw_awdl_ua_stats u0, u1;
    assert(nw_awdl_bridge_ua_stats_get(&u0) == 0);
    u8 uc_data[40], uc_act[40], grp_act[40];
    memset(uc_data, 0, sizeof(uc_data));
    memset(uc_act, 0, sizeof(uc_act));
    memset(grp_act, 0, sizeof(grp_act));
    uc_data[0] = 0x08; uc_data[4] = 0x72; uc_data[9] = 0x65;
    uc_act[0] = 0xd0; uc_act[4] = 0x72; uc_act[9] = 0x65;
    grp_act[0] = 0xd0; memset(grp_act + 4, 0xff, 6);
    nw_awdl_mgmt_tx_compl_hook(0u, uc_data, sizeof(uc_data));
    nw_awdl_mgmt_tx_compl_hook(3u, uc_data, sizeof(uc_data));
    nw_awdl_mgmt_tx_compl_hook(3u, uc_data, sizeof(uc_data));
    nw_awdl_mgmt_tx_compl_hook(1u, uc_act, sizeof(uc_act));
    nw_awdl_mgmt_tx_compl_hook(0u, grp_act, sizeof(grp_act));
    nw_awdl_mgmt_tx_compl_hook(7u, grp_act, sizeof(grp_act));
    nw_awdl_mgmt_tx_compl_hook(0u, NULL, 0u);
    assert(nw_awdl_bridge_ua_stats_get(&u1) == 0);
    assert(u1.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_OK] == u0.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_OK] + 1u);
    assert(u1.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_NOACK] == u0.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_NOACK] + 2u);
    assert(u1.txc[NW_AWDL_TXC_UC_MGMT][NW_AWDL_TXC_DISCARD] ==
           u0.txc[NW_AWDL_TXC_UC_MGMT][NW_AWDL_TXC_DISCARD] + 1u);
    assert(u1.txc[NW_AWDL_TXC_GROUP][NW_AWDL_TXC_OK] == u0.txc[NW_AWDL_TXC_GROUP][NW_AWDL_TXC_OK] + 1u);
    assert(u1.txc[NW_AWDL_TXC_GROUP][NW_AWDL_TXC_OTHER] == u0.txc[NW_AWDL_TXC_GROUP][NW_AWDL_TXC_OTHER] + 1u);
    assert(u1.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_DISCARD] == u0.txc[NW_AWDL_TXC_UC_DATA][NW_AWDL_TXC_DISCARD]);
    /* ROC request-to-ready latency was measured for the ROCs above. */
    assert(u1.roc_lat_n > 0u && u1.roc_lat_sum_ms >= u1.roc_lat_max_ms);
    /* Frames submitted earlier are matched to these completions in order (submit-to-completion latency). */
    assert(u1.txl_n > u0.txl_n);

    /* Monitor data frames are counted by destination: our awdl0 MAC, group addressed, or another station. */
    struct nw_wifi_awdl_status sst;
    nw_wifi_awdl_status_get(&sst);
    u8 df[24 + 8 + 40];
    memset(df, 0, sizeof(df));
    df[0] = 0x08;
    const u8 peer_sa[6] = {0x72, 0x5f, 0x11, 0x00, 0x00, 0x01};
    memcpy(df + 10, peer_sa, 6);
    memcpy(df + 16, nw_awdl_default_bssid, 6);
    df[24] = 0xaa; df[25] = 0xaa; df[26] = 0x03; df[30] = 0x86; df[31] = 0xdd;
    memcpy(df + 4, sst.self_mac, 6);
    assert(nw_awdl_data_rx_hook(df, sizeof(df), 5745u, -40) == 1);
    memset(df + 4, 0, 6); df[4] = 0x33; df[5] = 0x33; df[9] = 0x01;
    assert(nw_awdl_data_rx_hook(df, sizeof(df), 5745u, -40) == 1);
    memset(df + 4, 0, 6); df[4] = 0x02; df[9] = 0x44;
    assert(nw_awdl_data_rx_hook(df, sizeof(df), 5745u, -40) == 1);
    struct nw_awdl_ua_stats u2;
    assert(nw_awdl_bridge_ua_stats_get(&u2) == 0);
    assert(u2.rxd_self == u1.rxd_self + 1u);
    assert(u2.rxd_group == u1.rxd_group + 1u);
    assert(u2.rxd_other == u1.rxd_other + 1u);
    assert(u2.rxd_self_retry == u1.rxd_self_retry && u2.rxd_self_dup == u1.rxd_self_dup);
    assert(u2.rxd_self_last_sa[0] == 0x72 && u2.rxd_self_last_sa[1] == 0x5f && u2.rxd_self_last_sa[2] == 0x11);
    /* A retransmission (Retry bit, same SA and sequence) of the self-addressed frame counts as retry and repeat;
     * a new sequence number with the Retry bit set counts as retry only. */
    memcpy(df + 4, sst.self_mac, 6);
    df[1] = 0x08;
    assert(nw_awdl_data_rx_hook(df, sizeof(df), 5745u, -40) == 1);
    df[22] = 0x10;
    assert(nw_awdl_data_rx_hook(df, sizeof(df), 5745u, -40) == 1);
    struct nw_awdl_ua_stats u3;
    assert(nw_awdl_bridge_ua_stats_get(&u3) == 0);
    assert(u3.rxd_self == u2.rxd_self + 2u);
    assert(u3.rxd_self_retry == u2.rxd_self_retry + 2u);
    assert(u3.rxd_self_dup == u2.rxd_self_dup + 1u);
    /* The duplicate Retry frame must be dropped before rx_slots (only original self + group + new-seq self = +3). */
    struct nw_wifi_awdl_status sst2;
    nw_wifi_awdl_status_get(&sst2);
    assert(sst2.rx_data == sst.rx_data + 3u);
    nw_mainline_run(); /* drain the four delivered frames */
  }
  simulate_hw_roc_expire();
  nw_mainline_run();
  starts_after_end = hw_roc_starts;

  /* Responsive STA activity thresholds: 1 frame/250 ms stays idle, >= 2 frames/250 ms (ping!)
   * trips interactive sta_active, and >= 16 frames/250 ms (64 pps) trips high_throughput and
   * enforces the 1000 ms home-channel gap while unescalated! */
  nw_wifi_stats.frames += 1u;
  struct nw_sta_coex_state coex_snap;
  nw_mainline_p2p_coex_get(&coex_snap);
  assert(coex_snap.connected && !coex_snap.sta_active && !coex_snap.high_throughput && coex_snap.home_freq_mhz == 5180u);
  nw_wifi_stats.frames += 2u;
  nw_mainline_p2p_coex_get(&coex_snap);
  assert(coex_snap.connected && coex_snap.sta_active && !coex_snap.high_throughput && coex_snap.home_freq_mhz == 5180u);
  nw_wifi_stats.frames += 16u;
  nw_mainline_p2p_coex_get(&coex_snap);
  assert(coex_snap.connected && coex_snap.sta_active && coex_snap.high_throughput && coex_snap.home_freq_mhz == 5180u);
  ticks += 800u; /* > 640 ms old gap, but < 1000 ms cd88ax streaming gap */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end && p2p_roc.state == NW_ROC_IDLE);
  nw_wifi_stats.frames += 20u; /* keep high_throughput active across 1000 ms */
  ticks += 220u; /* now 1020 ms >= 1000 ms since last off-channel ROC end -> allowed! */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end + 1u && p2p_roc.state == NW_ROC_ON_CHANNEL);
  /* Precedence guard: even when AWDL is escalated (TCP SYN) during STA high_throughput,
   * escalated MUST NEVER drop the home gap down to 32 ms (must enforce >= 96 ms)! */
  simulate_hw_roc_expire();
  nw_mainline_run();
  starts_after_end = hw_roc_starts;
  nw_wifi_stats.frames += 20u; /* refresh high_throughput */
  u8 syn_eth[14 + 40 + 20];
  memset(syn_eth, 0, sizeof(syn_eth));
  syn_eth[0] = 0x46; syn_eth[1] = 0x34; syn_eth[5] = 0x09;
  syn_eth[12] = 0x86; syn_eth[13] = 0xdd; syn_eth[14] = 0x60;
  syn_eth[14 + 6] = 6u; syn_eth[14 + 40 + 13] = 0x02u; /* TCP SYN -> escalate */
  assert(nw_wifi_awdl_tx(syn_eth, sizeof(syn_eth)) == 0);
  ticks += 48u; /* > 32 ms escalated gap, but < 96 ms balanced high_throughput+transfer gap */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end && p2p_roc.state == NW_ROC_IDLE);
  ticks += 56u; /* now 104 ms >= 96 ms -> allowed! */
  nw_mainline_run();
  assert(hw_roc_starts == starts_after_end + 1u && p2p_roc.state == NW_ROC_ON_CHANNEL);

  /* Bug 3D fair multi-channel sweep: when idle on [5220, 0, 5220, 0...] vs [5180, 5220],
   * ensure 30 s periodic stat log path executes cleanly without warnings. */
  ticks += 31000u;
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  /* Clean teardown + audit regression (re-init must free existing service_tlvs without leaking). */
  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  assert(nw_wifi_awdl_set_service_tlvs(svc_tlvs, sizeof(svc_tlvs)) == 0);
  nw_awdl_bridge_init();
  nw_wifi_awdl_set_events(NULL);
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}
static void awdl_cd88n_airdrop_discovery_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  awdl_rx_filter_state = 0;
  warn_count = 0;

  /* 1. Reproduce exact cd88m-on Bug #1: STA en0 connected on 5220 MHz (ch 44),
   *    AWDL idle_chanseq = [6, 0, 0, 0, 44, 0, 0, 0, 149, 0, ...].
   *    Also test early-TX staging during pre-runtime enable (zero Oerrs)! */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);

  uint16_t us_seq[16];
  memset(us_seq, 0, sizeof(us_seq));
  us_seq[0] = 2437u; us_seq[4] = 5220u; us_seq[8] = 5745u;
  assert(nw_wifi_awdl_set_chanseq(us_seq, 16u) == 0);
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);

  /* Queue an early IPv6 frame BEFORE worker creates g_awdl_rt -> must stage cleanly (rc=0)! */
  u8 early_eth[60];
  memset(early_eth, 0, sizeof(early_eth));
  early_eth[0] = 0x33; early_eth[1] = 0x33; early_eth[12] = 0x86; early_eth[13] = 0xdd;
  early_eth[14] = 0x60;
  assert(nw_wifi_awdl_tx(early_eth, sizeof(early_eth)) == 0);

  /* Step once to allocate runtime and drain early TX, then expire any escalation window. */
  nw_mainline_run();
  struct nw_wifi_awdl_status st;
  nw_wifi_awdl_status_get(&st);
  assert(st.enabled == 1u && st.self_metric == 50u && awdl_rx_filter_state == 1);
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks += 3000u;
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  /* Run across 20 superframes (5120 ms) in idle discovery with en0 on 5220 MHz:
   * both ch 6 (2437 MHz) and ch 149 (5745 MHz) MUST keep rotating without wedging on ch 44! */
  unsigned seen_2437 = 0u, seen_5220 = 0u, seen_5745 = 0u;
  for (unsigned step = 0u; step < 320u; step++) {
    ticks += 16u;
    if (hw_roc_running && (step % 4u) == 3u) simulate_hw_roc_expire();
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    if (hw_roc_starts > prev_starts) {
      if (hw_roc_freq == 2437u) seen_2437++;
      else if (hw_roc_freq == 5220u) seen_5220++;
      else if (hw_roc_freq == 5745u) seen_5745++;
    }
  }
  assert(seen_2437 >= 5u && seen_5745 >= 5u && seen_5220 >= 5u);

  /* 2. Real Apple peer (metric 60 > 50, CN chanseq [6, 149]) wins Master Election,
   *    promotes RXDMA filter 1 -> 2, and slave continues sending MIFs! */
  struct nw_awdl_proto apple_peer;
  const u8 apple_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
  assert(nw_awdl_proto_init(&apple_peer, apple_mac, ticks) == 0);
  nw_awdl_proto_set_country(&apple_peer, "CN");
  nw_awdl_proto_set_enabled(&apple_peer, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  u8 peer_psf[NW_AWDL_MAX_FRAME_LEN];
  size_t peer_psf_len = 0u;
  assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, peer_psf, sizeof(peer_psf), &peer_psf_len) == 0);
  /* Deliver as 0x00e0 (ACTION_NO_ACK) + duplicate 1 ms later -> ingested once! */
  peer_psf[0] = 0xe0u;
  assert(nw_awdl_mgmt_rx_hook(peer_psf, peer_psf_len, 5745u, -45, ticks * 1000ULL) == 1);
  assert(nw_awdl_mgmt_rx_hook(peer_psf, peer_psf_len, 5745u, -45, ticks * 1000ULL + 500ULL) == 1);
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st);
  assert(st.peer_count == 1u && st.is_master == 0u && awdl_rx_filter_state == 2);
  assert(st.rx_psf == 1u);
  /* Slave MIF continues transmitting every 48 ms even while !is_master! */
  u32 mif_before = st.tx_mif;
  for (unsigned s = 0u; s < 16u; s++) {
    ticks += 16u;
    if (hw_roc_running && (s % 3u) == 2u) simulate_hw_roc_expire();
    nw_mainline_run();
  }
  nw_wifi_awdl_status_get(&st);
  assert(st.tx_mif > mif_before);

  /* cd88aq regression: with peer_count > 0 (unescalated, en0 on ch 44 != 149/6),
   * CN canonical chanseq [0:149, 2:149, 8:6, 10:149] has a 65.5 ms home gap between
   * slot 0->2 and slot 8->10. NW_AWDL_STA_ROC_MIN_GAP_MS (56 ms) must let ALL 3
   * ch 149 slots AND slot 8 (ch 6) fire within one 1.05 s superframe so peers never
   * hit 2.5 s NDP Action-frame timeout, while still enforcing >= 56 ms home return. */
  {
    /* Refresh peer PSF so peer stays alive during the 1.05 s superframe check. */
    assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, peer_psf, sizeof(peer_psf), &peer_psf_len) == 0);
    peer_psf[0] = 0xe0u;
    assert(nw_awdl_mgmt_rx_hook(peer_psf, peer_psf_len, 5745u, -45, ticks * 1000ULL) == 1);
    if (hw_roc_running) simulate_hw_roc_expire();
    nw_mainline_run();
    unsigned peer_rocs_149 = 0u, peer_rocs_6 = 0u;
    unsigned roc_age_steps = 0u;
    for (unsigned s = 0u; s < 68u; s++) {
      ticks += 16u;
      if (hw_roc_running) {
        roc_age_steps++;
        if (roc_age_steps >= 4u) {
          simulate_hw_roc_expire();
          roc_age_steps = 0u;
        }
      }
      unsigned prev_starts = hw_roc_starts;
      nw_mainline_run();
      if (hw_roc_starts > prev_starts) {
        roc_age_steps = 0u;
        if (hw_roc_freq == 5745u) peer_rocs_149++;
        else if (hw_roc_freq == 2437u) peer_rocs_6++;
      }
    }
    assert(peer_rocs_149 >= 3u && peer_rocs_6 >= 1u);
    /* Still enforces >= 56 ms home-channel return when an off-channel ROC ends early mid-slot. */
    while (!hw_roc_running) {
      ticks += 16u;
      nw_mainline_run();
    }
    simulate_hw_roc_expire();
    nw_mainline_run();
    unsigned starts_guard = hw_roc_starts;
    ticks += 32u;
    nw_mainline_run();
    assert(hw_roc_starts == starts_guard && p2p_roc.state == NW_ROC_IDLE);
  }

  /* Peer expiry (5 s) drops RXDMA filter back to 1 (during ROC) or 0 (native REO when idle). */
  ticks += 5500u;
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st);
  assert(st.peer_count == 0u && st.is_master == 1u && awdl_rx_filter_state == (hw_roc_running ? 1 : 0));
  if (hw_roc_running) {
    simulate_hw_roc_expire();
    nw_mainline_run();
  }
  assert(!hw_roc_running && awdl_rx_filter_state == 0);

  /* Clean teardown drops RXDMA filter 1 -> 0 with zero leaks. */
  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}

static void awdl_cd88am_unicast_gating_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  awdl_rx_filter_state = 0;
  warn_count = 0;

  /* Home channel on 5745 MHz so off-channel STA gap is 0 while testing slot-aware TX gating. */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5745u;
  lx_shared_spin_unlock(&boundary_lock);
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();

  /* Apple Master active on slots 0, 2, 6, 10, 12 (ch 149). */
  struct nw_awdl_proto master, lp_mac, lp_far;
  const u8 master_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10};
  const u8 lp_mac_addr[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x11};
  const u8 lp_far_addr[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x12};
  assert(nw_awdl_proto_init(&master, master_mac, ticks) == 0);
  assert(nw_awdl_proto_init(&lp_mac, lp_mac_addr, ticks) == 0);
  assert(nw_awdl_proto_init(&lp_far, lp_far_addr, ticks) == 0);
  nw_awdl_proto_set_country(&master, "CN");
  nw_awdl_proto_set_country(&lp_mac, "CN");
  nw_awdl_proto_set_country(&lp_far, "CN");
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  nw_awdl_proto_set_enabled(&lp_mac, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  nw_awdl_proto_set_enabled(&lp_far, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  master.election.self_metric = 520u;
  master.election.master_metric = 520u;

  uint16_t mseq[16];
  memset(mseq, 0, sizeof(mseq));
  mseq[0] = 5745u; mseq[2] = 5745u; mseq[6] = 5745u; mseq[10] = 5745u; mseq[12] = 5745u;
  assert(nw_awdl_proto_set_chanseq_mhz(&master, mseq, 16u) == 0);

  uint16_t lpseq[16];
  memset(lpseq, 0, sizeof(lpseq));
  lpseq[2] = 5745u; lpseq[10] = 5745u;
  assert(nw_awdl_proto_set_chanseq_mhz(&lp_mac, lpseq, 16u) == 0);
  uint16_t farseq[16];
  memset(farseq, 0, sizeof(farseq));
  farseq[12] = 5745u;
  assert(nw_awdl_proto_set_chanseq_mhz(&lp_far, farseq, 16u) == 0);

  u8 psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  uint64_t t0 = ticks;
  assert(nw_awdl_proto_build_psf(&master, t0 * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -35, t0 * 1000ULL) == 1);

  /* Clear slot 0 of lp_mac and lp_far ChanSeq TLVs to non-social ch 4 so neither is on ch 149 in slot 0. */
  assert(nw_awdl_proto_build_psf(&lp_mac, t0 * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  struct nw_awdl_rx_meta meta;
  assert(nw_awdl_classify_rx_frame(psf, psf_len, 5745u, -38, t0 * 1000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  for (size_t off = meta.tlv_offset; off + 3u <= meta.tlv_offset + meta.tlv_len; ) {
    uint8_t t = psf[off];
    uint16_t l = (uint16_t)(psf[off + 1u] | (psf[off + 2u] << 8));
    if (t == NW_AWDL_TLV_CHANSEQ && l >= 8u) { psf[off + 3u + 6u] = 4u; psf[off + 3u + 7u] = 81u; }
    off += 3u + l;
  }
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -38, t0 * 1000ULL) == 1);

  assert(nw_awdl_proto_build_psf(&lp_far, t0 * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_classify_rx_frame(psf, psf_len, 5745u, -40, t0 * 1000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  for (size_t off = meta.tlv_offset; off + 3u <= meta.tlv_offset + meta.tlv_len; ) {
    uint8_t t = psf[off];
    uint16_t l = (uint16_t)(psf[off + 1u] | (psf[off + 2u] << 8));
    if (t == NW_AWDL_TLV_CHANSEQ && l >= 8u) { psf[off + 3u + 6u] = 4u; psf[off + 3u + 7u] = 81u; }
    off += 3u + l;
  }
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, t0 * 1000ULL) == 1);

  if (hw_roc_running) simulate_hw_roc_expire();
  ticks = t0 + 10u; /* inside slot 0 on ch 149 (only master is on ch 149) */
  nw_mainline_run();
  nw_mainline_run();

  struct nw_wifi_awdl_status st;
  nw_wifi_awdl_status_get(&st);
  assert(st.peer_count == 3u && st.is_master == 0u);

  struct nw_awdl_ua_stats u0, u1, u2, u3;
  assert(nw_awdl_bridge_ua_stats_get(&u0) == 0);

  /* Queue unicast to lp_mac (slot 2), unicast to lp_far (slot 12), then multicast:
   * in slot 0, multicast MUST drain immediately while both off-channel unicasts are held
   * without busy-spinning (next_wait_ms > 0). */
  u8 uc_eth[74], uc_far_eth[74], mc_eth[74];
  memset(uc_eth, 0, sizeof(uc_eth));
  memcpy(uc_eth, lp_mac_addr, 6u); memcpy(uc_eth + 6u, st.self_mac, 6u);
  uc_eth[12] = 0x86; uc_eth[13] = 0xdd; uc_eth[14] = 0x60; uc_eth[20] = 6u; uc_eth[67] = 0x02u; /* TCP SYN -> escalate */
  memcpy(uc_far_eth, uc_eth, sizeof(uc_far_eth));
  memcpy(uc_far_eth, lp_far_addr, 6u);
  memset(mc_eth, 0, sizeof(mc_eth));
  mc_eth[0] = 0x33; mc_eth[1] = 0x33; mc_eth[5] = 0xfb;
  memcpy(mc_eth + 6u, st.self_mac, 6u);
  mc_eth[12] = 0x86; mc_eth[13] = 0xdd; mc_eth[14] = 0x60;
  assert(nw_wifi_awdl_tx(uc_eth, sizeof(uc_eth)) == 0);
  assert(nw_wifi_awdl_tx(uc_far_eth, sizeof(uc_far_eth)) == 0);
  assert(nw_wifi_awdl_tx(mc_eth, sizeof(mc_eth)) == 0);

  nw_mainline_run();
  nw_mainline_run();
  assert(nw_awdl_bridge_ua_stats_get(&u1) == 0);
  assert(u1.txd_group == u0.txd_group + 1u);
  assert(u1.txd_uc == u0.txd_uc);
  assert(nw_awdl_bridge_next_wait_ms(100u) > 0u);

  /* Advance to slot 2 (t0 + 140 ms): lp_mac is now on ch 149 -> drains on-channel!
   * lp_far is still off-channel (slot 12) and age is 130 ms < 320 ms -> stays held! */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks = t0 + 140u;
  nw_mainline_run();
  nw_mainline_run();
  assert(nw_awdl_bridge_ua_stats_get(&u2) == 0);
  assert(u2.txd_uc == u0.txd_uc + 1u);
  assert(u2.txd_uc_peer_on == u0.txd_uc_peer_on + 1u);
  assert(nw_awdl_bridge_next_wait_ms(100u) > 0u);

  /* Advance to slot 6 (t0 + 400 ms, age 390 ms < 700 ms hold cap): lp_far MUST STAY HELD
   * (zero blind off-channel TX across Apple's 524 ms idle gap)! */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks = t0 + 400u;
  nw_mainline_run();
  nw_mainline_run();
  assert(nw_awdl_bridge_ua_stats_get(&u3) == 0);
  assert(u3.txd_uc == u0.txd_uc + 1u);

  /* Advance past 700 ms hold cap (t0 + 720 ms, slot 10, lp_far still NOT on ch 149):
   * stale lp_far frame MUST be DROPPED instead of force-transmitted off-channel! */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks = t0 + 720u;
  nw_mainline_run();
  nw_mainline_run();
  assert(nw_awdl_bridge_ua_stats_get(&u3) == 0);
  assert(u3.txd_uc == u0.txd_uc + 1u);

  /* TCP retransmit deduplication in tx_slots: 5 identical unsent IPv6 TCP SYNs to lp_mac
   * while lp_mac is off-channel (slot 10 -> wait for slot 2) must collapse to 1 TX, while a
   * distinct seq number is transmitted separately! */
  {
    struct nw_awdl_ua_stats d0, d1;
    assert(nw_awdl_bridge_ua_stats_get(&d0) == 0);
    /* Refresh master + lp_mac PSFs so neither expires before next slot 2. */
    assert(nw_awdl_proto_build_psf(&master, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
    assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -35, ticks * 1000ULL) == 1);
    assert(nw_awdl_proto_build_psf(&lp_mac, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
    assert(nw_awdl_classify_rx_frame(psf, psf_len, 5745u, -38, ticks * 1000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
    for (size_t off = meta.tlv_offset; off + 3u <= meta.tlv_offset + meta.tlv_len; ) {
      uint8_t t = psf[off];
      uint16_t l = (uint16_t)(psf[off + 1u] | (psf[off + 2u] << 8));
      if (t == NW_AWDL_TLV_CHANSEQ && l >= 8u) { psf[off + 3u + 6u] = 4u; psf[off + 3u + 7u] = 81u; }
      off += 3u + l;
    }
    assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -38, ticks * 1000ULL) == 1);
    nw_mainline_run();
    /* In slot 0 (next superframe: t0 + 1058 ms), lp_mac is off-channel (ch 4). */
    if (hw_roc_running) simulate_hw_roc_expire();
    ticks = t0 + 1058u;
    nw_mainline_run();
    u8 syn1[74], syn2[74];
    memcpy(syn1, uc_eth, sizeof(syn1));
    syn1[14u + 5u] = 20u; /* ip6 plen = 20 */
    syn1[14u + 40u + 0u] = 0xc0u; syn1[14u + 40u + 1u] = 0x01u; /* sport */
    syn1[14u + 40u + 2u] = 0x22u; syn1[14u + 40u + 3u] = 0x42u; /* dport 8770 */
    syn1[14u + 40u + 4u] = 0x11u; syn1[14u + 40u + 7u] = 0x01u; /* seq 1 */
    syn1[14u + 40u + 12u] = 0x50u; /* tcp hdr 20 B */
    memcpy(syn2, syn1, sizeof(syn2));
    syn2[14u + 40u + 7u] = 0x02u; /* distinct seq 2 */
    for (unsigned k = 0; k < 5u; k++) assert(nw_wifi_awdl_tx(syn1, sizeof(syn1)) == 0);
    assert(nw_wifi_awdl_tx(syn2, sizeof(syn2)) == 0);
    /* Advance to slot 2 (t0 + 1058 + 131 = t0 + 1189 ms): lp_mac is on ch 149 -> exactly 2 frames TX! */
    if (hw_roc_running) simulate_hw_roc_expire();
    ticks = t0 + 1189u;
    nw_mainline_run();
    nw_mainline_run();
    assert(nw_awdl_bridge_ua_stats_get(&d1) == 0);
    assert(d1.txd_uc == d0.txd_uc + 2u);
    assert(d1.txd_uc_peer_on == d0.txd_uc_peer_on + 2u);
  }

  /* WMI in-flight pacing: once completions are active, Data TX caps in-flight uncompleted frames
   * at 3 so a 1500 B TCP burst (~6.6 ms at 6 Mbps) fits inside the 8 ms end-of-slot guard without
   * firmware DISCARD flushes; subsequent completions re-arm tx_kick and drain the rest cleanly. */
  u8 dummy_g[24];
  memset(dummy_g, 0, sizeof(dummy_g));
  dummy_g[0] = 0x08u; dummy_g[4] = 0x33u; dummy_g[5] = 0x33u;
  for (unsigned k = 0; k < 20u; k++) nw_awdl_mgmt_tx_compl_hook(0u, dummy_g, sizeof(dummy_g));
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks = t0 + 1058u + 660u; /* slot 10 on ch 149 */
  nw_mainline_run();
  nw_mainline_run();
  for (unsigned k = 0; k < 16u; k++) nw_awdl_mgmt_tx_compl_hook(0u, dummy_g, sizeof(dummy_g));
  struct nw_awdl_ua_stats p0, p1, p2;
  assert(nw_awdl_bridge_ua_stats_get(&p0) == 0);
  for (unsigned k = 0; k < 10u; k++) assert(nw_wifi_awdl_tx(mc_eth, sizeof(mc_eth)) == 0);
  nw_mainline_run();
  nw_mainline_run();
  assert(nw_awdl_bridge_ua_stats_get(&p1) == 0);
  assert(p1.txd_group == p0.txd_group + 3u);
  for (unsigned k = 0; k < 3u; k++) nw_awdl_mgmt_tx_compl_hook(0u, dummy_g, sizeof(dummy_g));
  assert(nw_awdl_bridge_next_wait_ms(100u) == 0u);
  for (unsigned round = 0; round < 4u; round++) {
    nw_mainline_run();
    for (unsigned k = 0; k < 3u; k++) nw_awdl_mgmt_tx_compl_hook(0u, dummy_g, sizeof(dummy_g));
  }
  assert(nw_awdl_bridge_ua_stats_get(&p2) == 0);
  assert(p2.txd_group == p0.txd_group + 10u);

  /* Regression (cd88ao / cd88av): when peer_count drops to 0 and no ROC is active,
   * HTT_RX_RING_SELECTION_CFG MUST restore to mode 0 (native 4-ring REO for en0),
   * and every subsequent ROC FOREIGN_CHAN ready edge MUST re-apply mode 1. */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks += 6000u; /* expire all peers so peer_count == 0 */
  nw_mainline_run();
  nw_wifi_awdl_status_get(&st);
  assert(st.peer_count == 0u && awdl_rx_filter_state == (hw_roc_running ? 1 : 0));
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(!hw_roc_running && awdl_rx_filter_state == 0);
  unsigned rxf_before_roc = awdl_rx_filter_calls;
  ticks += 1024u; /* align to an active idle discovery slot past offchan gap */
  while (!hw_roc_running && ticks < t0 + 16000u) {
    ticks += 16u;
    nw_mainline_run();
  }
  assert(hw_roc_running && awdl_rx_filter_state == 1);
  assert(awdl_rx_filter_calls > rxf_before_roc);

  /* Regression (cd88as): 64-frame pairing/TLS burst must enqueue cleanly without -ENOBUFS
   * (NW_AWDL_TX_RING_SLOTS expanded from 32 -> 128 to absorb multi-connection AirDrop bursts). */
  for (unsigned k = 0; k < 64u; k++) {
    assert(nw_wifi_awdl_tx(mc_eth, sizeof(mc_eth)) == 0);
  }

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}

static void awdl_cd88at_roc_slot_bound_and_sta_coex_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  mock_roc_switch_delay_ms = 0; mock_roc_defer_ready = false;
  awdl_rx_filter_state = 0; awdl_rx_filter_calls = 0;
  warn_count = 0;

  /* Associate STA en0 on ch 44 (5220 MHz), Apple CN peer on ch 149 (5745 MHz). */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  struct nw_awdl_proto apple_peer;
  const u8 apple_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x55};
  assert(nw_awdl_proto_init(&apple_peer, apple_mac, ticks) == 0);
  nw_awdl_proto_set_country(&apple_peer, "CN");
  nw_awdl_proto_set_enabled(&apple_peer, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  apple_peer.election.self_metric = 520u;
  apple_peer.election.master_metric = 520u;
  u8 psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  uint64_t t_base = ticks;
  assert(nw_awdl_proto_build_psf(&apple_peer, t_base * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, t_base * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  /* 1. Late FOREIGN_CHAN arrival (< 16 ms left in an isolated 64 TU slot) MUST cancel immediately
   *    instead of overrunning 66 ms into slot + 1! */
  ticks = t_base + 132u; /* start of isolated slot 2 (2 * 65.536 = 131.072 ms; ch 149; slot 3 is 0) */
  mock_roc_defer_ready = true;
  unsigned cancels_before = hw_roc_cancels;
  unsigned rxf_before = awdl_rx_filter_calls;
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_STARTING && hw_roc_running);
  ticks += 54u; /* only ~11.5 ms left in slot 2 (< 16 ms floor) */
  nw_awdl_scan_event_hook(5745u, 1, 0, 0);
  mock_roc_defer_ready = false;
  nw_mainline_run();
  assert(hw_roc_cancels == cancels_before + 1u);
  assert(p2p_roc.state == NW_ROC_IDLE && !hw_roc_running);
  /* Aborted late ROC must NOT issue a wasted HTT filter reconfig. */
  assert(awdl_rx_filter_calls == rxf_before);

  /* 2. Active ROC whose isolated 64 TU slot ends (slot_freq -> 0) MUST cancel cleanly at slot end
   *    instead of waiting 150 ms SW grace into slot + 1! */
  ticks = t_base + 656u; /* start of isolated slot 10 (ch 149; slot 11 is 0) */
  nw_mainline_run();
  assert(p2p_roc.state == NW_ROC_ON_CHANNEL && hw_roc_running);
  cancels_before = hw_roc_cancels;
  ticks += 68u; /* now inside slot 11 (slot_freq == 0), past slot 10 end */
  nw_mainline_run();
  assert(hw_roc_cancels == cancels_before + 1u);
  assert(p2p_roc.state == NW_ROC_IDLE && !hw_roc_running);

  /* 3. Interactive STA traffic (ping: 2 frames every 250 ms, NOT high_throughput) with CN peer
   *    after discovery boost settles (3 superframes past t_base): enforces 960 ms quiet gap so
   *    across 2 full superframes (2097 ms), ch 149 fires ~1/superframe (2 visits, keeping peers
   *    well inside 5 s expiry), ch 6 is throttled (<= 1), and dwell stays <= 36 ms (>93% home airtime)! */
  ticks = t_base + 3146u; /* 3 * 1048.576 ms: past 3000 ms discovery boost */
  assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  unsigned rocs_149 = 0u, rocs_6 = 0u, max_idle_dwell = 0u;
  unsigned roc_age_ms = 0u;
  for (unsigned step = 0u; step < 198u; step++) { /* 198 * 16 = 3168 ms (~3 superframes) */
    if ((step % 16u) == 0u) nw_wifi_stats.frames += 2u; /* steady 8 pps interactive ping */
    if ((step % 64u) == 0u) {
      assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
      assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
    }
    ticks += 16u;
    if (hw_roc_running) {
      roc_age_ms += 16u;
      if (roc_age_ms >= hw_roc_last_duration) {
        simulate_hw_roc_expire();
        roc_age_ms = 0u;
      }
    }
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    if (hw_roc_starts > prev_starts) {
      roc_age_ms = 0u;
      if (hw_roc_last_duration > max_idle_dwell) max_idle_dwell = hw_roc_last_duration;
      if (hw_roc_freq == 5745u) rocs_149++;
      else if (hw_roc_freq == 2437u) rocs_6++;
    }
  }
  assert(rocs_149 >= 2u && rocs_149 <= 3u && rocs_6 <= 1u && max_idle_dwell <= 36u);

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}

static void awdl_cd88av_reo_restore_and_stream_coex_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  mock_roc_switch_delay_ms = 0; mock_roc_defer_ready = false;
  awdl_rx_filter_state = 0; awdl_rx_filter_calls = 0;
  warn_count = 0;

  /* 1. Associate STA en0 on ch 44 (5220 MHz), Apple CN peer on ch 149 (5745 MHz).
   *    Between ROCs, RXDMA filter MUST drop to mode 0 (native 4-ring REO); during
   *    off-channel ch 149 ROC with peer it rises to mode 2; on isolated slot end
   *    cancel (L1962) it MUST restore to mode 0 immediately in the same step! */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(!hw_roc_running && awdl_rx_filter_state == 0);

  struct nw_awdl_proto apple_peer;
  const u8 apple_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x77};
  assert(nw_awdl_proto_init(&apple_peer, apple_mac, ticks) == 0);
  nw_awdl_proto_set_country(&apple_peer, "CN");
  nw_awdl_proto_set_enabled(&apple_peer, true, NW_AWDL_OPER_MODE_AUTO, ticks);
  apple_peer.election.self_metric = 520u;
  apple_peer.election.master_metric = 520u;
  u8 psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  uint64_t t_base = ticks;
  assert(nw_awdl_proto_build_psf(&apple_peer, t_base * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, t_base * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(!hw_roc_running && awdl_rx_filter_state == 0);

  /* Enter isolated slot 2 (ch 149 != home ch 44) -> mode 2 while on-channel. */
  ticks = t_base + 132u;
  nw_mainline_run();
  assert(hw_roc_running && hw_roc_freq == 5745u && awdl_rx_filter_state == 2);
  /* Cross isolated slot 2 end into slot 3 (slot_freq == 0): immediate cancel MUST
   * restore awdl_rx_filter_state -> 0 in the same step (not left stuck at 1 or 2)! */
  ticks += 68u;
  nw_mainline_run();
  assert(!hw_roc_running && p2p_roc.state == NW_ROC_IDLE && awdl_rx_filter_state == 0);

  /* 2. Home-channel ROC (en0 == 2437 MHz, slot 8 ch 6): rises 0 -> 1 during ROC,
   *    then immediately drops 1 -> 0 on normal ROC completion. */
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 2437u;
  lx_shared_spin_unlock(&boundary_lock);
  ticks = t_base + 526u; /* slot 8 (8 * 65.536 = 524.288 ms, ch 6) */
  nw_mainline_run();
  assert(hw_roc_running && hw_roc_freq == 2437u && awdl_rx_filter_state == 1);
  ticks += 66u; /* ROC completes as slot 8 ends into idle slot 9 */
  simulate_hw_roc_expire();
  nw_mainline_run();
  assert(!hw_roc_running && awdl_rx_filter_state == 0);

  /* 3. Sustained high_throughput STA streaming (AirPlay simulation on ch 44, >= 16
   *    frames/250 ms, AWDL idle with CN peer): enforces >= 640 ms off-channel gap so
   *    across 1.4 s at most 2 off-channel hops occur (>93% home airtime) AND rx filter
   *    returns to mode 0 during EVERY home-channel tick! */
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);
  ticks = t_base + 1049u; /* next superframe boundary */
  assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  assert(!hw_roc_running && awdl_rx_filter_state == 0);

  unsigned stream_offchan_rocs = 0u;
  unsigned stream_home_ticks = 0u;
  unsigned stream_total_ticks = 0u;
  unsigned roc_age_ms = 0u;
  for (unsigned step = 0u; step < 90u; step++) { /* 90 * 16 = 1440 ms */
    if ((step % 4u) == 0u) nw_wifi_stats.frames += 8u; /* ~125 pps sustained AirPlay stream */
    if ((step % 48u) == 0u) {
      assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
      assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
    }
    ticks += 16u;
    if (hw_roc_running) {
      roc_age_ms += 16u;
      if (roc_age_ms >= hw_roc_last_duration) {
        simulate_hw_roc_expire();
        roc_age_ms = 0u;
      }
    }
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    stream_total_ticks++;
    if (hw_roc_starts > prev_starts) {
      roc_age_ms = 0u;
      if (hw_roc_freq != 5220u) stream_offchan_rocs++;
    }
    if (!hw_roc_running) {
      assert(awdl_rx_filter_state == 0);
      stream_home_ticks++;
    }
  }
  assert(stream_offchan_rocs >= 1u && stream_offchan_rocs <= 2u);
  assert(stream_home_ticks * 100u >= stream_total_ticks * 90u);

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}
static unsigned rx_ex_calls;
static u32 rx_ex_last_csum;
static void receive_packet_ex(void *context, size_t length, nw_packet_reader reader, uint32_t csum_flags) {
  (void)context; (void)length; (void)reader;
  rx_ex_calls++; rx_ex_last_csum = csum_flags;
}
static void wifi_perf_cd88aw_regression(struct net_device *dev) {
  /* 1. RX checksum offload propagation: CHECKSUM_UNNECESSARY -> NW_CSUM_RX_VALID, CHECKSUM_NONE -> 0. */
  rx_ex_calls = 0; rx_ex_last_csum = 0;
  struct nw_wifi_events ev = { .rx_packet_ex = receive_packet_ex };
  nw_wifi_set_events(&ev);
  struct sk_buff *rx1 = alloc_skb(128, GFP_KERNEL); assert(rx1);
  skb_reserve(rx1, 32); memcpy(skb_put(rx1, 64), ethernet, 64);
  rx1->protocol = eth_type_trans(rx1, dev); rx1->ip_summed = CHECKSUM_UNNECESSARY;
  assert(!dev->input(dev, rx1) && rx_ex_calls == 1 && rx_ex_last_csum == NW_CSUM_RX_VALID);
  struct sk_buff *rx2 = alloc_skb(128, GFP_KERNEL); assert(rx2);
  skb_reserve(rx2, 32); memcpy(skb_put(rx2, 64), ethernet, 64);
  rx2->protocol = eth_type_trans(rx2, dev); rx2->ip_summed = CHECKSUM_NONE;
  assert(!dev->input(dev, rx2) && rx_ex_calls == 2 && rx_ex_last_csum == 0u);
  nw_wifi_set_events(&(struct nw_wifi_events){ 0 });

  /* 2. TX checksum offload metadata: IPv4 TCP, IPv4 UDP, IPv6 TCP, and IPv6 extension-header SW fallback. */
  struct sk_buff *tx_tcp4 = alloc_skb(128, GFP_KERNEL); assert(tx_tcp4);
  skb_reserve(tx_tcp4, 32);
  u8 *p = skb_put(tx_tcp4, 14 + 20 + 20); memset(p, 0, 54);
  p[12] = 0x08; p[13] = 0x00; p[14] = 0x45; p[14 + 9] = 6;
  tx_tcp4->ip_summed = CHECKSUM_NONE;
  apply_tx_csum(tx_tcp4, NW_CSUM_TX_TCP4);
  assert(tx_tcp4->ip_summed == CHECKSUM_PARTIAL && tx_tcp4->csum_offset == 16u &&
         tx_tcp4->csum_start == (u16)(skb_headroom(tx_tcp4) + 34u));
  kfree_skb(tx_tcp4);

  struct sk_buff *tx_udp4 = alloc_skb(128, GFP_KERNEL); assert(tx_udp4);
  skb_reserve(tx_udp4, 32);
  p = skb_put(tx_udp4, 14 + 20 + 8); memset(p, 0, 42);
  p[12] = 0x08; p[13] = 0x00; p[14] = 0x45; p[14 + 9] = 17;
  tx_udp4->ip_summed = CHECKSUM_NONE;
  apply_tx_csum(tx_udp4, NW_CSUM_TX_UDP4);
  assert(tx_udp4->ip_summed == CHECKSUM_PARTIAL && tx_udp4->csum_offset == 6u &&
         tx_udp4->csum_start == (u16)(skb_headroom(tx_udp4) + 34u));
  kfree_skb(tx_udp4);

  struct sk_buff *tx_tcp6 = alloc_skb(128, GFP_KERNEL); assert(tx_tcp6);
  skb_reserve(tx_tcp6, 32);
  p = skb_put(tx_tcp6, 14 + 40 + 20); memset(p, 0, 74);
  p[12] = 0x86; p[13] = 0xdd; p[14] = 0x60; p[14 + 6] = 6;
  tx_tcp6->ip_summed = CHECKSUM_NONE;
  apply_tx_csum(tx_tcp6, NW_CSUM_TX_TCP6);
  assert(tx_tcp6->ip_summed == CHECKSUM_PARTIAL && tx_tcp6->csum_offset == 16u &&
         tx_tcp6->csum_start == (u16)(skb_headroom(tx_tcp6) + 54u));
  kfree_skb(tx_tcp6);

  struct sk_buff *tx_udp6_ext = alloc_skb(128, GFP_KERNEL); assert(tx_udp6_ext);
  skb_reserve(tx_udp6_ext, 32);
  p = skb_put(tx_udp6_ext, 14 + 40 + 8 + 8); memset(p, 0, 70);
  p[12] = 0x86; p[13] = 0xdd; p[14] = 0x60; p[14 + 6] = 60; /* Dest Options ext hdr */
  p[14 + 40] = 17; p[14 + 41] = 0; /* next=UDP, len=(0+1)*8=8 */
  tx_udp6_ext->ip_summed = CHECKSUM_NONE;
  apply_tx_csum(tx_udp6_ext, NW_CSUM_TX_UDP6);
  /* IPv6 extension-header frames finalize checksum in software -> CHECKSUM_NONE with non-zero UDP checksum. */
  assert(tx_udp6_ext->ip_summed == CHECKSUM_NONE &&
         (p[14 + 40 + 8 + 6] != 0 || p[14 + 40 + 8 + 7] != 0));
  kfree_skb(tx_udp6_ext);

  /* 3. Sustained bulk-download AWDL backoff (cd88ax): >= 500 frames/250 ms sets bulk_throughput
   *    and widens settled idle off-channel ROC gap to 8000 ms (>99% home airtime across 8.3 s),
   *    while a fresh changed set_service_tlvs() drops to 1000 ms discovery boost and active AWDL TX
   *    snaps immediately to 96 ms! */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5180u;
  lx_shared_spin_unlock(&boundary_lock);
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  awdl_rx_filter_state = 0;
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_awdl_bridge_notify_country("CN");
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  /* Advance past 3000 ms initial discovery boost and run one ROC to anchor last_offchan_roc_end_ms. */
  ticks += 3200u;
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  nw_wifi_stats.frames += NW_STA_BULK_THRESHOLD;
  struct nw_sta_coex_state coex;
  nw_mainline_p2p_coex_get(&coex);
  assert(coex.connected && coex.high_throughput && coex.bulk_throughput);
  unsigned bulk_offchan_rocs = 0u, bulk_home_ticks = 0u, bulk_total_ticks = 0u, bulk_roc_age = 0u;
  for (unsigned step = 0u; step < 520u; step++) { /* 520 * 16 = 8320 ms */
    if ((step % 4u) == 0u) nw_wifi_stats.frames += 200u; /* ~3125 pps sustained bulk download */
    ticks += 16u;
    if (hw_roc_running) {
      bulk_roc_age += 16u;
      if (bulk_roc_age >= hw_roc_last_duration) {
        simulate_hw_roc_expire();
        bulk_roc_age = 0u;
      }
    }
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    bulk_total_ticks++;
    if (hw_roc_starts > prev_starts) {
      bulk_roc_age = 0u;
      if (hw_roc_freq != 5180u) bulk_offchan_rocs++;
    }
    if (!hw_roc_running) {
      assert(awdl_rx_filter_state == 0);
      bulk_home_ticks++;
    }
  }
  assert(bulk_offchan_rocs <= 1u);
  assert(bulk_home_ticks * 100u >= bulk_total_ticks * 98u);

  /* Fresh changed service_tlvs mid-bulk-download drops bulk gap to 1000 ms (not 8000 ms). */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  u8 bulk_boost_tlv[6] = { 0x02u, 0x03u, 0x00u, 0x41u, 0x42u, 0x43u };
  assert(nw_wifi_awdl_set_service_tlvs(bulk_boost_tlv, sizeof(bulk_boost_tlv)) == 0);
  unsigned boost_rocs = 0u;
  for (unsigned step = 0u; step < 120u; step++) { /* 1920 ms (< 8000 ms, > 1000 ms) */
    if ((step % 4u) == 0u) nw_wifi_stats.frames += 200u;
    ticks += 16u;
    if (hw_roc_running) simulate_hw_roc_expire();
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    if (hw_roc_starts > prev_starts && hw_roc_freq != 5180u) boost_rocs++;
  }
  assert(boost_rocs >= 1u);

  /* 4. Settled interactive 5 GHz en0 ch 6 throttle (4000 ms) with 0 peers must NOT wedge 5 GHz idle_sweep. */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks += 300u;
  nw_mainline_run(); /* roll over 250 ms sample window */
  if (hw_roc_running) simulate_hw_roc_expire();
  ticks += 3500u; /* expire discovery boost + bulk/high throughput holds */
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  nw_mainline_p2p_coex_get(&coex);
  assert(coex.connected && !coex.sta_active && !coex.high_throughput && !coex.bulk_throughput);
  unsigned ch6_seen = 0u, ch5g_seen = 0u, sweep_roc_age = 0u;
  for (unsigned step = 0u; step < 240u; step++) { /* 3840 ms (< 4000 ms ch 6 throttle) */
    if ((step % 16u) == 0u) nw_wifi_stats.frames += 4u; /* steady interactive ping -> sta_active */
    ticks += 16u;
    if (hw_roc_running) {
      sweep_roc_age += 16u;
      if (sweep_roc_age >= hw_roc_last_duration) {
        simulate_hw_roc_expire();
        sweep_roc_age = 0u;
      }
    }
    unsigned prev_starts = hw_roc_starts;
    nw_mainline_run();
    if (hw_roc_starts > prev_starts) {
      sweep_roc_age = 0u;
      assert(hw_roc_last_duration <= 36u);
      if (hw_roc_freq == 2437u) ch6_seen++;
      else if (hw_roc_freq >= 4900u) ch5g_seen++;
    }
  }
  assert(ch6_seen <= 1u && ch5g_seen >= 2u);

  /* 5. 2048-slot / 4 MiB TX ring burst absorption: enqueue 1500 frames (> old 1024 cap) without -ENOBUFS. */
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  for (unsigned i = 0u; i < 1500u; i++) {
    assert(nw_wifi_tx(ethernet, sizeof(ethernet)) == 0);
  }
  while (nw_mainline_tx_pending()) transmit();

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
}
static struct {
  unsigned sync_calls, ensure_calls, reset_calls, setup_rx_ba_calls, tx_data_calls, tx_mgmt_calls, teardown_calls;
  uint32_t last_freq;
  uint8_t last_bw;
  uint8_t last_addba_req[33];
  size_t last_addba_req_len;
  uint8_t last_addba_resp[33];
  size_t last_addba_resp_len;
} hwdp_mock;

static int hwdp_mock_sync_vdev(void *ctx, const uint8_t self_mac[6], uint32_t freq_mhz, uint8_t bw_mhz) {
  (void)ctx; (void)self_mac;
  hwdp_mock.sync_calls++;
  hwdp_mock.last_freq = freq_mhz;
  hwdp_mock.last_bw = bw_mhz;
  return 0;
}
static int hwdp_mock_ensure_peer(void *ctx, const uint8_t peer_mac[6], int is_vht80, uint8_t max_nss) {
  (void)ctx; (void)peer_mac; (void)is_vht80; (void)max_nss;
  hwdp_mock.ensure_calls++;
  return 0;
}
static int hwdp_mock_reset_peer(void *ctx, const uint8_t peer_mac[6]) {
  (void)ctx; (void)peer_mac;
  hwdp_mock.reset_calls++;
  return 0;
}
static int hwdp_mock_setup_rx_ba(void *ctx, const uint8_t peer_mac[6], uint8_t tid, uint16_t win_sz, uint16_t ssn) {
  (void)ctx; (void)peer_mac; (void)tid; (void)win_sz; (void)ssn;
  hwdp_mock.setup_rx_ba_calls++;
  return 0;
}
static int hwdp_mock_tx_data(void *ctx, const uint8_t *frame, size_t len, uint8_t tid, int raw_encap) {
  (void)ctx; (void)frame; (void)len; (void)tid; (void)raw_encap;
  hwdp_mock.tx_data_calls++;
  return 0;
}
static int hwdp_mock_tx_mgmt(void *ctx, const uint8_t *frame, size_t len, int no_ack) {
  (void)ctx; (void)no_ack;
  hwdp_mock.tx_mgmt_calls++;
  if (len == 33u && frame[0] == 0xd0u && frame[24] == 3u) {
    if (frame[25] == 0u) {
      memcpy(hwdp_mock.last_addba_req, frame, 33u);
      hwdp_mock.last_addba_req_len = 33u;
    } else if (frame[25] == 1u) {
      memcpy(hwdp_mock.last_addba_resp, frame, 33u);
      hwdp_mock.last_addba_resp_len = 33u;
    }
  }
  return 0;
}
static void hwdp_mock_teardown(void *ctx) {
  (void)ctx;
  hwdp_mock.teardown_calls++;
}

static void awdl_hwdp_ba_session_regression(void) {
  static const struct nw_awdl_hw_dp_ops mock_ops = {
    .sync_vdev = hwdp_mock_sync_vdev,
    .ensure_peer = hwdp_mock_ensure_peer,
    .reset_peer = hwdp_mock_reset_peer,
    .setup_rx_ba = hwdp_mock_setup_rx_ba,
    .tx_data = hwdp_mock_tx_data,
    .tx_mgmt = hwdp_mock_tx_mgmt,
    .teardown = hwdp_mock_teardown,
  };
  memset(&hwdp_mock, 0, sizeof(hwdp_mock));
  nw_awdl_bridge_register_hw_dp(&mock_ops, &hwdp_mock);
  nw_awdl_set_dp_mode(1u);
  assert(nw_awdl_get_dp_mode() == 1u);

  const uint8_t self_mac[6] = {0x02u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u};
  const uint8_t peer_mac[6] = {0x02u, 0x66u, 0x77u, 0x88u, 0x99u, 0xaau};
  const uint8_t awdl_bssid[6] = {0x00u, 0x25u, 0x00u, 0xffu, 0x94u, 0x73u};

  assert(!nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, self_mac));
  nw_mainline_run();
  struct nw_awdl_dp_stats st;
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 1u && hwdp_mock.sync_calls >= 1u && hwdp_mock.last_bw == 80u);

  /* 1. Unicast TX queues peer ensure + ADDBA Req (with non-zero dialog token). */
  uint8_t tcp_syn[14u + 40u + 20u];
  memset(tcp_syn, 0, sizeof(tcp_syn));
  memcpy(tcp_syn, peer_mac, 6u);
  memcpy(tcp_syn + 6u, self_mac, 6u);
  tcp_syn[12] = 0x86u; tcp_syn[13] = 0xddu;
  tcp_syn[14] = 0x60u; tcp_syn[19] = 20u; tcp_syn[20] = 6u; /* IPv6 TCP */
  tcp_syn[14u + 40u + 2u] = (8770u >> 8) & 0xffu;
  tcp_syn[14u + 40u + 3u] = 8770u & 0xffu;
  tcp_syn[14u + 40u + 13u] = 0x02u; /* SYN */
  assert(!nw_wifi_awdl_tx(tcp_syn, sizeof(tcp_syn)));
  nw_mainline_run();
  assert(hwdp_mock.tx_data_calls == 1u && hwdp_mock.last_addba_req_len == 33u);
  uint8_t req_tok = hwdp_mock.last_addba_req[26];
  assert(req_tok != 0u);

  /* 2. ADDBA Resp uses IEEE 802.11 BAP at bytes 29..30 (Status Code at 27..28). */
  uint8_t addba_resp[33];
  memset(addba_resp, 0, sizeof(addba_resp));
  addba_resp[0] = 0xd0u;
  memcpy(addba_resp + 4u, self_mac, 6u);
  memcpy(addba_resp + 10u, peer_mac, 6u);
  memcpy(addba_resp + 16u, awdl_bssid, 6u);
  addba_resp[24] = 3u; /* BACK */
  addba_resp[25] = 1u; /* ADDBA Resp */
  addba_resp[26] = req_tok;
  addba_resp[27] = 0u; addba_resp[28] = 0u; /* Status = SUCCESS */
  uint16_t bap_ok = (uint16_t)((64u << 6) | (0u << 2) | (1u << 1));
  addba_resp[29] = (uint8_t)(bap_ok & 0xffu);
  addba_resp[30] = (uint8_t)(bap_ok >> 8);
  assert(nw_awdl_ba_rx_hook(addba_resp, sizeof(addba_resp), 5745u) == 1);
  nw_mainline_run();
  nw_awdl_get_dp_stats(&st);
  assert(st.ba_resp_rx >= 1u);

  /* 3. Inbound ADDBA Req triggers setup_rx_ba + ADDBA Resp(status=0); duplicate within 1s skips setup_rx_ba. */
  uint8_t addba_req[33];
  memset(addba_req, 0, sizeof(addba_req));
  addba_req[0] = 0xd0u;
  memcpy(addba_req + 4u, self_mac, 6u);
  memcpy(addba_req + 10u, peer_mac, 6u);
  memcpy(addba_req + 16u, awdl_bssid, 6u);
  addba_req[24] = 3u;
  addba_req[25] = 0u; /* ADDBA Req */
  addba_req[26] = 0x17u;
  addba_req[27] = (uint8_t)(bap_ok & 0xffu);
  addba_req[28] = (uint8_t)(bap_ok >> 8);
  addba_req[31] = 0x20u; addba_req[32] = 0x00u; /* SSN = 2 */
  assert(nw_awdl_ba_rx_hook(addba_req, sizeof(addba_req), 5745u) == 1);
  nw_mainline_run();
  assert(hwdp_mock.setup_rx_ba_calls == 1u && hwdp_mock.last_addba_resp_len == 33u);
  assert(hwdp_mock.last_addba_resp[26] == 0x17u &&
         hwdp_mock.last_addba_resp[27] == 0u && hwdp_mock.last_addba_resp[28] == 0u);
  assert(nw_awdl_ba_rx_hook(addba_req, sizeof(addba_req), 5745u) == 1);
  nw_mainline_run();
  assert(hwdp_mock.setup_rx_ba_calls == 1u); /* deduplicated */

  /* 4. Peer kickout resets peer cleanly on next step. */
  nw_awdl_hw_dp_peer_kickout_hook(peer_mac);
  nw_mainline_run();
  assert(hwdp_mock.reset_calls == 1u);

  /* 5. Verify nw_wifi_channels_get and nw_wifi_tx_queue_stats_get APIs. */
  struct nw_wifi_channel chs[16];
  char alpha2[3] = {0};
  int nch = nw_wifi_channels_get(chs, 16, alpha2);
  assert(nch == 4 && alpha2[0] != '\0');
  nw_wifi_tx_queue_configure(512u, 1024u * 1024u);
  struct nw_tx_queue_stats tqs;
  nw_wifi_tx_queue_stats_get(&tqs);
  assert(tqs.max_packets == 512u && tqs.max_bytes == 1024u * 1024u);

  /* Clean teardown. */
  assert(!nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL));
  nw_mainline_run();
  assert(hwdp_mock.teardown_calls >= 1u);
  nw_awdl_bridge_register_hw_dp(NULL, NULL);
}

static void awdl_roc_prelaunch_and_switch_latency_regression(struct net_device *dev) {
  (void)dev;
  unsigned interfaces_before = interfaces;
  nw_awdl_bridge_register_rx_filter(mock_awdl_rx_filter, NULL);
  hw_roc_starts = hw_roc_cancels = hw_roc_last_duration = hw_roc_min_duration = 0;
  hw_roc_running = false; hw_roc_freq = 0;
  mock_roc_switch_delay_ms = 0; mock_roc_defer_ready = false;
  awdl_rx_filter_state = 0; awdl_rx_filter_calls = 0;
  warn_count = 0;

  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);
  nw_awdl_bridge_notify_country("CN");
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);

  uint64_t t_base = (((ticks * 1000ULL) / 1048576ULL) + 2ULL) * 1048576ULL / 1000ULL;
  ticks = t_base;
  mock_roc_switch_delay_ms = 38u;
  nw_mainline_run();
  struct nw_awdl_ua_stats ua;
  assert(nw_awdl_bridge_ua_stats_get(&ua) == 0 && ua.roc_lat_n >= 1u && ua.roc_lat_max_ms >= 38u);
  struct nw_wifi_awdl_status st;
  nw_wifi_awdl_status_get(&st);
  assert(st.enabled == 1u && st.tx_psf >= 1u && st.tx_mif >= 1u);
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  struct nw_awdl_proto apple_peer;
  const u8 apple_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x99};
  assert(nw_awdl_proto_init(&apple_peer, apple_mac, t_base) == 0);
  nw_awdl_proto_set_country(&apple_peer, "CN");
  nw_awdl_proto_set_enabled(&apple_peer, true, NW_AWDL_OPER_MODE_AUTO, t_base);
  apple_peer.election.self_metric = 520u;
  apple_peer.election.master_metric = 520u;
  u8 psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  ticks = t_base + 1049u + 96u;
  nw_wifi_awdl_status_get(&st);
  unsigned starts_before = hw_roc_starts;
  unsigned cancels_before = hw_roc_cancels;
  uint32_t mif_before = st.tx_mif;
  nw_mainline_run();
  assert(hw_roc_starts == starts_before + 1u && hw_roc_freq == 5745u);
  assert(hw_roc_cancels == cancels_before);
  assert(p2p_roc.state == NW_ROC_ON_CHANNEL && hw_roc_running);
  nw_wifi_awdl_status_get(&st);
  assert(st.tx_mif > mif_before);
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  mock_roc_switch_delay_ms = 0u;
  ticks = t_base + 2098u;
  apple_peer.escalate_until_ms = ticks + 5000u;
  assert(nw_awdl_proto_build_psf(&apple_peer, ticks * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  assert(nw_awdl_mgmt_rx_hook(psf, psf_len, 5745u, -40, ticks * 1000ULL) == 1);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();
  ticks = t_base + 3146u;
  nw_wifi_stats.frames += 8u;
  u8 tcp_syn[14 + 40 + 20];
  memset(tcp_syn, 0, sizeof(tcp_syn));
  memcpy(tcp_syn, apple_mac, 6u);
  tcp_syn[12] = 0x86u; tcp_syn[13] = 0xddu;
  tcp_syn[14] = 0x60u; tcp_syn[14 + 5] = 20u; tcp_syn[14 + 6] = 6u;
  tcp_syn[14 + 40 + 12] = 0x50u; tcp_syn[14 + 40 + 13] = 0x02u;
  assert(nw_wifi_awdl_tx(tcp_syn, sizeof(tcp_syn)) == 0);
  hw_roc_last_duration = 0u;
  nw_mainline_run();
  assert(hw_roc_running && hw_roc_freq == 5745u && hw_roc_last_duration > 66u);
  assert(awdl_rx_filter_state == 2);

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_rx_filter(NULL, NULL);
  assert(interfaces == interfaces_before && awdl_rx_filter_state == 0 && p2p_roc.state == NW_ROC_IDLE && warn_count == 0);
}

static void awdl_hwdp_cross5g_breath_regression(void) {
  static const struct nw_awdl_hw_dp_ops mock_ops = {
    .sync_vdev = hwdp_mock_sync_vdev,
    .ensure_peer = hwdp_mock_ensure_peer,
    .reset_peer = hwdp_mock_reset_peer,
    .setup_rx_ba = hwdp_mock_setup_rx_ba,
    .tx_data = hwdp_mock_tx_data,
    .tx_mgmt = hwdp_mock_tx_mgmt,
    .teardown = hwdp_mock_teardown,
  };
  memset(&hwdp_mock, 0, sizeof(hwdp_mock));
  nw_awdl_bridge_register_hw_dp(&mock_ops, &hwdp_mock);
  nw_awdl_set_dp_mode(4u);
  assert(nw_awdl_get_dp_mode() == 4u);
  hw_roc_starts = hw_roc_cancels = 0u;
  hw_roc_running = false;

  /* Cross-5G coexistence: en0 on 5220 MHz, AWDL HWDP on 5745 MHz. */
  authorized_fixture();
  lx_shared_spin_lock(&boundary_lock);
  status.freq_mhz = 5220u;
  lx_shared_spin_unlock(&boundary_lock);
  nw_awdl_bridge_notify_country("CN");
  assert(nw_wifi_awdl_configure(1, NW_AWDL_OPER_MODE_AUTO, NULL) == 0);
  nw_mainline_run();
  if (hw_roc_running) simulate_hw_roc_expire();
  nw_mainline_run();

  /* 1. Idle (no unicast trigger): HWDP must NOT spin up while en0 is connected. */
  struct nw_awdl_dp_stats st;
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 0u && hwdp_mock.sync_calls == 0u);

  /* 2. TCP SYN unicast trigger spins up HWDP VHT80 on 5745 MHz. */
  const u8 peer_mac[6] = { 0x2au, 0x11u, 0x40u, 0x81u, 0x69u, 0xe6u };
  u8 tcp_syn[14 + 40 + 20];
  memset(tcp_syn, 0, sizeof(tcp_syn));
  memcpy(tcp_syn, peer_mac, 6u);
  tcp_syn[12] = 0x86u; tcp_syn[13] = 0xddu;
  tcp_syn[14] = 0x60u; tcp_syn[14 + 5] = 20u; tcp_syn[14 + 6] = 6u;
  tcp_syn[14 + 40 + 12] = 0x50u; tcp_syn[14 + 40 + 13] = 0x02u;
  assert(nw_wifi_awdl_tx(tcp_syn, sizeof(tcp_syn)) == 0);
  nw_mainline_run();
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 1u && hwdp_mock.last_freq == 5745u && hwdp_mock.last_bw == 80u);

  /* 3. Continuous cross-5G transfer >= 2200 ms MUST trigger a 350 ms en0 beacon-breath
   *    (teardown vdev, no ROC during breath) and immediately resume HWDP at +350 ms! */
  unsigned td_before = hwdp_mock.teardown_calls;
  for (unsigned step = 0u; step < 25u; step++) {
    ticks += 100u;
    assert(nw_wifi_awdl_tx(tcp_syn, sizeof(tcp_syn)) == 0);
    nw_mainline_run();
    if (hwdp_mock.teardown_calls > td_before) break;
  }
  assert(hwdp_mock.teardown_calls == td_before + 1u);
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 0u);
  unsigned rocs_in_breath = hw_roc_starts;
  ticks += 200u;
  nw_mainline_run();
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 0u && hw_roc_starts == rocs_in_breath);
  ticks += 200u;
  nw_mainline_run();
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 1u && hwdp_mock.last_freq == 5745u);

  /* 4. After 1600 ms of silence (> 1500 ms cross-5G hold), HWDP tears down cleanly. */
  ticks += 1600u;
  nw_mainline_run();
  nw_awdl_get_dp_stats(&st);
  assert(st.vdev_active == 0u && hwdp_mock.teardown_calls >= td_before + 2u);

  assert(nw_wifi_awdl_configure(0, NW_AWDL_OPER_MODE_OFF, NULL) == 0);
  nw_mainline_run();
  nw_wifi_disconnect();
  nw_mainline_run();
  nw_awdl_bridge_register_hw_dp(NULL, NULL);
}

int main(void) {
  lx_plat = &platform; lx_root_init();
  fail_allocation = true; assert(nw_mainline_init() == -ENOMEM); nw_mainline_shutdown();
  fail_allocation = false; assert(!nw_mainline_init());
  const struct nw_control_transport transport = { .send = transport_send, .wake = wake };
  assert(!nw_wifi_control_transport_set(&transport));
  assert(!lx_init_cfg80211_init()); assert(!lx_init_ieee80211_init());
  expected_hw = ieee80211_alloc_hw(16, &ops); assert(expected_hw);
  expected_hw->queues = 4; ieee80211_hw_set(expected_hw, HAS_RATE_CONTROL);
  static const struct ieee80211_iface_limit iface_limits[] = {
    { .max = 1, .types = BIT(NL80211_IFTYPE_STATION) },
    { .max = 1, .types = BIT(NL80211_IFTYPE_P2P_DEVICE) },
  };
  static const struct ieee80211_iface_combination iface_comb = {
    .limits = iface_limits,
    .n_limits = ARRAY_SIZE(iface_limits),
    .max_interfaces = 2,
    .num_different_channels = 1,
  };
  expected_hw->wiphy->interface_modes = BIT(NL80211_IFTYPE_STATION) | BIT(NL80211_IFTYPE_P2P_DEVICE);
  expected_hw->wiphy->iface_combinations = &iface_comb;
  expected_hw->wiphy->n_iface_combinations = 1;
  expected_hw->wiphy->max_remain_on_channel_duration = 5000;
  static struct ieee80211_channel channels_2g[] = {
    { .band = NL80211_BAND_2GHZ, .center_freq = 2437, .hw_value = 6, .max_power = 20 },
  };
  static struct ieee80211_channel channels[] = {
    { .band = NL80211_BAND_5GHZ, .center_freq = 5180, .hw_value = 36, .max_power = 20 },
    { .band = NL80211_BAND_5GHZ, .center_freq = 5220, .hw_value = 44, .max_power = 20 },
    { .band = NL80211_BAND_5GHZ, .center_freq = 5745, .hw_value = 149, .max_power = 20 },
  };
  static struct ieee80211_rate rates_2g[] = {
    { .bitrate = 10, .hw_value = 0 }, { .bitrate = 20, .hw_value = 1 },
    { .bitrate = 55, .hw_value = 2 }, { .bitrate = 110, .hw_value = 3 },
    { .bitrate = 60, .hw_value = 4 }, { .bitrate = 120, .hw_value = 5 },
    { .bitrate = 240, .hw_value = 6 },
  };
  static struct ieee80211_rate rates[] = {{ .bitrate = 60, .hw_value = 0 }, { .bitrate = 120, .hw_value = 1 }, { .bitrate = 240, .hw_value = 2 }};
  static struct ieee80211_supported_band band_2g = { .band = NL80211_BAND_2GHZ, .channels = channels_2g,
    .n_channels = ARRAY_SIZE(channels_2g), .bitrates = rates_2g, .n_bitrates = ARRAY_SIZE(rates_2g) };
  static struct ieee80211_supported_band band = { .band = NL80211_BAND_5GHZ, .channels = channels,
    .n_channels = ARRAY_SIZE(channels), .bitrates = rates, .n_bitrates = ARRAY_SIZE(rates) };
  expected_hw->wiphy->bands[NL80211_BAND_2GHZ] = &band_2g;
  expected_hw->wiphy->bands[NL80211_BAND_5GHZ] = &band;
  u8 address[] = {2,1,2,3,4,5}; SET_IEEE80211_PERM_ADDR(expected_hw, address);
  assert(!ieee80211_register_hw(expected_hw));
  for (unsigned i = 0; i < 10; i++) { lx_pump(); ticks++; }
  struct net_device *dev = nw_cfg80211_primary(); assert(dev && ready_count == 1 && nw_wifi_stats.stage == 4);
  struct nw_wifi_status state; nw_wifi_status_get(&state); assert(state.channels == ARRAY_SIZE(channels) + ARRAY_SIZE(channels_2g) && !memcmp(state.mac, address, 6));
  rtnl_lock(); assert(!dev_open(dev, NULL)); rtnl_unlock();
  assert(starts == 1 && interfaces == 1);
  assert(!nw_cfg80211_set_power(0)); assert(!netif_running(dev) && !interfaces && stops == 1);
  assert(!nw_cfg80211_set_power(1)); assert(netif_running(dev) && interfaces == 1 && starts == 2);
  data_boundary(dev); power_and_scan_ordering(dev); join_channel_hint(); join_completion_and_signal(); notification_boundary(dev);
  scan_frequencies_reach_the_supplicant();
  held_age_is_taken_at_the_read(); held_list_leaves_out_long_unheard();
  p2p_mainline_coex_and_preemption();
  awdl_live_bridge_bugs_bcd_regression(dev);
  awdl_cd88l_fixes_regression(dev);
  awdl_cd88n_airdrop_discovery_regression(dev);
  awdl_cd88am_unicast_gating_regression(dev);
  awdl_cd88at_roc_slot_bound_and_sta_coex_regression(dev);
  awdl_cd88av_reo_restore_and_stream_coex_regression(dev);
  wifi_perf_cd88aw_regression(dev);
  awdl_hwdp_ba_session_regression();
  awdl_roc_prelaunch_and_switch_latency_regression(dev);
  awdl_hwdp_cross5g_breath_regression();
  nw_mainline_shutdown(); ieee80211_unregister_hw(expected_hw); ieee80211_free_hw(expected_hw);
  lx_exit_ieee80211_exit(); lx_exit_cfg80211_exit();
  for (unsigned i = 0; i < 10; i++) { lx_pump(); ticks++; }
  rcu_barrier(); nw_wifi_buffer_pool_configure(0);
  for (unsigned i = 0; i < ARRAY_SIZE(live); i++) if (live[i].allocation) {
    fprintf(stderr, "live allocation: %zu bytes\n", live[i].length); backtrace_symbols_fd(live[i].stack, live[i].depth, 2);
  }
  fprintf(stderr, "lifecycle: interfaces=%u stops=%u allocations=%u frees=%u\n", interfaces, stops, allocations, frees);
  assert(!interfaces && stops == starts && allocations == frees && !preemption_depth && !warn_count);
  puts("mainline runtime: original cfg80211/mac80211 lifecycle, radio off/on, retained TX ownership/bounds/epoch, data progress under wiphy lock, nonlinear RX without linearization, original CQM notification encoding, stale-event rejection and complete teardown passed (radio operations simulated)");
  return 0;
}
