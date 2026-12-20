/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Comprehensive ASan/UBSan host unit tests for M-C1:
 *  1. Secondary P2P/AWDL VDEV lifecycle, WMI descriptors, MAC derivation & STA-coex guard
 *  2. Off-channel Remain-On-Channel (ROC) dwell timer, return-to-home, and STA scan/roam/sleep preemption
 *  3. Apple AWDL Vendor-Specific Action frame TX builder, WMI TX prep, RX classifier, bounded ring hook & malformed rejection */
#include "nw_p2p_awdl.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static unsigned checks;
#define CHECK(expr) do { assert(expr); checks++; } while (0)

/* ---- Test 1: MAC Derivation & Validation ---- */
static void test_mac_derivation(void) {
  /* Case A: Globally-administered (UAA) primary MAC */
  const uint8_t uaa_mac[6] = { 0x64u, 0x1cu, 0xaeu, 0x11u, 0x22u, 0x33u };
  uint8_t derived[3][6];

  CHECK(nw_p2p_mac_is_valid_unicast(uaa_mac));
  CHECK(!nw_p2p_mac_is_broadcast(uaa_mac));
  for (uint8_t slot = 1u; slot < NW_P2P_MAX_VDEVS; slot++) {
    CHECK(nw_p2p_derive_mac(uaa_mac, slot, derived[slot - 1u]) == 0);
    CHECK(nw_p2p_mac_is_valid_unicast(derived[slot - 1u]));
    CHECK((derived[slot - 1u][0] & 0x03u) == 0x02u); /* locally administered, unicast */
    CHECK(memcmp(derived[slot - 1u], uaa_mac, 6u) != 0);
  }
  CHECK(memcmp(derived[0], derived[1], 6u) != 0);
  CHECK(memcmp(derived[0], derived[2], 6u) != 0);
  CHECK(memcmp(derived[1], derived[2], 6u) != 0);

  /* Case B: Primary MAC ALREADY locally administered (sheng unique-chip-id derivation) */
  const uint8_t laa_mac[6] = { 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
  uint8_t laa_derived[3][6];
  for (uint8_t slot = 1u; slot < NW_P2P_MAX_VDEVS; slot++) {
    CHECK(nw_p2p_derive_mac(laa_mac, slot, laa_derived[slot - 1u]) == 0);
    CHECK(nw_p2p_mac_is_valid_unicast(laa_derived[slot - 1u]));
    CHECK((laa_derived[slot - 1u][0] & 0x03u) == 0x02u);
    CHECK(memcmp(laa_derived[slot - 1u], laa_mac, 6u) != 0);
  }
  CHECK(memcmp(laa_derived[0], laa_derived[1], 6u) != 0);
  CHECK(memcmp(laa_derived[0], laa_derived[2], 6u) != 0);
  CHECK(memcmp(laa_derived[1], laa_derived[2], 6u) != 0);

  /* Case C: Invalid arguments & invalid primary MACs */
  const uint8_t zero_mac[6] = { 0, 0, 0, 0, 0, 0 };
  const uint8_t bcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
  const uint8_t mcast_mac[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb };
  uint8_t out[6];

  CHECK(!nw_p2p_mac_is_valid_unicast(NULL));
  CHECK(!nw_p2p_mac_is_valid_unicast(zero_mac));
  CHECK(!nw_p2p_mac_is_valid_unicast(bcast_mac));
  CHECK(!nw_p2p_mac_is_valid_unicast(mcast_mac));
  CHECK(nw_p2p_mac_is_broadcast(bcast_mac));

  CHECK(nw_p2p_derive_mac(NULL, 1u, out) == -EINVAL);
  CHECK(nw_p2p_derive_mac(uaa_mac, 1u, NULL) == -EINVAL);
  CHECK(nw_p2p_derive_mac(uaa_mac, 0u, out) == -EINVAL);
  CHECK(nw_p2p_derive_mac(uaa_mac, NW_P2P_MAX_VDEVS, out) == -EINVAL);
  CHECK(nw_p2p_derive_mac(zero_mac, 1u, out) == -EINVAL);
  CHECK(nw_p2p_derive_mac(bcast_mac, 1u, out) == -EINVAL);
  CHECK(nw_p2p_derive_mac(mcast_mac, 1u, out) == -EINVAL);
}

/* ---- Test 2: Multi-VDEV Lifecycle, WMI Descriptors & STA-Coex Guard ---- */
static void test_vdev_lifecycle(void) {
  const uint8_t primary_mac[6] = { 0x02u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u };
  struct nw_vdev_table table;
  struct nw_sta_coex_state coex = {
    .radio_enabled = true,
    .sleeping = false,
    .scanning = false,
    .authenticating = false,
    .connected = true,
    .home_freq_mhz = 5180u,
  };

  CHECK(nw_vdev_table_init(NULL, primary_mac, 0u) == -EINVAL);
  CHECK(nw_vdev_table_init(&table, primary_mac, 0u) == 0);
  CHECK(table.active_count == 1u);
  const struct nw_vdev_entry *sta = nw_vdev_get(&table, NW_P2P_PRIMARY_VDEV_ID);
  CHECK(sta != NULL && sta->role == NW_VDEV_ROLE_STA && sta->state == NW_VDEV_STATE_CREATED);
  CHECK(memcmp(sta->mac, primary_mac, 6u) == 0);
  CHECK(nw_vdev_find_by_role(&table, NW_VDEV_ROLE_STA) == sta);
  CHECK(nw_vdev_find_by_role(&table, NW_VDEV_ROLE_AWDL) == NULL);

  nw_vdev_set_primary_state(&table, true, 5180u);
  CHECK(sta->state == NW_VDEV_STATE_STARTED && sta->freq_mhz == 5180u);

  /* Radio off & sleep block secondary creation */
  struct nw_vdev_wmi_create_desc cdesc;
  uint8_t vid = NW_P2P_VDEV_INVALID;
  coex.radio_enabled = false;
  CHECK(!nw_p2p_sta_coex_allows_create(&coex));
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid, &cdesc) == -ENETDOWN);
  coex.radio_enabled = true;
  coex.sleeping = true;
  CHECK(!nw_p2p_sta_coex_allows_create(&coex));
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid, &cdesc) == -EHOSTDOWN);
  coex.sleeping = false;
  CHECK(nw_p2p_sta_coex_allows_create(&coex));

  /* Bug D regression: STA scanning and authenticating must block P2P_DEVICE creation */
  coex.scanning = true;
  CHECK(!nw_p2p_sta_coex_allows_create(&coex));
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid, &cdesc) == -EBUSY);
  coex.scanning = false;
  coex.authenticating = true;
  CHECK(!nw_p2p_sta_coex_allows_create(&coex));
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid, &cdesc) == -EBUSY);
  coex.authenticating = false;
  CHECK(nw_p2p_sta_coex_allows_create(&coex));

  /* Cannot create primary STA role via secondary API */
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_STA, NULL, &coex, &vid, &cdesc) == -EINVAL);

  /* Create secondary AWDL VDEV with auto-derived LAA MAC */
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid, &cdesc) == 0);
  CHECK(vid == 1u && table.active_count == 2u);
  CHECK(cdesc.vdev_id == 1u && cdesc.pdev_id == 0u);
  CHECK(cdesc.wmi_type == NW_WMI_VDEV_TYPE_STA && cdesc.wmi_subtype == NW_WMI_VDEV_SUBTYPE_P2P_DEVICE);
  CHECK(cdesc.tx_streams_2g == 2u && cdesc.rx_streams_5g == 2u);
  CHECK((cdesc.mac[0] & 0x03u) == 0x02u && memcmp(cdesc.mac, primary_mac, 6u) != 0);
  CHECK(nw_vdev_find_by_role(&table, NW_VDEV_ROLE_AWDL) == nw_vdev_get(&table, vid));

  /* WCN7850 single P2P_DEVICE/AWDL limit enforced */
  uint8_t vid_dup = NW_P2P_VDEV_INVALID;
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_P2P_DEVICE, NULL, &coex, &vid_dup, &cdesc) == -EEXIST);
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_AWDL, NULL, &coex, &vid_dup, &cdesc) == -EEXIST);

  /* Duplicate MAC rejected for P2P_CLIENT */
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_P2P_CLIENT, primary_mac, &coex, &vid_dup, &cdesc) == -EADDRINUSE);

  /* Create P2P_CLIENT (slot 2) and P2P_GO (slot 3), then hit 4-VDEV capacity limit */
  uint8_t vid_cli = NW_P2P_VDEV_INVALID, vid_go = NW_P2P_VDEV_INVALID;
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_P2P_CLIENT, NULL, &coex, &vid_cli, &cdesc) == 0);
  CHECK(vid_cli == 2u && cdesc.wmi_type == NW_WMI_VDEV_TYPE_STA && cdesc.wmi_subtype == NW_WMI_VDEV_SUBTYPE_P2P_CLIENT);
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_P2P_GO, NULL, &coex, &vid_go, &cdesc) == 0);
  CHECK(vid_go == 3u && cdesc.wmi_type == NW_WMI_VDEV_TYPE_AP && cdesc.wmi_subtype == NW_WMI_VDEV_SUBTYPE_P2P_GO);
  CHECK(table.active_count == NW_P2P_MAX_VDEVS);
  CHECK(nw_vdev_create_secondary(&table, NW_VDEV_ROLE_P2P_CLIENT, NULL, &coex, &vid_dup, &cdesc) == -ENOSPC);

  /* STA scanning / authenticating blocks secondary VDEV start */
  struct nw_vdev_wmi_start_desc sdesc;
  coex.scanning = true;
  CHECK(nw_vdev_start(&table, vid, NW_AWDL_SOCIAL_CH_149_MHZ, 80u, &coex, &sdesc) == -EBUSY);
  coex.scanning = false;
  coex.authenticating = true;
  CHECK(nw_vdev_start(&table, vid, NW_AWDL_SOCIAL_CH_149_MHZ, 80u, &coex, &sdesc) == -EBUSY);
  coex.authenticating = false;

  /* Invalid bandwidths / DFS channels rejected */
  CHECK(nw_vdev_start(&table, vid, 5260u, 20u, &coex, &sdesc) == -EINVAL); /* DFS ch 52 */
  CHECK(nw_vdev_start(&table, vid, NW_AWDL_SOCIAL_CH_6_MHZ, 40u, &coex, &sdesc) == -EINVAL);
  CHECK(nw_vdev_start(&table, vid, 5825u, 80u, &coex, &sdesc) == -EINVAL); /* ch 165 is 20 MHz */
  CHECK(nw_vdev_start(&table, NW_P2P_PRIMARY_VDEV_ID, NW_AWDL_SOCIAL_CH_44_MHZ, 20u, &coex, &sdesc) == -EPERM);

  /* Valid start on AWDL ch 149 (5745 MHz) 80 MHz -> center1 = 5775 MHz */
  CHECK(nw_vdev_start(&table, vid, NW_AWDL_SOCIAL_CH_149_MHZ, 80u, &coex, &sdesc) == 0);
  CHECK(sdesc.vdev_id == vid && sdesc.freq_mhz == 5745u && sdesc.center_freq1_mhz == 5775u);
  CHECK(sdesc.bandwidth_mhz == 80u && sdesc.phy_mode == NW_WMI_MODE_11AX_HE80);
  CHECK(nw_vdev_get(&table, vid)->state == NW_VDEV_STATE_STARTED);

  /* Valid start on AWDL ch 6 (2437 MHz) 20 MHz on slot 2 */
  CHECK(nw_vdev_start(&table, vid_cli, NW_AWDL_SOCIAL_CH_6_MHZ, 20u, &coex, &sdesc) == 0);
  CHECK(sdesc.freq_mhz == 2437u && sdesc.center_freq1_mhz == 2437u && sdesc.phy_mode == NW_WMI_MODE_11NG_HT20);

  /* Cannot delete primary STA or STARTED/STOPPING VDEV */
  struct nw_vdev_wmi_stop_desc stop_desc;
  struct nw_vdev_wmi_delete_desc del_desc;
  CHECK(nw_vdev_delete(&table, NW_P2P_PRIMARY_VDEV_ID, &del_desc) == -EPERM);
  CHECK(nw_vdev_stop(&table, NW_P2P_PRIMARY_VDEV_ID, &stop_desc) == -EPERM);
  CHECK(nw_vdev_delete(&table, vid, &del_desc) == -EBUSY);
  CHECK(nw_vdev_start(&table, vid, NW_AWDL_SOCIAL_CH_44_MHZ, 20u, &coex, &sdesc) == -EBUSY);

  /* Proper teardown sequence: STARTED -> STOPPING -> CREATED -> FREE */
  CHECK(nw_vdev_stop(&table, vid, &stop_desc) == 0 && stop_desc.vdev_id == vid);
  CHECK(nw_vdev_get(&table, vid)->state == NW_VDEV_STATE_STOPPING);
  CHECK(nw_vdev_delete(&table, vid, &del_desc) == -EBUSY);
  CHECK(nw_vdev_stop_complete(&table, vid) == 0);
  CHECK(nw_vdev_get(&table, vid)->state == NW_VDEV_STATE_CREATED && nw_vdev_get(&table, vid)->freq_mhz == 0u);
  CHECK(nw_vdev_delete(&table, vid, &del_desc) == 0 && del_desc.vdev_id == vid);
  CHECK(nw_vdev_get(&table, vid) == NULL && table.active_count == 3u);
  CHECK(nw_vdev_delete(&table, vid, &del_desc) == -ENOENT);

  /* Clean up remaining secondary slots */
  CHECK(nw_vdev_stop(&table, vid_cli, &stop_desc) == 0 && nw_vdev_stop_complete(&table, vid_cli) == 0);
  CHECK(nw_vdev_delete(&table, vid_cli, &del_desc) == 0);
  CHECK(nw_vdev_delete(&table, vid_go, &del_desc) == 0);
  CHECK(table.active_count == 1u);
}

/* ---- Test 3: Off-Channel ROC State Machine, Dwell & STA Preemption ---- */
struct mock_roc_hw {
  unsigned start_calls;
  unsigned stop_calls;
  unsigned ready_calls;
  unsigned ended_calls;
  int fail_start_rc;
  struct nw_roc_wmi_scan_desc last_start;
  uint8_t last_stop_vdev;
  uint32_t last_stop_scan_id;
  uint64_t last_ready_cookie;
  uint32_t last_ready_freq;
  uint64_t last_ended_cookie;
  uint32_t last_ended_freq;
  uint32_t last_ended_home;
  enum nw_roc_end_reason last_ended_reason;
  /* Re-entrancy chain test */
  bool chain_on_end;
  struct nw_roc_engine *roc;
  const struct nw_vdev_table *vdevs;
  const struct nw_sta_coex_state *coex;
  uint8_t chain_vdev;
  uint32_t chain_freq;
  uint64_t chain_now_ms;
  uint64_t chained_cookie;
};

static int mock_start_hw_roc(void *ctx, const struct nw_roc_wmi_scan_desc *desc) {
  struct mock_roc_hw *hw = ctx;
  hw->start_calls++;
  hw->last_start = *desc;
  return hw->fail_start_rc;
}

static int mock_stop_hw_roc(void *ctx, uint8_t vdev_id, uint32_t scan_id) {
  struct mock_roc_hw *hw = ctx;
  hw->stop_calls++;
  hw->last_stop_vdev = vdev_id;
  hw->last_stop_scan_id = scan_id;
  return 0;
}

static void mock_on_ready(void *ctx, uint64_t cookie, uint32_t freq_mhz, uint32_t dwell_ms) {
  struct mock_roc_hw *hw = ctx;
  (void)dwell_ms;
  hw->ready_calls++;
  hw->last_ready_cookie = cookie;
  hw->last_ready_freq = freq_mhz;
}

static void mock_on_ended(void *ctx, uint64_t cookie, uint32_t freq_mhz,
                          uint32_t home_freq_mhz, enum nw_roc_end_reason reason) {
  struct mock_roc_hw *hw = ctx;
  hw->ended_calls++;
  hw->last_ended_cookie = cookie;
  hw->last_ended_freq = freq_mhz;
  hw->last_ended_home = home_freq_mhz;
  hw->last_ended_reason = reason;
  if (hw->chain_on_end) {
    hw->chain_on_end = false;
    int rc = nw_roc_request(hw->roc, hw->vdevs, hw->coex, hw->chain_vdev,
                            hw->chain_freq, 64u, hw->chain_now_ms, &hw->chained_cookie);
    assert(rc == 0);
  }
}

static void test_roc_state_machine(void) {
  const uint8_t primary_mac[6] = { 0x64u, 0x1cu, 0xaeu, 0x10u, 0x20u, 0x30u };
  struct nw_vdev_table vdevs;
  struct nw_sta_coex_state coex = {
    .radio_enabled = true,
    .sleeping = false,
    .scanning = false,
    .authenticating = false,
    .connected = true,
    .home_freq_mhz = 5180u,
  };
  CHECK(nw_vdev_table_init(&vdevs, primary_mac, 0u) == 0);
  nw_vdev_set_primary_state(&vdevs, true, 5180u);

  uint8_t awdl_vdev = NW_P2P_VDEV_INVALID;
  struct nw_vdev_wmi_create_desc cdesc;
  CHECK(nw_vdev_create_secondary(&vdevs, NW_VDEV_ROLE_AWDL, NULL, &coex, &awdl_vdev, &cdesc) == 0);

  struct mock_roc_hw hw;
  memset(&hw, 0, sizeof(hw));
  const struct nw_roc_ops ops = {
    .start_hw_roc = mock_start_hw_roc,
    .stop_hw_roc = mock_stop_hw_roc,
    .on_ready = mock_on_ready,
    .on_ended = mock_on_ended,
  };
  struct nw_roc_engine roc;
  nw_roc_init(&roc, &ops, &hw);

  /* Social channel predicates */
  CHECK(nw_awdl_is_social_channel(NW_AWDL_SOCIAL_CH_6_MHZ));
  CHECK(nw_awdl_is_social_channel(NW_AWDL_SOCIAL_CH_44_MHZ));
  CHECK(nw_awdl_is_social_channel(NW_AWDL_SOCIAL_CH_149_MHZ));
  CHECK(!nw_awdl_is_social_channel(5180u));
  CHECK(nw_awdl_is_supported_channel(5180u));
  CHECK(!nw_awdl_is_supported_channel(5260u)); /* DFS rejected */
  CHECK(!nw_awdl_is_supported_channel(0u));

  /* Boundary rejections */
  uint64_t cookie = 0u;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 15u, 1000u, &cookie) == -EINVAL);
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 5001u, 1000u, &cookie) == -EINVAL);
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, 5260u, 64u, 1000u, &cookie) == -EINVAL);
  CHECK(nw_roc_request(&roc, &vdevs, &coex, NW_P2P_PRIMARY_VDEV_ID, NW_AWDL_SOCIAL_CH_6_MHZ, 64u, 1000u, &cookie) == -EINVAL);
  coex.scanning = true;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 64u, 1000u, &cookie) == -EBUSY);
  coex.scanning = false;
  coex.radio_enabled = false;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 64u, 1000u, &cookie) == -ENETDOWN);
  coex.radio_enabled = true;

  /* Hardware start failure rolls back cleanly to IDLE */
  hw.fail_start_rc = -EIO;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 64u, 1000u, &cookie) == -EIO);
  CHECK(roc.state == NW_ROC_IDLE);
  hw.fail_start_rc = 0;

  /* Full dwell lifecycle across all three AWDL social channels (6, 44, 149) */
  const uint32_t social_channels[3] = {
    NW_AWDL_SOCIAL_CH_6_MHZ,
    NW_AWDL_SOCIAL_CH_44_MHZ,
    NW_AWDL_SOCIAL_CH_149_MHZ,
  };
  uint64_t now_ms = 10000u;
  uint64_t prev_cookie = 0u;
  for (unsigned i = 0u; i < 3u; i++) {
    uint32_t ch = social_channels[i];
    uint32_t dwell = 16u * (i + 1u); /* 16, 32, 48 ms */
    CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, ch, dwell, now_ms, &cookie) == 0);
    CHECK(cookie > prev_cookie);
    prev_cookie = cookie;
    CHECK(roc.state == NW_ROC_STARTING);
    CHECK(hw.last_start.vdev_id == awdl_vdev && hw.last_start.freq_mhz == ch &&
          hw.last_start.dwell_ms == dwell && hw.last_start.passive);
    /* Concurrent ROC rejected while starting */
    uint64_t c2 = 0u;
    CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 32u, now_ms, &c2) == -EBUSY);
    /* Guarded VDEV delete refused while ROC active */
    struct nw_vdev_wmi_delete_desc ddesc;
    CHECK(nw_vdev_delete_guarded(&vdevs, &roc, awdl_vdev, &ddesc) == -EBUSY);
    /* Wrong foreign-chan event ignored */
    CHECK(nw_roc_on_foreign_chan(&roc, 5180u, now_ms + 2u) == -EINVAL);
    CHECK(!nw_roc_can_tx_offchan(&roc, awdl_vdev, ch));

    /* Firmware switches to foreign channel */
    now_ms += 4u;
    CHECK(nw_roc_on_foreign_chan(&roc, ch, now_ms) == 0);
    CHECK(roc.state == NW_ROC_ON_CHANNEL);
    CHECK(nw_roc_can_tx_offchan(&roc, awdl_vdev, ch));
    CHECK(!nw_roc_can_tx_offchan(&roc, awdl_vdev, 5180u));
    CHECK(hw.last_ready_cookie == cookie && hw.last_ready_freq == ch);

    /* Mid-dwell tick returns exact remaining ms */
    CHECK(nw_roc_tick(&roc, now_ms + 5u) == dwell - 5u);
    CHECK(roc.state == NW_ROC_ON_CHANNEL);

    /* Dwell expiry initiates stop and returns to home channel 5180 MHz */
    now_ms += dwell;
    CHECK(nw_roc_tick(&roc, now_ms) == UINT32_MAX);
    CHECK(roc.state == NW_ROC_CANCELLING);
    CHECK(!nw_roc_can_tx_offchan(&roc, awdl_vdev, ch));
    nw_roc_on_scan_complete(&roc, false);
    CHECK(roc.state == NW_ROC_IDLE);
    CHECK(hw.last_ended_cookie == cookie && hw.last_ended_freq == ch &&
          hw.last_ended_home == 5180u && hw.last_ended_reason == NW_ROC_END_EXPIRED);
    now_ms += 10u;
  }

  /* Preemption by STA scan */
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_44_MHZ, 100u, now_ms, &cookie) == 0);
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_44_MHZ, now_ms + 2u) == 0);
  CHECK(nw_roc_preempt(&roc, NW_ROC_END_PREEMPT_SCAN) == 0);
  CHECK(roc.state == NW_ROC_CANCELLING);
  /* Duplicate preempt does not double-stop; sleep escalates reason cleanly */
  unsigned stops_before = hw.stop_calls;
  CHECK(nw_roc_preempt(&roc, NW_ROC_END_PREEMPT_SLEEP) == 0);
  CHECK(hw.stop_calls == stops_before);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_PREEMPT_SLEEP);

  /* Preemption by STA roam while still STARTING */
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, 100u, now_ms, &cookie) == 0);
  CHECK(nw_roc_preempt(&roc, NW_ROC_END_PREEMPT_ROAM) == 0);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_PREEMPT_ROAM);

  /* Explicit cancel: wrong cookie rejected, right cookie cancels */
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 100u, now_ms, &cookie) == 0);
  CHECK(nw_roc_cancel(&roc, cookie + 99u, NW_ROC_END_CANCELLED) == -ENOENT);
  CHECK(nw_roc_cancel(&roc, cookie, NW_ROC_END_CANCELLED) == 0);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_CANCELLED);

  /* Start timeout (firmware never emits FOREIGN_CHAN within 3000 ms) */
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 64u, now_ms, &cookie) == 0);
  CHECK(nw_roc_tick(&roc, now_ms + NW_ROC_START_TIMEOUT_MS - 1u) == 1u);
  CHECK(roc.state == NW_ROC_STARTING);
  CHECK(nw_roc_tick(&roc, now_ms + NW_ROC_START_TIMEOUT_MS) == UINT32_MAX);
  CHECK(roc.state == NW_ROC_CANCELLING);
  nw_roc_on_scan_complete(&roc, true);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_START_TIMEOUT);

  /* Firmware error abort while ON_CHANNEL + re-entrant ROC scheduling from on_ended */
  hw.chain_on_end = true;
  hw.roc = &roc;
  hw.vdevs = &vdevs;
  hw.coex = &coex;
  hw.chain_vdev = awdl_vdev;
  hw.chain_freq = NW_AWDL_SOCIAL_CH_44_MHZ;
  hw.chain_now_ms = now_ms + 4000u;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, 64u, now_ms + 3500u, &cookie) == 0);
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_149_MHZ, now_ms + 3502u) == 0);
  nw_roc_on_scan_complete(&roc, true);
  CHECK(hw.last_ended_reason == NW_ROC_END_FW_ERROR);
  CHECK(roc.state == NW_ROC_STARTING && roc.cookie == hw.chained_cookie && roc.target_freq_mhz == NW_AWDL_SOCIAL_CH_44_MHZ);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE);

  /* Wrap-around timestamp arithmetic near UINT64_MAX */
  uint64_t wrap_t = UINT64_MAX - 10u;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, 32u, wrap_t, &cookie) == 0);
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_6_MHZ, wrap_t + 2u) == 0);
  CHECK(nw_roc_next_wait_ms(&roc, wrap_t + 12u) == 22u);
  CHECK(nw_roc_remaining_dwell_ms(&roc, wrap_t + 12u) == 22u);
  CHECK(nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, wrap_t + 12u, 20u));
  CHECK(!nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_6_MHZ, wrap_t + 15u, 20u));
  /* Clamping dwell shortens remaining deadline without extending it. */
  nw_roc_clamp_dwell(&roc, 20u, wrap_t + 2u);
  CHECK(roc.dwell_ms == 20u && nw_roc_remaining_dwell_ms(&roc, wrap_t + 12u) == 10u);
  nw_roc_clamp_dwell(&roc, 50u, wrap_t + 2u);
  CHECK(roc.dwell_ms == 20u && nw_roc_remaining_dwell_ms(&roc, wrap_t + 12u) == 10u);
  CHECK(nw_roc_tick(&roc, wrap_t + 22u) == UINT32_MAX);
  CHECK(roc.state == NW_ROC_CANCELLING);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_EXPIRED);

  /* Bug B & C regression: SW watchdog grace lets HW ROC expiry drive completion
   * without racing cancel, while TX margin strictly gates on remaining HW dwell. */
  nw_roc_set_sw_timeout_grace(&roc, 150u);
  uint64_t t_grace = 50000u;
  unsigned stops_before_grace = hw.stop_calls;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, 36u, t_grace, &cookie) == 0);
  CHECK(nw_roc_remaining_dwell_ms(&roc, t_grace) == 0u);
  CHECK(!nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, t_grace, 20u));
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_149_MHZ, t_grace + 3u) == 0);
  /* Full remaining dwell (36 ms) and exact boundary (20 ms) allow TX; 19 ms blocks TX. */
  CHECK(nw_roc_remaining_dwell_ms(&roc, t_grace + 3u) == 36u);
  CHECK(nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, t_grace + 3u, 20u));
  CHECK(nw_roc_remaining_dwell_ms(&roc, t_grace + 19u) == 20u);
  CHECK(nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, t_grace + 19u, 20u));
  CHECK(nw_roc_remaining_dwell_ms(&roc, t_grace + 20u) == 19u);
  CHECK(!nw_roc_can_tx_offchan_with_margin(&roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, t_grace + 20u, 20u));
  /* At HW dwell expiry (t_grace + 39), remaining HW dwell is 0, but SW watchdog stays
   * ON_CHANNEL (waiting 150 ms grace) so HW expiry drives completion with 0 cancel calls. */
  CHECK(nw_roc_remaining_dwell_ms(&roc, t_grace + 39u) == 0u);
  CHECK(nw_roc_tick(&roc, t_grace + 39u) == 150u);
  CHECK(roc.state == NW_ROC_ON_CHANNEL && hw.stop_calls == stops_before_grace);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_EXPIRED &&
        hw.stop_calls == stops_before_grace);

  /* If HW hangs past dwell + grace, SW watchdog fires and cancels cleanly. */
  t_grace += 500u;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_44_MHZ, 36u, t_grace, &cookie) == 0);
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_44_MHZ, t_grace + 2u) == 0);
  CHECK(nw_roc_tick(&roc, t_grace + 2u + 36u + 149u) == 1u);
  CHECK(roc.state == NW_ROC_ON_CHANNEL && hw.stop_calls == stops_before_grace);
  CHECK(nw_roc_tick(&roc, t_grace + 2u + 36u + 150u) == UINT32_MAX);
  CHECK(roc.state == NW_ROC_CANCELLING && hw.stop_calls == stops_before_grace + 1u);
  nw_roc_on_scan_complete(&roc, false);
  CHECK(roc.state == NW_ROC_IDLE && hw.last_ended_reason == NW_ROC_END_EXPIRED);
  nw_roc_set_sw_timeout_grace(&roc, 0u);
}

/* ---- Test 4: Apple AWDL Action Frame TX Builder, RX Classifier & Ring Hook ---- */
struct mock_rx_cb {
  unsigned count;
  uint8_t last_subtype;
  size_t last_len;
  uint32_t last_freq;
};

static void on_rx_cb(void *ctx, const struct nw_awdl_rx_meta *meta, const uint8_t *frame, size_t len) {
  struct mock_rx_cb *cb = ctx;
  (void)frame;
  cb->count++;
  cb->last_subtype = meta->awdl_subtype;
  cb->last_len = len;
  cb->last_freq = meta->freq_mhz;
}

static void test_awdl_action_tx_rx(void) {
  const uint8_t primary_mac[6] = { 0x64u, 0x1cu, 0xaeu, 0xaau, 0xbbu, 0xccu };
  const uint8_t peer_mac[6] = { 0x06u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u };
  const uint8_t bcast[6] = { 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu };

  struct nw_vdev_table vdevs;
  struct nw_sta_coex_state coex = { .radio_enabled = true, .connected = true, .home_freq_mhz = 5180u };
  CHECK(nw_vdev_table_init(&vdevs, primary_mac, 0u) == 0);
  uint8_t awdl_vdev = NW_P2P_VDEV_INVALID;
  struct nw_vdev_wmi_create_desc cdesc;
  CHECK(nw_vdev_create_secondary(&vdevs, NW_VDEV_ROLE_AWDL, NULL, &coex, &awdl_vdev, &cdesc) == 0);

  struct nw_roc_engine roc;
  nw_roc_init(&roc, NULL, NULL);

  /* Two valid TLVs:
   *  TLV 0: type=0x15 (Version), len=2, val={0x10, 0x00}
   *  TLV 1: type=0x04 (Sync Params), len=4, val={0x06, 0x00, 0x10, 0x00} */
  const uint8_t tlvs[] = {
    0x15u, 0x02u, 0x00u, 0x10u, 0x00u,
    0x04u, 0x04u, 0x00u, 0x06u, 0x00u, 0x10u, 0x00u,
  };
  uint16_t tlv_cnt = 0u;
  CHECK(nw_awdl_validate_tlvs(tlvs, sizeof(tlvs), &tlv_cnt) == 0 && tlv_cnt == 2u);

  /* Build broadcast PSF frame */
  struct nw_awdl_action_tx_params txp;
  memset(&txp, 0, sizeof(txp));
  memcpy(txp.da, bcast, 6u);
  memcpy(txp.sa, cdesc.mac, 6u);
  txp.seq_num = 0x345u;
  txp.subtype = NW_AWDL_SUBTYPE_PSF;
  txp.phy_tx_time_us = 0x11223344u;
  txp.target_tx_time_us = 0x55667788u;
  txp.tlv_payload = tlvs;
  txp.tlv_len = sizeof(tlvs);

  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0u;
  CHECK(nw_awdl_build_action_frame(&txp, frame, sizeof(frame), &flen) == 0);
  CHECK(flen == NW_AWDL_MIN_ACTION_FRAME_LEN + sizeof(tlvs));

  /* Verify exact wire bytes */
  CHECK(frame[0] == 0xd0u && frame[1] == 0x00u); /* Action Mgmt FC */
  CHECK(memcmp(frame + 4, bcast, 6u) == 0);
  CHECK(memcmp(frame + 10, cdesc.mac, 6u) == 0);
  CHECK(memcmp(frame + 16, nw_awdl_default_bssid, 6u) == 0);
  CHECK(frame[22] == 0x50u && frame[23] == 0x34u); /* 0x345 << 4 = 0x3450 */
  CHECK(frame[24] == 0x7fu && frame[25] == 0x00u && frame[26] == 0x17u && frame[27] == 0xf2u);
  CHECK(frame[28] == 0x08u && frame[29] == 0x10u && frame[30] == 0x00u && frame[31] == 0x00u);
  CHECK(frame[32] == 0x44u && frame[33] == 0x33u && frame[34] == 0x22u && frame[35] == 0x11u);
  CHECK(frame[36] == 0x88u && frame[37] == 0x77u && frame[38] == 0x66u && frame[39] == 0x55u);
  CHECK(memcmp(frame + 40, tlvs, sizeof(tlvs)) == 0);

  /* WMI mgmt TX prep blocked when ROC is IDLE and VDEV not STARTED */
  struct nw_mgmt_tx_desc tdesc;
  CHECK(nw_awdl_prepare_mgmt_tx(&vdevs, &roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, &txp,
                                frame, sizeof(frame), &tdesc) == -EBUSY);

  /* Activate ROC on ch 149 -> prepare succeeds with offchan=true, no_ack=true, no_cck=true */
  uint64_t cookie = 0u;
  CHECK(nw_roc_request(&roc, &vdevs, &coex, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, 64u, 100u, &cookie) == 0);
  CHECK(nw_roc_on_foreign_chan(&roc, NW_AWDL_SOCIAL_CH_149_MHZ, 102u) == 0);
  CHECK(nw_awdl_prepare_mgmt_tx(&vdevs, &roc, awdl_vdev, NW_AWDL_SOCIAL_CH_44_MHZ, &txp,
                                frame, sizeof(frame), &tdesc) == -EBUSY); /* wrong freq */
  CHECK(nw_awdl_prepare_mgmt_tx(&vdevs, &roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, &txp,
                                frame, sizeof(frame), &tdesc) == 0);
  CHECK(tdesc.vdev_id == awdl_vdev && tdesc.chan_freq_mhz == 5745u &&
        tdesc.frame_len == flen && tdesc.offchan && tdesc.no_ack && tdesc.no_cck);

  /* Build unicast MIF frame -> no_ack=false */
  memcpy(txp.da, peer_mac, 6u);
  txp.subtype = NW_AWDL_SUBTYPE_MIF;
  uint8_t mif_frame[NW_AWDL_MAX_FRAME_LEN];
  CHECK(nw_awdl_prepare_mgmt_tx(&vdevs, &roc, awdl_vdev, NW_AWDL_SOCIAL_CH_149_MHZ, &txp,
                                mif_frame, sizeof(mif_frame), &tdesc) == 0);
  CHECK(!tdesc.no_ack && tdesc.offchan && mif_frame[30] == NW_AWDL_SUBTYPE_MIF);

  /* TX builder validation rejections */
  CHECK(nw_awdl_build_action_frame(&txp, frame, flen - 1u, &flen) == -ENOBUFS);
  txp.subtype = 0x05u;
  CHECK(nw_awdl_build_action_frame(&txp, frame, sizeof(frame), &flen) == -EINVAL);
  txp.subtype = NW_AWDL_SUBTYPE_PSF;
  const uint8_t bad_tlv[] = { 0x15u, 0x05u, 0x00u, 0x10u }; /* claims 5 bytes, only 1 present */
  txp.tlv_payload = bad_tlv;
  txp.tlv_len = sizeof(bad_tlv);
  CHECK(nw_awdl_build_action_frame(&txp, frame, sizeof(frame), &flen) == -EINVAL);
  txp.tlv_payload = tlvs;
  txp.tlv_len = sizeof(tlvs);

  /* RX hook MUST be default-off when unbound or disabled (zero STA impact) */
  nw_awdl_rx_hook_unbind(NULL);
  CHECK(nw_awdl_mgmt_rx_hook(frame, NW_AWDL_MIN_ACTION_FRAME_LEN + sizeof(tlvs), 5745u, -52, 9999u) == 0);

  static struct nw_awdl_rx_ring ring;
  struct mock_rx_cb cb = { 0 };
  nw_awdl_rx_ring_init(&ring, on_rx_cb, &cb);
  nw_awdl_rx_hook_bind(&ring);
  /* Bound but still disabled -> hook returns 0 */
  CHECK(nw_awdl_mgmt_rx_hook(frame, NW_AWDL_MIN_ACTION_FRAME_LEN + sizeof(tlvs), 5745u, -52, 9999u) == 0);
  CHECK(nw_awdl_rx_ring_count(&ring) == 0u && cb.count == 0u);

  /* Enable RX ring -> PSF & MIF delivered and popped with exact metadata */
  nw_awdl_rx_ring_set_enabled(&ring, true);
  size_t psf_len = NW_AWDL_MIN_ACTION_FRAME_LEN + sizeof(tlvs);
  CHECK(nw_awdl_mgmt_rx_hook(frame, psf_len, 5745u, -48, 123456u) == 1);
  CHECK(nw_awdl_mgmt_rx_hook(mif_frame, psf_len, 5220u, -55, 123789u) == 1);
  CHECK(nw_awdl_rx_ring_count(&ring) == 2u && cb.count == 2u);
  CHECK(ring.stats.rx_psf == 1u && ring.stats.rx_mif == 1u && ring.stats.rx_enqueued == 2u);

  /* Pop with undersized buffer returns -ENOBUFS and preserves entry */
  struct nw_awdl_rx_meta meta;
  uint8_t pop_buf[NW_AWDL_MAX_FRAME_LEN];
  size_t pop_len = 0u;
  CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, 10u, &pop_len) == -ENOBUFS);
  CHECK(pop_len == psf_len && nw_awdl_rx_ring_count(&ring) == 2u);

  /* Pop PSF */
  CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == 0);
  CHECK(pop_len == psf_len && memcmp(pop_buf, frame, psf_len) == 0);
  CHECK(meta.freq_mhz == 5745u && meta.rssi_dbm == -48 && meta.rx_ts_us == 123456u);
  CHECK(meta.phy_tx_time_us == 0x11223344u && meta.target_tx_time_us == 0x55667788u);
  CHECK(meta.seq_num == 0x345u && meta.awdl_version == 0x10u && meta.awdl_subtype == NW_AWDL_SUBTYPE_PSF);
  CHECK(meta.tlv_offset == NW_AWDL_MIN_ACTION_FRAME_LEN && meta.tlv_len == sizeof(tlvs) && meta.tlv_count == 2u);

  /* Pop MIF */
  CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == 0);
  CHECK(meta.freq_mhz == 5220u && meta.rssi_dbm == -55 && meta.awdl_subtype == NW_AWDL_SUBTYPE_MIF);
  CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == -ENOENT);

  /* Non-AWDL frames MUST be classified OTHER and NOT consumed (hook returns 0) */
  uint8_t other[48];
  memset(other, 0, sizeof(other));
  other[0] = 0x80u; /* Beacon */
  CHECK(nw_awdl_mgmt_rx_hook(other, sizeof(other), 5180u, -60, 1u) == 0);
  other[0] = 0xb0u; /* Auth */
  CHECK(nw_awdl_mgmt_rx_hook(other, sizeof(other), 5180u, -60, 1u) == 0);
  other[0] = 0x08u; /* Data */
  CHECK(nw_awdl_mgmt_rx_hook(other, sizeof(other), 5180u, -60, 1u) == 0);
  /* Short 26-byte Public Action (non-vendor) -> OTHER, not malformed */
  other[0] = 0xd0u; other[24] = 0x04u;
  CHECK(nw_awdl_classify_rx_frame(other, 26u, 5180u, -60, 1u, NULL) == NW_MGMT_RX_OTHER);
  /* SA Query Action -> OTHER */
  other[24] = 0x08u;
  CHECK(nw_awdl_mgmt_rx_hook(other, 28u, 5180u, -60, 1u) == 0);
  /* WFA P2P Vendor Action (50:6F:9A) -> OTHER */
  other[24] = 0x7fu; other[25] = 0x50u; other[26] = 0x6fu; other[27] = 0x9au;
  CHECK(nw_awdl_mgmt_rx_hook(other, sizeof(other), 5180u, -60, 1u) == 0);
  /* Apple Vendor Action non-AWDL type (0x09) -> OTHER */
  other[25] = 0x00u; other[26] = 0x17u; other[27] = 0xf2u; other[28] = 0x09u;
  CHECK(nw_awdl_mgmt_rx_hook(other, sizeof(other), 5180u, -60, 1u) == 0);
  CHECK(nw_awdl_rx_ring_count(&ring) == 0u && ring.stats.rx_ignored == 6u);

  /* Malformed frame rejection tests */
  CHECK(nw_awdl_classify_rx_frame(NULL, 40u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  CHECK(nw_awdl_classify_rx_frame(frame, 10u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  CHECK(nw_awdl_classify_rx_frame(frame, 24u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED); /* Action without category */
  CHECK(nw_awdl_classify_rx_frame(frame, 26u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED); /* Vendor without full OUI */
  CHECK(nw_awdl_classify_rx_frame(frame, 35u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED); /* Truncated AWDL header */

  uint8_t bad[NW_AWDL_MAX_FRAME_LEN + 8u];
  memcpy(bad, frame, psf_len);
  /* Protected bit set */
  bad[1] |= 0x40u;
  CHECK(nw_awdl_mgmt_rx_hook(bad, psf_len, 5745u, -50, 1u) == 1); /* swallowed, not enqueued */
  CHECK(nw_awdl_rx_ring_count(&ring) == 0u);
  bad[1] &= ~0x40u;
  /* Version 0 is malformed; non-zero versions (e.g. macOS 27.3 0xA2) are accepted. */
  bad[29] = 0x00u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  bad[29] = 0xa2u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len, 5745u, -50, 1u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(meta.awdl_version == 0xa2u);
  bad[29] = 0x10u;
  /* Auxiliary Apple AWDL Action subtypes (e.g. 0x02 carrying service TLVs) are accepted and consumed. */
  bad[30] = 0x02u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len, 5745u, -50, 1u, &meta) == NW_MGMT_RX_AWDL_ACTION);
  CHECK(meta.awdl_subtype == 0x02u);
  CHECK(nw_awdl_mgmt_rx_hook(bad, psf_len, 5745u, -50, 42u) == 1);
  CHECK(nw_awdl_rx_ring_count(&ring) == 1u && ring.stats.rx_action == 1u);
  CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == 0);
  CHECK(meta.awdl_subtype == 0x02u && pop_len == psf_len);
  bad[30] = NW_AWDL_SUBTYPE_PSF;
  /* Multicast SA */
  bad[10] |= 0x01u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  bad[10] = cdesc.mac[0];
  /* Truncated TLV trailing bytes (1 non-zero byte past valid TLVs) */
  bad[psf_len] = 0x15u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len + 1u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  /* Truncated 0x00 header followed by non-zero length byte must still be rejected */
  bad[psf_len] = 0x00u; bad[psf_len + 1u] = 0x05u;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len + 2u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  /* Apple AWDL trailing zero-padding (1, 2, 3, 8 zero bytes) must be accepted and trimmed */
  memset(bad + psf_len, 0, 8u);
  for (size_t pad = 1u; pad <= 8u; ++pad) {
    struct nw_awdl_rx_meta pad_meta;
    CHECK(nw_awdl_classify_rx_frame(bad, psf_len + pad, 5745u, -50, 1u, &pad_meta) == NW_MGMT_RX_AWDL_PSF);
    CHECK(pad_meta.tlv_len == sizeof(tlvs) && pad_meta.tlv_count == 2u);
  }
  /* Overflowing TLV length (0xFFFF) */
  bad[41] = 0xffu; bad[42] = 0xffu;
  CHECK(nw_awdl_classify_rx_frame(bad, psf_len, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  /* Oversized frame (> 1500 B) */
  memcpy(bad, frame, psf_len);
  CHECK(nw_awdl_classify_rx_frame(bad, NW_AWDL_MAX_FRAME_LEN + 1u, 5745u, -50, 1u, NULL) == NW_MGMT_RX_MALFORMED);
  CHECK(ring.stats.rx_malformed >= 1u && nw_awdl_rx_ring_count(&ring) == 0u);

  /* Ring capacity, overflow drop, and 100-cycle wrap-around */
  for (unsigned i = 0u; i < NW_AWDL_RX_RING_SLOTS + 5u; i++) {
    frame[22] = (uint8_t)((i << 4) & 0xf0u);
    frame[23] = (uint8_t)((i >> 4) & 0xffu);
    CHECK(nw_awdl_rx_ring_ingest(&ring, frame, psf_len, 2437u, -45, 1000u + i) == NW_MGMT_RX_AWDL_PSF);
  }
  CHECK(nw_awdl_rx_ring_count(&ring) == NW_AWDL_RX_RING_SLOTS);
  CHECK(ring.stats.rx_dropped_full == 5u);
  /* Verify FIFO order preserved for first 32 entries */
  for (unsigned i = 0u; i < NW_AWDL_RX_RING_SLOTS; i++) {
    CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == 0);
    CHECK(meta.seq_num == i && meta.rx_ts_us == 1000u + i);
  }
  CHECK(nw_awdl_rx_ring_count(&ring) == 0u);

  /* Wrap-around push/pop + flush */
  for (unsigned i = 0u; i < 100u; i++) {
    frame[22] = (uint8_t)((i << 4) & 0xf0u);
    frame[23] = (uint8_t)((i >> 4) & 0xffu);
    CHECK(nw_awdl_rx_ring_ingest(&ring, frame, psf_len, 5745u, -50, i) == NW_MGMT_RX_AWDL_PSF);
    CHECK(nw_awdl_rx_ring_pop(&ring, &meta, pop_buf, sizeof(pop_buf), &pop_len) == 0);
    CHECK(meta.seq_num == i);
  }
  CHECK(nw_awdl_rx_ring_ingest(&ring, frame, psf_len, 5745u, -50, 999u) == NW_MGMT_RX_AWDL_PSF);
  nw_awdl_rx_ring_flush(&ring);
  CHECK(nw_awdl_rx_ring_count(&ring) == 0u);

  nw_awdl_rx_hook_unbind(&ring);
  CHECK(nw_awdl_mgmt_rx_hook(frame, psf_len, 5745u, -50, 1u) == 0);

  /* Raw Action Frame wrapper (used by nw_wifi_awdl_tx_action) */
  uint8_t raw_body[16 + 12];
  memset(raw_body, 0, sizeof(raw_body));
  raw_body[0] = 0x7fu; raw_body[1] = 0x00u; raw_body[2] = 0x17u; raw_body[3] = 0xf2u;
  raw_body[4] = 0x08u; raw_body[5] = 0x10u; raw_body[6] = 0x02u; /* auxiliary subtype */
  raw_body[16] = 0x02u; raw_body[17] = 0x09u; raw_body[18] = 0x00u; /* ServiceResponse TLV */
  uint8_t wrapped[NW_AWDL_MAX_FRAME_LEN];
  size_t wlen = 0u;
  /* NULL DA defaults to broadcast; NULL BSSID defaults to 00:25:00:FF:94:73 */
  CHECK(nw_awdl_wrap_raw_action_frame(NULL, cdesc.mac, NULL, 0x123u,
                                      raw_body, sizeof(raw_body),
                                      wrapped, sizeof(wrapped), &wlen) == 0);
  CHECK(wlen == NW_IEEE80211_HDR_LEN + sizeof(raw_body));
  CHECK(wrapped[0] == 0xd0u && wrapped[1] == 0x00u);
  CHECK(memcmp(wrapped + 4, bcast, 6u) == 0);
  CHECK(memcmp(wrapped + 10, cdesc.mac, 6u) == 0);
  CHECK(memcmp(wrapped + 16, nw_awdl_default_bssid, 6u) == 0);
  CHECK(wrapped[22] == 0x30u && wrapped[23] == 0x12u);
  CHECK(memcmp(wrapped + 24, raw_body, sizeof(raw_body)) == 0);
  /* Explicit unicast DA preserved */
  CHECK(nw_awdl_wrap_raw_action_frame(peer_mac, cdesc.mac, NULL, 0x001u,
                                      raw_body, sizeof(raw_body),
                                      wrapped, sizeof(wrapped), &wlen) == 0);
  CHECK(memcmp(wrapped + 4, peer_mac, 6u) == 0);
  /* Invalid prefix / version=0 / short body rejected */
  raw_body[5] = 0x00u;
  CHECK(nw_awdl_wrap_raw_action_frame(peer_mac, cdesc.mac, NULL, 0x001u,
                                      raw_body, sizeof(raw_body),
                                      wrapped, sizeof(wrapped), &wlen) == -EINVAL);
  raw_body[5] = 0x10u;
  CHECK(nw_awdl_wrap_raw_action_frame(peer_mac, cdesc.mac, NULL, 0x001u,
                                      raw_body, 15u,
                                      wrapped, sizeof(wrapped), &wlen) == -EINVAL);

  /* cd88n: 0x00e0 (ACTION_NO_ACK) acceptance, nw_awdl_is_action_frame(), and WMI/RXDMA dedup */
  uint8_t noack[NW_AWDL_MAX_FRAME_LEN];
  memcpy(noack, frame, psf_len);
  noack[0] = 0xe0u; /* IEEE80211_STYPE_ACTION_NOACK */
  noack[22] = 0x70u; noack[23] = 0x05u; /* seq = 0x057 */
  CHECK(nw_awdl_is_action_frame(frame, psf_len) == 1);
  CHECK(nw_awdl_is_action_frame(noack, psf_len) == 1);
  noack[1] |= 0x40u; /* protected -> not valid AWDL action */
  CHECK(nw_awdl_is_action_frame(noack, psf_len) == 0);
  noack[1] &= ~0x40u;
  CHECK(nw_awdl_classify_rx_frame(noack, psf_len, 5745u, -44, 500000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(meta.seq_num == 0x057u);
  nw_awdl_rx_ring_flush(&ring);
  nw_awdl_rx_hook_bind(&ring);
  uint32_t dedup0 = ring.stats.rx_dedup_dropped;
  CHECK(nw_awdl_mgmt_rx_hook(noack, psf_len, 5745u, -44, 500000ULL) == 1);
  CHECK(nw_awdl_rx_ring_count(&ring) == 1u);
  /* Exact duplicate delivered 1 ms later (WMI + RXDMA dual delivery) is consumed but NOT enqueued twice */
  CHECK(nw_awdl_mgmt_rx_hook(noack, psf_len, 5745u, -44, 501000ULL) == 1);
  CHECK(nw_awdl_rx_ring_count(&ring) == 1u && ring.stats.rx_dedup_dropped == dedup0 + 1u);
  /* Same frame after > 50 ms dedup window IS accepted again */
  CHECK(nw_awdl_mgmt_rx_hook(noack, psf_len, 5745u, -44, 560000ULL) == 1);
  CHECK(nw_awdl_rx_ring_count(&ring) == 2u);
  nw_awdl_rx_ring_flush(&ring);
  nw_awdl_rx_hook_unbind(&ring);
}

int main(void) {
  test_mac_derivation();
  test_vdev_lifecycle();
  test_roc_state_machine();
  test_awdl_action_tx_rx();
  printf("PASS: p2p/awdl M-C1 host tests (%u assertions): multi-VDEV lifecycle, MAC derivation, ROC dwell & STA preemption, AWDL Action TX/RX & malformed rejection\n", checks);
  return 0;
}
