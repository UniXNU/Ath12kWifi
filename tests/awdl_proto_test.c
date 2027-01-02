/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host ASan/UBSan test suite for clean-room software AWDL protocol engine (M-C2). */
#include "nw_awdl_proto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                               \
  do {                                                                            \
    g_checks++;                                                                   \
    if (!(cond)) {                                                                \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
      exit(1);                                                                    \
    }                                                                             \
  } while (0)

static void test_channel_and_eui64_helpers(void) {
  CHECK(nw_awdl_freq_to_chan(2437u) == 6u);
  CHECK(nw_awdl_freq_to_chan(5220u) == 44u);
  CHECK(nw_awdl_freq_to_chan(5745u) == 149u);
  CHECK(nw_awdl_chan_to_freq(6u) == 2437u);
  CHECK(nw_awdl_chan_to_freq(44u) == 5220u);
  CHECK(nw_awdl_chan_to_freq(149u) == 5745u);
  CHECK(nw_awdl_freq_to_opclass(2437u) == 81u);
  CHECK(nw_awdl_freq_to_opclass(5220u) == 115u);
  CHECK(nw_awdl_freq_to_opclass(5745u) == 125u);

  const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  uint8_t ip6[16];
  nw_awdl_mac_to_ipv6_ll(mac, ip6);
  CHECK(ip6[0] == 0xfe && ip6[1] == 0x80);
  for (int i = 2; i < 8; i++) CHECK(ip6[i] == 0x00);
  CHECK(ip6[8] == (0x02 ^ 0x02));
  CHECK(ip6[9] == 0x11 && ip6[10] == 0x22);
  CHECK(ip6[11] == 0xff && ip6[12] == 0xfe);
  CHECK(ip6[13] == 0x33 && ip6[14] == 0x44 && ip6[15] == 0x55);
}

static void test_election_tie_breakers_and_rssi_gate(void) {
  const uint8_t self_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10};
  const uint8_t peer_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x20};
  const uint8_t weak_mac[6] = {0x02, 0xff, 0xff, 0xff, 0xff, 0xff};

  struct nw_awdl_proto self_p, peer_p, weak_p;
  CHECK(nw_awdl_proto_init(&self_p, self_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&peer_p, peer_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&weak_p, weak_mac, 1000u) == 0);

  nw_awdl_proto_set_enabled(&self_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&peer_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&weak_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  CHECK(nw_awdl_proto_is_master(&self_p));

  /* Weak peer has higher metric (200) and higher MAC, but RSSI -72 dBm < -65 dBm floor. */
  weak_p.election.self_metric = 200u;
  weak_p.election.master_metric = 200u;
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  CHECK(nw_awdl_proto_build_psf(&weak_p, 1000000ULL, frame, sizeof(frame), &flen) == 0);

  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -72, 1000000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1010u) == 0);
  /* Peer is tracked in neighbor table, but NOT elected sync parent due to RSSI < -65 dBm. */
  CHECK(self_p.peer_count == 1u);
  CHECK(nw_awdl_proto_is_master(&self_p));

  /* Strong peer has equal metric (60) and higher MAC -> beats self_p via MAC tie-breaker. */
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1020000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -52, 1020000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1020u) == 0);
  CHECK(self_p.peer_count == 2u);
  CHECK(!nw_awdl_proto_is_master(&self_p));
  CHECK(memcmp(self_p.election.master_addr, peer_mac, 6) == 0);
  CHECK(self_p.election.dist_to_master == 1u);
  CHECK(self_p.stats.elections_changed >= 1u);

  /* Single noisy -81 dBm monitor outlier or 0 (RX_FLAG_NO_SIGNAL_VAL) must NOT evict active sync master. */
  uint32_t elec_before = self_p.stats.elections_changed;
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1025000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -81, 1025000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1025u) == 0);
  CHECK(!nw_awdl_proto_is_master(&self_p));
  CHECK(self_p.stats.elections_changed == elec_before);
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1030000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, 0, 1030000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1030u) == 0);
  CHECK(!nw_awdl_proto_is_master(&self_p));
  CHECK(self_p.stats.elections_changed == elec_before);

  /* Phase resync hysteresis: small drift (< 1536 us) must be suppressed. */
  uint32_t resync_before = self_p.stats.resync_count;
  uint32_t supp_before = self_p.stats.resync_suppressed;
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1020000ULL + 500ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -50,
                                  1020000ULL + 900ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1050u) == 0);
  CHECK(self_p.stats.resync_count == resync_before);
  CHECK(self_p.stats.resync_suppressed == supp_before + 1u);

  /* A frame stamped 5 ms late (> 1536 us) alone must not move the clock: host RX stamps are only ever late. */
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1100000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -50,
                                  1105000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1105u) == 0);
  CHECK(self_p.stats.resync_count == resync_before);
  CHECK(self_p.stats.resync_late_held == 1u);

  /* A frame showing we lag (> 1536 us) resyncs at once. */
  self_p.aw_epoch_us += 5000u;
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1150000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -50,
                                  1150300ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1150u) == 0);
  CHECK(self_p.stats.resync_count == resync_before + 1u);

  /* Expire both peers after > 5000 ms -> self reverts cleanly to master. */
  uint32_t expired = nw_awdl_proto_expire_peers(&self_p, 7000u);
  CHECK(expired == 2u);
  CHECK(self_p.peer_count == 0u);
  CHECK(nw_awdl_proto_is_master(&self_p));
  CHECK(memcmp(self_p.election.master_addr, self_mac, 6) == 0);
  CHECK(self_p.election.dist_to_master == 0u);
}

static void test_schedule_escalation_and_ch6_coex(void) {
  const uint8_t self_mac[6] = {0x02, 0x01, 0x02, 0x03, 0x04, 0x05};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, self_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 0u);

  /* World / unset ("XX") default schedule aligns to Apple slot positions
   * (slot 0=44, slot 2=149, slot 8=6, slot 10=149) so Apple CN Low Power /
   * Discovery AND Apple US/EU Discovery immediately have overlap slots. */
  CHECK(p.country_code[0] == 'X' && p.country_code[1] == 'X');
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 100u) == 0u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 10u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 15u, 100u) == 0u);
  CHECK(nw_awdl_proto_ch6_active(&p, 0u));
  CHECK(nw_awdl_proto_master_channel(&p) == 149u);

  /* Verify exact overlap with real macOS 27.3 CN Low Power schedule
   * [4, 0, 149, 0, 0, 0, 0, 0, 6, 0, 149, 0, 0, 0, 0, 0] even while XX! */
  const uint8_t apple_cn_lp[16] = {4,0,149,0, 0,0,0,0, 6,0,149,0, 0,0,0,0};
  unsigned overlap_xx = 0u;
  for (unsigned i = 0u; i < 16u; i++) {
    if (apple_cn_lp[i] && p.idle_chanseq[i] == apple_cn_lp[i]) overlap_xx++;
  }
  CHECK(overlap_xx == 3u);

  /* Country CN switches to Apple CN primary social channels: slot 8=6, slots 0/2/10=149. */
  nw_awdl_proto_set_country(&p, "CN");
  CHECK(p.country_code[0] == 'C' && p.country_code[1] == 'N');
  CHECK(nw_awdl_proto_master_channel(&p) == 149u);
  CHECK(nw_awdl_proto_secondary_channel(&p) == 6u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 4u, 100u) == 0u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 10u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_ch6_active(&p, 100u));

  /* Country DE switches to ch 6 (slot 8) + ch 44 (slots 0/2/10, no ch 149). */
  nw_awdl_proto_set_country(&p, "DE");
  CHECK(p.country_code[0] == 'D' && p.country_code[1] == 'E');
  CHECK(nw_awdl_proto_master_channel(&p) == 44u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 10u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);

  /* Country US switches to ch 44 (slots 0/2) + ch 6 (slot 8) + ch 149 (slot 10). */
  nw_awdl_proto_set_country(&p, "US");
  CHECK(p.country_code[0] == 'U' && p.country_code[1] == 'S');
  CHECK(nw_awdl_proto_master_channel(&p) == 44u);
  CHECK(nw_awdl_proto_secondary_channel(&p) == 149u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 10u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);

  /* Switch back to CN and verify TCP SYN escalation + consecutive slot dwell. */
  nw_awdl_proto_set_country(&p, "CN");
  uint8_t syn_pkt[14 + 40 + 20];
  memset(syn_pkt, 0, sizeof(syn_pkt));
  syn_pkt[12] = 0x86; syn_pkt[13] = 0xdd; /* IPv6 */
  syn_pkt[14] = 0x60;                     /* IPv6 version 6 */
  syn_pkt[14 + 6] = 6u;                   /* next header = TCP */
  syn_pkt[14 + 40 + 13] = 0x02u;          /* TCP SYN */
  CHECK(!nw_awdl_proto_is_escalated(&p, 100u));
  CHECK(nw_awdl_proto_note_tx_eth(&p, syn_pkt, sizeof(syn_pkt), 100u));
  CHECK(nw_awdl_proto_is_escalated(&p, 100u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 3u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 9u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  /* 17 ms in is AW 1 of slot 0 (4 AWs = 64 TU per slot): the dwell is the rest of slot 0, 3 AWs - 616 us,
   * rounded up to 49 ms (bounded in [20, 66] ms; the next ch 149 slots get their own ROC). */
  CHECK(nw_awdl_proto_consecutive_slot_dwell_ms(&p, 17u) == 49u);

  /* After 2000 ms hold expires, reverts cleanly to CN idle schedule. */
  CHECK(!nw_awdl_proto_is_escalated(&p, 2101u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 2101u) == 0u);

  /* IPv6 mDNS UDP 5353 (ff02::fb _airdrop._tcp) triggers escalation. */
  uint8_t mdns_pkt[14 + 40 + 8 + 12];
  memset(mdns_pkt, 0, sizeof(mdns_pkt));
  mdns_pkt[12] = 0x86; mdns_pkt[13] = 0xdd;
  mdns_pkt[14] = 0x60;
  mdns_pkt[14 + 6] = 17u;                 /* UDP */
  mdns_pkt[14 + 40 + 2] = 0x14u; mdns_pkt[14 + 40 + 3] = 0xe9u; /* dst port 5353 */
  CHECK(nw_awdl_proto_note_tx_eth(&p, mdns_pkt, sizeof(mdns_pkt), 2500u));
  CHECK(nw_awdl_proto_is_escalated(&p, 2600u));

  /* IPv6 ICMPv6 Neighbor Solicitation (type 135) triggers escalation. */
  uint8_t ns_pkt[14 + 40 + 24];
  memset(ns_pkt, 0, sizeof(ns_pkt));
  ns_pkt[12] = 0x86; ns_pkt[13] = 0xdd;
  ns_pkt[14] = 0x60;
  ns_pkt[14 + 6] = 58u;                   /* ICMPv6 */
  ns_pkt[14 + 40] = 135u;                 /* Neighbor Solicitation */
  CHECK(nw_awdl_proto_note_tx_eth(&p, ns_pkt, sizeof(ns_pkt), 5000u));
  CHECK(nw_awdl_proto_is_escalated(&p, 5200u));

  /* Craft Ethernet + IPv6 + UDP + QUIC Initial (0xC0 long header) -> also escalates. */
  uint8_t quic_pkt[14 + 40 + 8 + 16];
  memset(quic_pkt, 0, sizeof(quic_pkt));
  quic_pkt[12] = 0x86; quic_pkt[13] = 0xdd;
  quic_pkt[14] = 0x60;
  quic_pkt[14 + 6] = 17u;                 /* UDP */
  quic_pkt[14 + 40 + 8] = 0xc3u;          /* QUIC Long Header Initial */
  CHECK(nw_awdl_proto_note_tx_eth(&p, quic_pkt, sizeof(quic_pkt), 8000u));
  CHECK(nw_awdl_proto_is_escalated(&p, 8500u));

  /* Custom chanseq validation rejects unsupported frequencies and overrides schedule. */
  uint16_t bad_seq[2] = {2437u, 9999u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, bad_seq, 2u) < 0);
  uint16_t ch44_only[4] = {5220u, 0u, 5220u, 0u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, ch44_only, 4u) == 0);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 12000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(!nw_awdl_proto_ch6_active(&p, 12000u));
  uint16_t ch6_seq[4] = {2437u, 0u, 5220u, 0u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, ch6_seq, 4u) == 0);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 12000u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 12000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_ch6_active(&p, 12000u));
}

static void test_data_encap_and_rfc1042_decap(void) {
  const uint8_t self_mac[6] = {0x02, 0xde, 0xad, 0xbe, 0xef, 0x01};
  const uint8_t dst_mac[6] = {0x02, 0xca, 0xfe, 0xba, 0xbe, 0x02};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, self_mac, 100u) == 0);

  /* Test full 1500-byte MTU Ethernet IPv6 payload round-trip. */
  uint8_t eth_in[NW_AWDL_MAX_ETH_FRAME];
  memcpy(eth_in + 0, dst_mac, 6);
  memcpy(eth_in + 6, self_mac, 6);
  eth_in[12] = 0x86;
  eth_in[13] = 0xdd;
  for (size_t i = 14; i < sizeof(eth_in); i++) eth_in[i] = (uint8_t)(i * 37u + 11u);

  uint8_t dot11[NW_AWDL_MAX_DOT11_DATA_FRAME];
  size_t dlen = 0;
  CHECK(nw_awdl_data_encap(&p, eth_in, sizeof(eth_in), dot11, sizeof(dot11), &dlen) == 0);
  CHECK(dlen == NW_IEEE80211_HDR_LEN + NW_AWDL_LLC_LEN + NW_AWDL_DATA_SUBHDR_LEN + NW_AWDL_MAX_MTU);
  CHECK(p.stats.tx_data == 1u);

  uint8_t eth_out[NW_AWDL_MAX_ETH_FRAME];
  size_t elen = 0;
  CHECK(nw_awdl_data_decap(dot11, dlen, eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == sizeof(eth_in));
  CHECK(memcmp(eth_out, eth_in, sizeof(eth_in)) == 0);

  /* Also verify RFC 1042 LLC/SNAP (OUI 00:00:00 + EtherType 0x86DD) unwrap with QoS Data FC. */
  uint8_t rfc1042[24 + 2 + 8 + 40];
  memset(rfc1042, 0, sizeof(rfc1042));
  rfc1042[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
  rfc1042[1] = 0x00u;
  memcpy(rfc1042 + 4, dst_mac, 6);
  memcpy(rfc1042 + 10, self_mac, 6);
  memcpy(rfc1042 + 16, nw_awdl_default_bssid, 6);
  uint8_t *llc = rfc1042 + 26;
  llc[0] = 0xaa; llc[1] = 0xaa; llc[2] = 0x03;
  llc[3] = 0x00; llc[4] = 0x00; llc[5] = 0x00;
  llc[6] = 0x86; llc[7] = 0xdd;
  for (int i = 0; i < 40; i++) rfc1042[34 + i] = (uint8_t)(0xa0 + i);
  CHECK(nw_awdl_data_decap(rfc1042, sizeof(rfc1042), eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == 14u + 40u);
  CHECK(memcmp(eth_out, dst_mac, 6) == 0);
  CHECK(memcmp(eth_out + 6, self_mac, 6) == 0);
  CHECK(eth_out[12] == 0x86 && eth_out[13] == 0xdd);
  CHECK(memcmp(eth_out + 14, rfc1042 + 34, 40) == 0);

  /* Oversized payload (> 1500 B MTU) and truncated frames must be cleanly rejected. */
  uint8_t too_big[NW_AWDL_MAX_ETH_FRAME + 2];
  memset(too_big, 0, sizeof(too_big));
  CHECK(nw_awdl_data_encap(&p, too_big, sizeof(too_big), dot11, sizeof(dot11), &dlen) < 0);
  CHECK(nw_awdl_data_decap(dot11, 20u, eth_out, sizeof(eth_out), &elen) < 0);
}

static void test_mif_and_peer_table_cap(void) {
  const uint8_t self_mac[6] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x01};
  struct nw_awdl_proto host;
  CHECK(nw_awdl_proto_init(&host, self_mac, 100u) == 0);
  nw_awdl_proto_set_enabled(&host, true, NW_AWDL_OPER_MODE_AUTO, 100u);

  uint8_t mif[NW_AWDL_MAX_FRAME_LEN];
  size_t mlen = 0;
  CHECK(nw_awdl_proto_build_mif(&host, 500000ULL, mif, sizeof(mif), &mlen) == 0);
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(mif, mlen, NW_AWDL_SOCIAL_CH_149_MHZ, -45, 500000ULL, &meta) ==
        NW_MGMT_RX_AWDL_MIF);

  /* Fill 20 distinct peers; table must stay bounded at NW_AWDL_MAX_PEERS (16) and evict oldest. */
  for (uint32_t i = 0; i < 20u; i++) {
    uint8_t pmac[6] = {0x02, 0x20, 0x00, 0x00, 0x00, (uint8_t)(i + 1u)};
    struct nw_awdl_proto peer;
    CHECK(nw_awdl_proto_init(&peer, pmac, 200u + i * 10u) == 0);
    peer.election.self_metric = 10u; /* lower metric so host stays master */
    peer.election.master_metric = 10u;
    uint8_t psf[NW_AWDL_MAX_FRAME_LEN];
    size_t plen = 0;
    CHECK(nw_awdl_proto_build_psf(&peer, (200ULL + i * 10ULL) * 1000ULL, psf, sizeof(psf), &plen) == 0);
    CHECK(nw_awdl_classify_rx_frame(psf, plen, NW_AWDL_SOCIAL_CH_6_MHZ, -55,
                                    (200ULL + i * 10ULL) * 1000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
    CHECK(nw_awdl_proto_ingest_rx(&host, &meta, psf, plen, 200u + i * 10u) == 0);
  }
  CHECK(host.peer_count == NW_AWDL_MAX_PEERS);
  CHECK(nw_awdl_proto_is_master(&host));

  /* Peer master schedule adoption: when synced to a higher-metric CN Apple peer,
   * adopt its supported social channel sequence while capping active duty <= 12/16 slots,
   * and restore default country schedule after the peer ages out. */
  struct nw_awdl_proto slave, apple_cn;
  const uint8_t slave_mac[6] = {0x02, 0x30, 0x00, 0x00, 0x00, 0x01};
  const uint8_t apple_mac[6] = {0x02, 0x30, 0x00, 0x00, 0x00, 0x99};
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&apple_cn, apple_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&slave, "US");
  nw_awdl_proto_set_country(&apple_cn, "CN");
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&apple_cn, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  apple_cn.election.self_metric = 500u;
  apple_cn.election.master_metric = 500u;
  uint8_t cn_psf[NW_AWDL_MAX_FRAME_LEN];
  size_t cn_len = 0;
  CHECK(nw_awdl_proto_build_psf(&apple_cn, 1000000ULL, cn_psf, sizeof(cn_psf), &cn_len) == 0);
  CHECK(nw_awdl_classify_rx_frame(cn_psf, cn_len, NW_AWDL_SOCIAL_CH_149_MHZ, -42, 1000000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, cn_psf, cn_len, 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 0u, 1100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 2u, 1100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 8u, 1100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 10u, 1100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 4u, 1100u) == 0u);
  /* Peer ages out (> 5000 ms) -> reverts to self-master and US default schedule. */
  nw_awdl_proto_expire_peers(&slave, 7000u);
  CHECK(nw_awdl_proto_is_master(&slave));
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 0u, 7000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 8u, 7000u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 10u, 7000u) == NW_AWDL_SOCIAL_CH_149_MHZ);

  /* Peer country sync: when local country is still unset ("XX"), adopting an elected
   * CN Apple Master also updates country_code to "CN" so DataPathState (0x0C) aligns. */
  struct nw_awdl_proto xx_slave;
  CHECK(nw_awdl_proto_init(&xx_slave, slave_mac, 1000u) == 0);
  nw_awdl_proto_set_enabled(&xx_slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  CHECK(xx_slave.country_code[0] == 'X' && xx_slave.country_code[1] == 'X');
  CHECK(nw_awdl_proto_ingest_rx(&xx_slave, &meta, cn_psf, cn_len, 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&xx_slave));
  CHECK(xx_slave.country_code[0] == 'C' && xx_slave.country_code[1] == 'N');
}

static bool find_tlv(const uint8_t *frame, size_t flen, uint8_t type,
                     const uint8_t **out_val, uint16_t *out_len) {
  if (flen < NW_AWDL_MIN_ACTION_FRAME_LEN) return false;
  size_t pos = NW_AWDL_MIN_ACTION_FRAME_LEN;
  while (pos + NW_AWDL_TLV_HDR_LEN <= flen) {
    uint8_t t = frame[pos];
    uint16_t l = (uint16_t)((uint16_t)frame[pos + 1u] | ((uint16_t)frame[pos + 2u] << 8));
    pos += NW_AWDL_TLV_HDR_LEN;
    if (l > flen - pos) return false;
    if (t == type) {
      if (out_val) *out_val = frame + pos;
      if (out_len) *out_len = l;
      return true;
    }
    pos += l;
  }
  return false;
}

static unsigned count_tlv(const uint8_t *frame, size_t flen, uint8_t type) {
  if (flen < NW_AWDL_MIN_ACTION_FRAME_LEN) return 0u;
  unsigned cnt = 0u;
  size_t pos = NW_AWDL_MIN_ACTION_FRAME_LEN;
  while (pos + NW_AWDL_TLV_HDR_LEN <= flen) {
    uint8_t t = frame[pos];
    uint16_t l = (uint16_t)((uint16_t)frame[pos + 1u] | ((uint16_t)frame[pos + 2u] << 8));
    pos += NW_AWDL_TLV_HDR_LEN;
    if (l > flen - pos) break;
    if (t == type) cnt++;
    pos += l;
  }
  return cnt;
}

static void test_26c5035r_tlvs_service_params_and_coexistence(void) {
  /* Verify exact 26C5035r IO80211AWDLPeer::printTlv tag IDs. */
  CHECK(NW_AWDL_TLV_SERVICE_REQUEST == 0x01u);
  CHECK(NW_AWDL_TLV_SERVICE_RESPONSE == 0x02u);
  CHECK(NW_AWDL_TLV_SYNCPARAMS == 0x04u);
  CHECK(NW_AWDL_TLV_ELECTION == 0x05u);
  CHECK(NW_AWDL_TLV_SERVICE_PARAMS == 0x06u);
  CHECK(NW_AWDL_TLV_DATA_PATH_STATE == 0x0cu);
  CHECK(NW_AWDL_TLV_ARPA == 0x10u);
  CHECK(NW_AWDL_TLV_CHANSEQ == 0x12u);
  CHECK(NW_AWDL_TLV_VERSION == 0x15u);
  CHECK(NW_AWDL_TLV_ELECTION_V2 == 0x18u);

  const uint8_t self_mac[6] = {0x02, 0x41, 0x42, 0x43, 0x44, 0x01};
  const uint8_t peer_mac[6] = {0x02, 0x41, 0x42, 0x43, 0x44, 0x99};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, self_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&p, "CN");
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);

  /* 1. Outbound PSF/MIF wire layout matches 26C5035r tlvCheckBounds & builders. */
  uint8_t psf[NW_AWDL_MAX_FRAME_LEN];
  size_t plen = 0;
  CHECK(nw_awdl_proto_build_psf(&p, 1000000ULL, psf, sizeof(psf), &plen) == 0);

  const uint8_t *v = NULL;
  uint16_t vl = 0;
  /* 0x04 SyncParams: 71 B value (33 B header + 38 B embedded ChanSeq, master_addr at +21). */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SYNCPARAMS, &v, &vl));
  CHECK(vl == 71u);
  CHECK(memcmp(v + 21u, self_mac, 6u) == 0);
  CHECK(v[27] == p.presence_mode);
  CHECK(v[33] == 15u && v[34] == NW_AWDL_CHANSEQ_ENC_OPCLASS);
  /* 0x12 ChanSeq: 38 B value, encoding=3 (opclass), NO 0x02 ChanSeq emitted! */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_CHANSEQ, &v, &vl));
  CHECK(vl == 38u && v[0] == 15u && v[1] == NW_AWDL_CHANSEQ_ENC_OPCLASS);
  CHECK(v[6 + 0 * 2] == 149u && v[6 + 0 * 2 + 1] == 125u);
  CHECK(v[6 + 2 * 2] == 149u && v[6 + 2 * 2 + 1] == 125u);
  CHECK(v[6 + 8 * 2] == 6u && v[6 + 8 * 2 + 1] == 81u);
  CHECK(v[6 + 10 * 2] == 149u && v[6 + 10 * 2 + 1] == 125u);
  CHECK(!find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_RESPONSE, NULL, NULL));
  /* 0x05 Election v1, 21 B like Apple's: flags, id, distance, unknown, master(6), master metric @11,
   * self metric @15, 2 B unknown (OWL / Wireshark layout; no master counter). */
#define LE32(b) ((uint32_t)(b)[0] | ((uint32_t)(b)[1] << 8) | ((uint32_t)(b)[2] << 16) | ((uint32_t)(b)[3] << 24))
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_ELECTION, &v, &vl) && vl == 21u);
  CHECK(memcmp(v + 5u, p.election.master_addr, 6u) == 0);
  CHECK(LE32(v + 11u) == p.election.master_metric);
  CHECK(LE32(v + 15u) == p.election.self_metric);
  CHECK(v[19] == 0u && v[20] == 0u);
  /* 0x18 Election v2, 40 B (matches Apple's frames): master(6), sync parent(6), master counter @12,
   * distance @16, master metric @20, self metric @24, 8 B zero, self counter @36. */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_ELECTION_V2, &v, &vl) && vl == 40u);
  CHECK(memcmp(v, p.election.master_addr, 6u) == 0 && memcmp(v + 6u, p.election.sync_addr, 6u) == 0);
  CHECK(LE32(v + 12u) == p.election.master_counter);
  CHECK(LE32(v + 16u) == (uint32_t)p.election.dist_to_master);
  CHECK(LE32(v + 20u) == p.election.master_metric && LE32(v + 24u) == p.election.self_metric);
  CHECK(LE32(v + 28u) == 0u && LE32(v + 32u) == 0u);
  CHECK(LE32(v + 36u) == p.election.self_counter);
#undef LE32
  /* 0x0C DataPathState: exact 26C5035r 13 B layout (flags=0x0b22, 3 B country "CN\0",
   * social_map=0x0005, 6 B self_mac). */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_DATA_PATH_STATE, &v, &vl) && vl == 13u);
  CHECK(v[0] == 0x22u && v[1] == 0x0bu);
  CHECK(v[2] == 'C' && v[3] == 'N' && v[4] == 0u);
  CHECK(v[5] == 0x05u && v[6] == 0x00u);
  CHECK(memcmp(v + 7u, self_mac, 6u) == 0);
  /* 0x06 ServiceParams: 9 B value (12 B total TLV) when bitmap=0. */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_PARAMS, &v, &vl) && vl == 9u);
  /* 0x15 Version: {0xa2, devclass macOS}, what 26C5035r buildAWDLVersionTlv sends. A version byte <= 0x1f
   * makes IO80211AWDLPeer::isLegacyPeerNotRoutable demand a tight timeline sync before the peer is ever
   * routable (and so ever posted to wifip2pd). The AWDL fixed header keeps its own 0x10 version byte. */
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_VERSION, &v, &vl) && vl == 2u);
  CHECK(v[0] == 0xa2u && v[1] == NW_AWDL_DEVCLASS_MACOS);
  CHECK(psf[NW_IEEE80211_HDR_LEN + 5u] == 0x10u);

  /* 2. Exact 26C5035r buildServiceParamTlv (0x06): 12 B empty, 15 B partial, 44 B full. */
  uint8_t sp_buf[NW_AWDL_SERVICE_PARAMS_MAX_TLV_LEN];
  size_t sp_len = 0;
  CHECK(nw_awdl_build_service_params_tlv(0x1234u, 0u, NULL, sp_buf, sizeof(sp_buf), &sp_len) == 0);
  CHECK(sp_len == 12u);
  CHECK(sp_buf[0] == 0x06u && sp_buf[1] == 9u && sp_buf[2] == 0u);
  CHECK(sp_buf[3] == 0u && sp_buf[4] == 0u && sp_buf[5] == 0u);
  CHECK(sp_buf[6] == 0x34u && sp_buf[7] == 0x12u);
  CHECK(sp_buf[8] == 0u && sp_buf[9] == 0u && sp_buf[10] == 0u && sp_buf[11] == 0u);

  uint8_t vals[32];
  for (unsigned i = 0; i < 32u; i++) vals[i] = (uint8_t)(0xa0u + i);
  CHECK(nw_awdl_build_service_params_tlv(0x0007u, 0xffffffffu, vals, sp_buf, sizeof(sp_buf), &sp_len) == 0);
  CHECK(sp_len == 44u); /* exact 0x2c-byte Apple max ServiceParams TLV */
  CHECK(sp_buf[0] == 0x06u && sp_buf[1] == 41u && sp_buf[2] == 0u);
  CHECK(sp_buf[6] == 0x07u && sp_buf[7] == 0x00u);
  CHECK(sp_buf[8] == 0xffu && sp_buf[9] == 0xffu && sp_buf[10] == 0xffu && sp_buf[11] == 0xffu);
  CHECK(memcmp(sp_buf + 12u, vals, 32u) == 0);

  uint8_t sp_part[44];
  CHECK(nw_awdl_build_service_params_tlv(0x0042u, 0x80000005u, vals, sp_part, sizeof(sp_part), &sp_len) == 0);
  CHECK(sp_len == 15u && sp_part[1] == 12u);
  CHECK(sp_part[12] == vals[0] && sp_part[13] == vals[2] && sp_part[14] == vals[31]);

  /* 3. Coexistence: inbound frame with 0x01 ServiceRequest, 0x02 ServiceResponse
   *    (carrying arbitrary DNS-SD payload), 44 B 0x06 ServiceParams, and 0x12 ChanSeq
   *    parses 0x12 ChanSeq and 0x06 ServiceParams without 0x02 corrupting chanseq! */
  uint8_t peer_tlvs[256];
  size_t pt = 0;
  /* 0x01 ServiceRequest (6 B value) */
  peer_tlvs[pt++] = NW_AWDL_TLV_SERVICE_REQUEST;
  peer_tlvs[pt++] = 6u; peer_tlvs[pt++] = 0u;
  memset(peer_tlvs + pt, 0x55, 6u); pt += 6u;
  /* 0x02 ServiceResponse (12 B value that starts with 15, 0, ... to prove it is NOT parsed as ChanSeq) */
  peer_tlvs[pt++] = NW_AWDL_TLV_SERVICE_RESPONSE;
  peer_tlvs[pt++] = 12u; peer_tlvs[pt++] = 0u;
  peer_tlvs[pt++] = 15u; peer_tlvs[pt++] = 0u;
  memset(peer_tlvs + pt, 0x0bu, 10u); pt += 10u;
  /* 0x06 ServiceParams (44 B full Apple TLV) */
  memcpy(peer_tlvs + pt, sp_buf, 44u); pt += 44u;
  /* 0x12 ChanSeq (enc=3 opclass: slot 0 = ch 6, slot 4 = ch 44) */
  peer_tlvs[pt++] = NW_AWDL_TLV_CHANSEQ;
  peer_tlvs[pt++] = 38u; peer_tlvs[pt++] = 0u;
  uint8_t cs[38];
  memset(cs, 0, sizeof(cs));
  cs[0] = 15u; cs[1] = NW_AWDL_CHANSEQ_ENC_OPCLASS; cs[3] = 3u; cs[4] = 0xffu; cs[5] = 0xffu;
  cs[6] = 6u; cs[7] = 81u;
  cs[6 + 4 * 2] = 44u; cs[6 + 4 * 2 + 1] = 115u;
  memcpy(peer_tlvs + pt, cs, sizeof(cs)); pt += sizeof(cs);
  /* Unknown future TLV (0x2f, 4 B) must be skipped cleanly */
  peer_tlvs[pt++] = 0x2fu; peer_tlvs[pt++] = 4u; peer_tlvs[pt++] = 0u;
  memset(peer_tlvs + pt, 0xee, 4u); pt += 4u;

  struct nw_awdl_action_tx_params txp;
  memset(&txp, 0, sizeof(txp));
  memset(txp.da, 0xff, 6u);
  memcpy(txp.sa, peer_mac, 6u);
  txp.subtype = NW_AWDL_SUBTYPE_PSF;
  txp.tlv_payload = peer_tlvs;
  txp.tlv_len = pt;
  uint8_t peer_frame[NW_AWDL_MAX_FRAME_LEN];
  size_t peer_flen = 0;
  CHECK(nw_awdl_build_action_frame(&txp, peer_frame, sizeof(peer_frame), &peer_flen) == 0);
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(peer_frame, peer_flen, NW_AWDL_SOCIAL_CH_6_MHZ, -48, 2000000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&p, &meta, peer_frame, peer_flen, 2000u) == 0);
  CHECK(p.peer_count == 1u);
  CHECK(p.peers[0].has_chanseq);
  CHECK(p.peers[0].chanseq[0] == 6u && p.peers[0].chanseq[4] == 44u && p.peers[0].chanseq[1] == 0u);
  CHECK(p.peers[0].has_service_params && p.peers[0].service_sui == 0x0007u &&
        p.peers[0].service_bitmap == 0xffffffffu);

  /* Frame carrying ONLY 0x02 ServiceResponse must NEVER set has_chanseq! */
  const uint8_t peer2_mac[6] = {0x02, 0x41, 0x42, 0x43, 0x44, 0xaa};
  uint8_t sr_only[3 + 22];
  sr_only[0] = NW_AWDL_TLV_SERVICE_RESPONSE;
  sr_only[1] = 22u; sr_only[2] = 0u;
  sr_only[3] = 15u; sr_only[4] = 0u; /* looks like simple chanseq if misparsed as 0x02 */
  memset(sr_only + 5, 6u, 20u);
  memcpy(txp.sa, peer2_mac, 6u);
  txp.tlv_payload = sr_only;
  txp.tlv_len = sizeof(sr_only);
  CHECK(nw_awdl_build_action_frame(&txp, peer_frame, sizeof(peer_frame), &peer_flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(peer_frame, peer_flen, NW_AWDL_SOCIAL_CH_6_MHZ, -48, 2100000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&p, &meta, peer_frame, peer_flen, 2100u) == 0);
  CHECK(p.peer_count == 2u && !p.peers[1].has_chanseq);

  /* 4. Service TLVs append onto PSF & MIF + explicit 0x06 deduplication. */
  CHECK(nw_awdl_proto_set_service_tlvs(&p, sr_only, sizeof(sr_only)) == 0);
  CHECK(p.service_sui == 1u);
  uint8_t mif[NW_AWDL_MAX_FRAME_LEN];
  size_t mlen = 0;
  CHECK(nw_awdl_proto_build_psf(&p, 2200000ULL, psf, sizeof(psf), &plen) == 0);
  CHECK(nw_awdl_proto_build_mif(&p, 2200000ULL, mif, sizeof(mif), &mlen) == 0);
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_RESPONSE, &v, &vl) && vl == 22u);
  CHECK(find_tlv(mif, mlen, NW_AWDL_TLV_SERVICE_RESPONSE, &v, &vl) && vl == 22u);
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_PARAMS, &v, &vl) && vl == 9u && v[3] == 1u);

  /* Caller supplies explicit 44 B 0x06 ServiceParams + 0x02 ServiceResponse -> single 0x06 emitted. */
  uint8_t combo[44 + sizeof(sr_only)];
  memcpy(combo, sp_buf, 44u);
  memcpy(combo + 44u, sr_only, sizeof(sr_only));
  CHECK(nw_awdl_proto_set_service_tlvs(&p, combo, sizeof(combo)) == 0);
  CHECK(nw_awdl_proto_build_psf(&p, 2300000ULL, psf, sizeof(psf), &plen) == 0);
  CHECK(count_tlv(psf, plen, NW_AWDL_TLV_SERVICE_PARAMS) == 1u);
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_PARAMS, &v, &vl) && vl == 41u);
  CHECK(find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_RESPONSE, &v, &vl) && vl == 22u);

  /* Malformed/oversized rejected; len=0 clears cleanly. */
  uint8_t bad_tlv[4] = {0x02u, 0x99u, 0x00u, 0x00u};
  CHECK(nw_awdl_proto_set_service_tlvs(&p, bad_tlv, sizeof(bad_tlv)) < 0);
  CHECK(nw_awdl_proto_set_service_tlvs(&p, NULL, 0u) == 0);
  CHECK(nw_awdl_proto_build_psf(&p, 2400000ULL, psf, sizeof(psf), &plen) == 0);
  CHECK(!find_tlv(psf, plen, NW_AWDL_TLV_SERVICE_RESPONSE, NULL, NULL));

  /* 5. cd88n: > 512 B (902 B & 1500 B rotating) service TLVs + explicit 0x06 in every frame. */
  uint8_t big_tlvs[1700];
  size_t bt = 0u;
  memcpy(big_tlvs + bt, sp_buf, 44u);
  bt += 44u;
  for (uint8_t idx = 0u; idx < 10u; idx++) {
    /* 10 records x 153 B = 1530 B + 44 B 0x06 = 1574 B > single 1500 B frame (> 512 B old cap) */
    big_tlvs[bt++] = NW_AWDL_TLV_SERVICE_RESPONSE;
    big_tlvs[bt++] = 150u; big_tlvs[bt++] = 0u;
    big_tlvs[bt++] = idx; /* tag byte to identify which records landed in each frame */
    memset(big_tlvs + bt, (uint8_t)(0x40u + idx), 149u);
    bt += 149u;
  }
  CHECK(bt <= NW_AWDL_MAX_SERVICE_TLVS);
  CHECK(nw_awdl_proto_set_service_tlvs(&p, big_tlvs, bt) == 0);
  uint32_t seen_mask = 0u;
  for (unsigned f = 0u; f < 3u; f++) {
    CHECK(nw_awdl_proto_build_mif(&p, 2500000ULL + (uint64_t)f * 16000ULL, mif, sizeof(mif), &mlen) == 0);
    /* Every rotated frame carries exact 1x 0x06 ServiceParams TLV (41 B val) */
    CHECK(count_tlv(mif, mlen, NW_AWDL_TLV_SERVICE_PARAMS) == 1u);
    CHECK(find_tlv(mif, mlen, NW_AWDL_TLV_SERVICE_PARAMS, &v, &vl) && vl == 41u);
    /* Scan all 0x02 ServiceResponse TLVs in this frame */
    size_t pos = NW_AWDL_MIN_ACTION_FRAME_LEN;
    while (pos + 3u <= mlen) {
      uint8_t tt = mif[pos];
      uint16_t tl = (uint16_t)((uint16_t)mif[pos + 1u] | ((uint16_t)mif[pos + 2u] << 8));
      pos += 3u;
      if (tt == NW_AWDL_TLV_SERVICE_RESPONSE && tl == 150u && mif[pos] < 10u) {
        seen_mask |= (1u << mif[pos]);
      }
      pos += tl;
    }
  }
  /* All 10 service records (indices 0..9) must have been transmitted across consecutive MIFs! */
  CHECK(seen_mask == ((1u << 10u) - 1u));

  /* 6. cd88n: Master chanseq adoption works EVEN when custom_chanseq == true,
   *    spreads idle slots across quarters (0, 4, 8, 12), and restores custom_chanseq on expiry. */
  struct nw_awdl_proto slave, master;
  const uint8_t slave_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x01};
  const uint8_t master_mac[6] = {0x02, 0x90, 0x80, 0x70, 0x60, 0xff};
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&master, master_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&slave, "US");
  nw_awdl_proto_set_country(&master, "CN");
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  /* Simulate wifip2pd setting US custom_chanseq [6, ..., 44, ..., 149] on slave. */
  uint16_t us_seq[16];
  memset(us_seq, 0, sizeof(us_seq));
  us_seq[0] = 2437u; us_seq[4] = 5220u; us_seq[8] = 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&slave, us_seq, 16u) == 0);
  CHECK(slave.custom_chanseq && slave.idle_chanseq[4] == 44u);
  /* Master has dense CN chanseq [6, 149, 149, ..., 6, 149, ...] */
  uint16_t cn_dense[16];
  for (unsigned i = 0u; i < 16u; i++) cn_dense[i] = (i == 0u || i == 8u) ? 2437u : 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&master, cn_dense, 16u) == 0);
  CHECK(nw_awdl_proto_build_psf(&master, 1100000ULL, peer_frame, sizeof(peer_frame), &peer_flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(peer_frame, peer_flen, 5745u, -45, 1100000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, peer_frame, peer_flen, 1100u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  /* Adopted CN schedule replaces ch 44 with ch 149 and prioritizes Apple's canonical social slots 0, 2, 8, 10! */
  CHECK(slave.idle_chanseq[0] == 6u && slave.idle_chanseq[2] == 149u &&
        slave.idle_chanseq[8] == 6u && slave.idle_chanseq[10] == 149u);
  CHECK(slave.peers[0].country_code[0] == 'C' && slave.peers[0].country_code[1] == 'N' &&
        slave.peers[0].social_channel_map == 0x0005u);
  /* Inbound TCP SYN from master (SA = master_mac, DA = slave_mac) escalates slave + peer! */
  uint8_t in_syn[14 + 40 + 20];
  memset(in_syn, 0, sizeof(in_syn));
  memcpy(in_syn + 0u, slave_mac, 6u);
  memcpy(in_syn + 6u, master_mac, 6u);
  in_syn[12] = 0x86u; in_syn[13] = 0xddu;
  in_syn[14] = 0x60u; in_syn[14 + 6] = 6u;
  in_syn[14 + 40 + 2] = (uint8_t)(8770u >> 8); in_syn[14 + 40 + 3] = (uint8_t)(8770u & 0xffu);
  in_syn[14 + 40 + 13] = 0x02u;
  CHECK(nw_awdl_proto_note_tx_eth(&slave, in_syn, sizeof(in_syn), 1200u));
  CHECK(slave.peers[0].escalate_until_ms > 1200u);
  /* After peer expires, slave restores its configured US schedule cleanly. */
  CHECK(nw_awdl_proto_expire_peers(&slave, 7000u) == 1u);
  CHECK(nw_awdl_proto_is_master(&slave) && slave.idle_chanseq[4] == 44u);
}


/* An adopted master sequence must never leave slot 0 empty. A Mac lists its infrastructure channel in some slots
 * (here ch 161 in slot 0) and we keep only social channels, so slot 0 used to go out as channel 0. macOS 27
 * IO80211AWDLPeer::updateAwdlChanSeq returns -3 when the first channel of a peer's sequence is 0, and
 * actionFrameReport then drops the frame as "AWDL AF parse error ... reason=1": every frame while we followed an
 * Apple master (cd88ac, cd88ad). Both the 0x12 TLV and the sequence embedded in the sync parameters count. */
static void test_adopted_chanseq_slot0_never_empty(void) {
  const uint8_t slave_mac[6] = {0x02, 0x40, 0x00, 0x00, 0x00, 0x01};
  const uint8_t master_mac[6] = {0x02, 0x40, 0x00, 0x00, 0x00, 0x99};
  struct nw_awdl_proto slave, master;
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&master, master_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&slave, "CN");
  nw_awdl_proto_set_country(&master, "CN");
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  master.election.self_metric = 510u;
  master.election.master_metric = 510u;
  uint16_t seq[16];
  for (unsigned i = 0u; i < 16u; i++) seq[i] = (i == 8u) ? 2437u : 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&master, seq, 16u) == 0);
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  CHECK(nw_awdl_proto_build_psf(&master, 1100000ULL, frame, sizeof(frame), &flen) == 0);
  /* Put the Mac's infrastructure channel (161, opclass 125) in slot 0 of both sequences. */
  const uint8_t *cv = NULL;
  uint16_t cvl = 0;
  CHECK(find_tlv(frame, flen, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
  ((uint8_t *)cv)[6] = 161u;
  ((uint8_t *)cv)[7] = 125u;
  CHECK(find_tlv(frame, flen, NW_AWDL_TLV_SYNCPARAMS, &cv, &cvl) && cvl >= 71u);
  ((uint8_t *)cv)[33u + 6u] = 161u;
  ((uint8_t *)cv)[33u + 7u] = 125u;
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, 5745u, -40, 1100000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, 1100u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  CHECK(slave.peers[0].has_chanseq && slave.peers[0].chanseq[0] == 161u);
  CHECK(slave.idle_chanseq[0] != 0u && slave.active_chanseq[0] != 0u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 0u, 1200u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  /* What goes on the air: slot 0 of the 0x12 TLV and of the embedded sequence (idle and escalated). */
  for (int esc = 0; esc < 2; esc++) {
    if (esc) slave.escalate_until_ms = 999999u;
    uint8_t out[NW_AWDL_MAX_FRAME_LEN];
    size_t olen = 0;
    CHECK(nw_awdl_proto_build_psf(&slave, 1200000ULL, out, sizeof(out), &olen) == 0);
    CHECK(find_tlv(out, olen, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
    CHECK(cv[6] == 149u && cv[7] != 0u);
    CHECK(find_tlv(out, olen, NW_AWDL_TLV_SYNCPARAMS, &cv, &cvl) && cvl >= 71u);
    CHECK(cv[33u + 6u] == 149u && cv[33u + 7u] != 0u);
  }
}

/* A sequence set from above (IOCTL / country defaults) with slot 0 empty must not reach the air with a 0 there either:
 * IO80211AWDLPeer::updateAwdlChanSeq rejects a peer sequence whose first channel is 0 (reason=1). */
static void test_custom_chanseq_slot0_never_empty(void) {
  const uint8_t mac[6] = {0x02, 0x40, 0x00, 0x00, 0x00, 0x07};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, mac, 1000u) == 0);
  nw_awdl_proto_set_country(&p, "CN");
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  /* Dense sequence (>= 4 entries, copied as is into the active sequence) with slot 0 empty. */
  uint16_t dense[16];
  for (unsigned i = 0u; i < 16u; i++) dense[i] = (i == 0u) ? 0u : (i == 8u ? 2437u : 5745u);
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, dense, 16u) == 0);
  CHECK(p.idle_chanseq[0] == 149u && p.active_chanseq[0] == 149u);
  /* Sparse sequence (< 4 entries) with slot 0 empty. */
  uint16_t sparse[16];
  memset(sparse, 0, sizeof(sparse));
  sparse[2] = 5745u;
  sparse[8] = 2437u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, sparse, 16u) == 0);
  CHECK(p.idle_chanseq[0] == 149u && p.active_chanseq[0] != 0u);
  /* Only 2.4 GHz entries: the first non-zero entry fills slot 0. */
  uint16_t ch6only[16];
  memset(ch6only, 0, sizeof(ch6only));
  ch6only[8] = 2437u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, ch6only, 16u) == 0);
  CHECK(p.idle_chanseq[0] == 6u);
  /* What goes on the air, idle and escalated. */
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, dense, 16u) == 0);
  for (int esc = 0; esc < 2; esc++) {
    if (esc) p.escalate_until_ms = 999999u;
    uint8_t out[NW_AWDL_MAX_FRAME_LEN];
    size_t olen = 0;
    const uint8_t *cv = NULL;
    uint16_t cvl = 0;
    CHECK(nw_awdl_proto_build_psf(&p, 1200000ULL, out, sizeof(out), &olen) == 0);
    CHECK(find_tlv(out, olen, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
    CHECK(cv[6] == 149u && cv[7] != 0u);
    CHECK(find_tlv(out, olen, NW_AWDL_TLV_SYNCPARAMS, &cv, &cvl) && cvl >= 71u);
    CHECK(cv[33u + 6u] == 149u && cv[33u + 7u] != 0u);
  }
  /* An all-zero sequence is still accepted and leaves nothing to fill. */
  uint16_t none[16];
  memset(none, 0, sizeof(none));
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, none, 16u) == 0);
}

/* A slave follows its sync parent's AW clock from the sync parameters (TX down counter + AW sequence number),
 * runs 4-AW (64 TU) sequence slots, and advertises the same timing in its own frames. */
static void test_aw_clock_follows_parent(void) {
  const uint8_t master_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x99};
  const uint8_t slave_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x01};
  struct nw_awdl_proto master, slave;
  CHECK(nw_awdl_proto_init(&master, master_mac, 0u) == 0);
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 333u);
  master.election.self_metric = 500u;
  master.election.master_metric = 500u;
  /* The master's AW clock started long ago: AW 1000 began at host time 2 000 000 us. */
  master.aw_epoch_us = 2000000ULL;
  master.aw_base = 1000u;

  /* Slot math: AW n is in slot (n / 4) % 16. */
  CHECK(nw_awdl_proto_aw_index(&master, 2000000ULL) == 1000u);
  CHECK(nw_awdl_proto_slot_at(&master, 2000000ULL) == (uint8_t)((1000u / 4u) % 16u));
  CHECK(nw_awdl_proto_slot_at(&master, 2000000ULL + 4u * 16384u) == (uint8_t)((1001u + 0u) % 16u + 0u) ||
        nw_awdl_proto_slot_at(&master, 2000000ULL + 4u * 16384u) == (uint8_t)(((1000u + 4u) / 4u) % 16u));

  /* Master sends a PSF 5000 us into AW 1003; the slave hears it 700 us later (host clock). */
  uint64_t tx_us = 2000000ULL + 3u * 16384u + 5000u;
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  CHECK(nw_awdl_proto_build_psf(&master, tx_us, frame, sizeof(frame), &flen) == 0);
  CHECK(master.aw_seq == 1003u);
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, tx_us + 700u, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (tx_us + 700u) / 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  CHECK(slave.peers[0].has_sync);
  CHECK(slave.peers[0].aw_seq == 1003u);
  /* TX down counter: AW 1003 is the last AW of its slot, so ceil((16384 - 5000) / 1024) = 12 TU to the next slot. */
  CHECK(slave.peers[0].tx_down_tu == 12u);
  CHECK(slave.stats.last_rx_aw_seq == 1003u && slave.stats.last_rx_tx_down == 12u);

  /* The slave's AW clock now matches the master's to within the TU rounding of the down counter + RX delay. */
  for (uint64_t t = tx_us + 20000u; t < tx_us + 3000000u; t += 37000u) {
    uint64_t m = nw_awdl_proto_aw_index(&master, t);
    uint64_t s = nw_awdl_proto_aw_index(&slave, t);
    CHECK(s == m || s + 1u == m || s == m + 1u);
  }
  /* Away from AW boundaries the AW numbers (and so the slots) are identical. */
  uint64_t mid = 2000000ULL + 40u * 16384u + 8192u;
  CHECK(nw_awdl_proto_aw_index(&slave, mid) == nw_awdl_proto_aw_index(&master, mid));
  CHECK(nw_awdl_proto_slot_at(&slave, mid) == nw_awdl_proto_slot_at(&master, mid));

  /* The slave advertises that timing: its PSF in the middle of AW 1040 says aw_seq 1040. */
  CHECK(nw_awdl_proto_build_psf(&slave, mid, frame, sizeof(frame), &flen) == 0);
  CHECK(slave.aw_seq == 1040u);
  struct nw_awdl_proto observer;
  const uint8_t obs_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x02};
  CHECK(nw_awdl_proto_init(&observer, obs_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&observer, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, mid, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&observer, &meta, frame, flen, mid / 1000u) == 0);
  CHECK(observer.peers[0].aw_seq == 1040u);
  /* Mid AW 1040 is 8 TU into its slot (1040 % 4 == 0), so 56 TU to the next slot if perfectly in phase; the slave
   * runs ~1.6 ms late (down-counter TU rounding + 700 us RX delay). */
  CHECK(observer.peers[0].tx_down_tu >= 56u && observer.peers[0].tx_down_tu <= 58u);

  /* Small drift is ignored; a later frame with the same clock does not resync. */
  uint32_t resyncs = slave.stats.resync_count;
  uint64_t tx2 = 2000000ULL + 60u * 16384u + 3000u;
  CHECK(nw_awdl_proto_build_psf(&master, tx2, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, tx2 + 400u, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (tx2 + 400u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == resyncs);
}

/* Our AW position (us) at host time t, for comparing two clocks. */
static int64_t clock_pos_us(const struct nw_awdl_proto *p, uint64_t t) {
  return (int64_t)p->aw_base * (int64_t)NW_AWDL_AW_US + (int64_t)t - (int64_t)p->aw_epoch_us;
}

/* Minimum-delay clock filter: host RX stamps are only ever late (ring processing delay up to hundreds of ms on
 * hardware, cd88ai). A frame showing we lag resyncs at once; frames showing we run ahead move the clock only when
 * every fresh parent frame for 3 s / 8 frames says so, and then by the smallest such drift. */
static void test_clock_min_delay_filter(void) {
  const uint8_t master_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x99};
  const uint8_t slave_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x01};
  struct nw_awdl_proto master, slave;
  CHECK(nw_awdl_proto_init(&master, master_mac, 0u) == 0);
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 333u);
  master.election.self_metric = 500u;
  master.election.master_metric = 500u;
  master.aw_epoch_us = 2000000ULL;
  master.aw_base = 1000u;
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  struct nw_awdl_rx_meta meta;
#define FEED(tx_us, late_us)                                                                                   \
  do {                                                                                                         \
    CHECK(nw_awdl_proto_build_psf(&master, (tx_us), frame, sizeof(frame), &flen) == 0);                        \
    CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, (tx_us) + (late_us), &meta) == \
          NW_MGMT_RX_AWDL_PSF);                                                                                \
    CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, ((tx_us) + (late_us)) / 1000u) == 0);            \
  } while (0)

  /* First frame from the parent: adopt its timeline. */
  uint64_t t = 2000000ULL + 3u * 16384u + 5000u;
  FEED(t, 300u);
  CHECK(!nw_awdl_proto_is_master(&slave));
  int64_t off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* 4 s of frames every ~131 ms, mostly 5..400 ms late but every fourth one prompt: the clock never moves. */
  uint32_t rs = slave.stats.resync_count;
  static const uint32_t late[8] = {9000u, 400000u, 5000u, 300u, 120000u, 30000u, 7000u, 500u};
  for (unsigned i = 0; i < 32u; ++i) {
    t += 8u * 16384u;
    FEED(t + 2000u, late[i % 8u]);
  }
  CHECK(slave.stats.resync_count == rs);
  CHECK(slave.stats.resync_late_held >= 20u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* We lag by 6 ms (as after adopting a late frame): the next prompt frame corrects it at once. */
  slave.aw_epoch_us += 6000u;
  t += 8u * 16384u;
  FEED(t + 2000u, 300u);
  CHECK(slave.stats.resync_count == rs + 1u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* The parent's timeline steps back by 10 ms, so we now run ahead: frames, prompt or not, all say so. The clock
   * holds for the first 3 s, then moves back by the smallest drift seen and is in step again. */
  master.aw_epoch_us += 10000u;
  uint64_t step_start = t;
  uint32_t shifts = slave.stats.resync_ahead_shift;
  while (t - step_start < 2800000ULL) {
    t += 8u * 16384u;
    FEED(t + 2000u, (t / 16384u) % 3u == 0u ? 300u : 4000u);
  }
  CHECK(slave.stats.resync_ahead_shift == shifts);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > 8000 && off < 12000);
  for (unsigned i = 0; i < 6u; ++i) {
    t += 8u * 16384u;
    FEED(t + 2000u, 300u);
  }
  CHECK(slave.stats.resync_ahead_shift == shifts + 1u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);
#undef FEED
}

/* Diagnostics for unicast timing: where a peer is by its own sequence at our slot clock, how far into the 64 TU slot
 * we are, whether received frames land in the slot the sender's sequence puts on that channel (slot shift -2..+2,
 * measured before any resync), and the signed drift each parent frame shows against our clock. */
static void test_slot_alignment_diagnostics(void) {
  const uint8_t master_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x99};
  const uint8_t slave_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x01};
  const uint8_t other_mac[6] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x55};
  struct nw_awdl_proto master, slave;
  CHECK(nw_awdl_proto_init(&master, master_mac, 0u) == 0);
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 333u);
  master.election.self_metric = 500u;
  master.election.master_metric = 500u;
  master.aw_epoch_us = 2000000ULL; /* AW n starts at 2 000 000 + (n - 1000) * 16384 us */
  master.aw_base = 1000u;
  /* The master is on ch 149 in slots 0 and 10 and on ch 6 in slot 8. AW 1000 is in slot (1000 / 4) % 16 = 10. */
  uint16_t seq[16] = {0};
  seq[0] = 5745u;
  seq[8] = 2437u;
  seq[10] = 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&master, seq, 16u) == 0);
#define AW_START(n) (2000000ULL + ((uint64_t)(n) - 1000u) * 16384ULL)

  /* Offset into the current 64 TU slot by the master's own clock. */
  CHECK(nw_awdl_proto_slot_offset_us(&master, AW_START(1000) + 5000u) == 5000u);
  CHECK(nw_awdl_proto_slot_offset_us(&master, AW_START(1002) + 100u) == 2u * 16384u + 100u);
  CHECK(nw_awdl_proto_slot_offset_us(&master, AW_START(1004)) == 0u);

  /* Sync the slave to the master, then clear the counters the first (unsynced) frame touched. */
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  struct nw_awdl_rx_meta meta;
  uint64_t tx = AW_START(1003) + 5000u;
  CHECK(nw_awdl_proto_build_psf(&master, tx, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, tx + 700u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (tx + 700u) / 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  memset(slave.stats.rx_align, 0, sizeof(slave.stats.rx_align));
  memset(slave.stats.rx_slotq, 0, sizeof(slave.stats.rx_slotq));
  slave.stats.rx_align_n = 0u;
  slave.stats.resync_over_8ms = 0u;
  slave.stats.resync_max_abs_us = 0u;

  /* In phase: a PSF 8 ms into AW 1064 (slot 10, ch 149) heard 400 us later matches at shift 0, first quarter. */
  tx = AW_START(1064) + 8000u;
  CHECK(nw_awdl_proto_build_psf(&master, tx, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, tx + 400u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (tx + 400u) / 1000u) == 0);
  CHECK(slave.stats.rx_align_n == 1u);
  CHECK(slave.stats.rx_align[2] == 1u);                         /* shift 0 */
  CHECK(slave.stats.rx_align[1] == 0u && slave.stats.rx_align[3] == 0u);
  CHECK(slave.stats.rx_slotq[0] == 1u);
  CHECK(slave.stats.resync_last_diff_us > -2048 && slave.stats.resync_last_diff_us < 2048);
  CHECK(slave.stats.resync_over_8ms == 0u);

  /* Where the master is by its own sequence, read at the slave's clock. */
  CHECK(nw_awdl_proto_peer_chan_at(&slave, master_mac, AW_START(1064) + 20000u) == 149u); /* slot 10 */
  CHECK(nw_awdl_proto_peer_chan_at(&slave, master_mac, AW_START(1068) + 20000u) == 0u);   /* slot 11 */
  CHECK(nw_awdl_proto_peer_chan_at(&slave, master_mac, AW_START(1056) + 20000u) == 6u);   /* slot 8 */
  CHECK(nw_awdl_proto_peer_chan_at(&slave, other_mac, AW_START(1064) + 20000u) == 0u);    /* unknown peer */

  /* Heard one slot late (as if our RX time stamp lagged 64 TU): shift 0 says slot 11 (off), shift -1 matches,
   * and the parent's drift shows about +4 AWs. */
  tx = AW_START(1128) + 3000u; /* slot 10 again */
  CHECK(nw_awdl_proto_build_psf(&master, tx, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, tx + 4u * 16384u, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (tx + 4u * 16384u) / 1000u) == 0);
  CHECK(slave.stats.rx_align_n == 2u);
  CHECK(slave.stats.rx_align[2] == 1u);
  CHECK(slave.stats.rx_align[1] == 1u);                         /* shift -1 */
  CHECK(slave.stats.resync_last_diff_us > 4 * 16384 - 2048 && slave.stats.resync_last_diff_us < 4 * 16384 + 2048);
  CHECK(slave.stats.resync_over_8ms == 1u);
  CHECK(slave.stats.resync_max_abs_us >= 4u * 16384u - 2048u);
#undef AW_START
}

/* MIF ARPA TLV: flags 0x03, one label (host name), DNS compression pointer 0xC00C; omit_arpa leaves it out. */
static const uint8_t *find_meta_tlv(const uint8_t *frame, const struct nw_awdl_rx_meta *meta, uint8_t type, uint16_t *len) {
  size_t pos = meta->tlv_offset, end = (size_t)meta->tlv_offset + meta->tlv_len;
  while (pos + 3u <= end) {
    uint16_t l = (uint16_t)(frame[pos + 1u] | (frame[pos + 2u] << 8));
    if (pos + 3u + l > end) return NULL;
    if (frame[pos] == type) { *len = l; return frame + pos + 3u; }
    pos += 3u + l;
  }
  return NULL;
}
static void test_mif_arpa_tlv(void) {
  const uint8_t mac[6] = {0x02, 0x44, 0x55, 0x66, 0x77, 0x88};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_proto_build_mif(&p, 1000000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_MIF);
  uint16_t l = 0;
  const uint8_t *v = find_meta_tlv(frame, &meta, NW_AWDL_TLV_ARPA, &l);
  size_t hlen = strlen("sheng-macos");
  CHECK(v != NULL && l == 4u + hlen);
  CHECK(v && v[0] == 0x03u && v[1] == hlen && memcmp(v + 2, "sheng-macos", hlen) == 0);
  CHECK(v && v[2u + hlen] == 0xc0u && v[3u + hlen] == 0x0cu);
  /* PSFs carry no ARPA TLV. */
  CHECK(nw_awdl_proto_build_psf(&p, 1100000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, 1100000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(find_meta_tlv(frame, &meta, NW_AWDL_TLV_ARPA, &l) == NULL);
  p.omit_arpa = true;
  CHECK(nw_awdl_proto_build_mif(&p, 1200000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, 1200000ULL, &meta) == NW_MGMT_RX_AWDL_MIF);
  CHECK(find_meta_tlv(frame, &meta, NW_AWDL_TLV_ARPA, &l) == NULL);
}

/* The board passes the ARPA TLV (built from wifip2pd's ip6.arpa PTR record, whose target is the host the AirDrop SRV
 * record points at) with the service TLVs. It becomes the MIF's only 0x10 and is not repeated among the services. */
static int count_meta_tlvs(const uint8_t *frame, const struct nw_awdl_rx_meta *meta, uint8_t type) {
  int n = 0;
  size_t off = meta->tlv_offset;
  while (off + 3u <= meta->tlv_offset + meta->tlv_len) {
    uint16_t l = (uint16_t)(frame[off + 1u] | (frame[off + 2u] << 8));
    if (frame[off] == type) n++;
    off += 3u + l;
  }
  return n;
}

static void test_service_tlvs_carry_the_arpa_host(void) {
  const uint8_t mac[6] = {0x02, 0x44, 0x55, 0x66, 0x77, 0x89};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  const char host[] = "0123abcd-0000-4000-8000-0123456789ab"; /* 36 characters, like wifip2pd's UUID host */
  const size_t hlen = sizeof(host) - 1u;
  uint8_t blob[128];
  size_t n = 0;
  blob[n++] = NW_AWDL_TLV_ARPA;
  blob[n++] = (uint8_t)(4u + hlen);
  blob[n++] = 0u;
  blob[n++] = 0x03u;
  blob[n++] = (uint8_t)hlen;
  memcpy(blob + n, host, hlen);
  n += hlen;
  blob[n++] = 0xc0u;
  blob[n++] = 0x0cu;
  /* An on-air PTR record: _airdrop._tcp.local -> instance "123456789abc". */
  static const uint8_t ptr[] = {0x02, 0x16, 0x00, 0x03, 0x00, 0xc0, 0x07, 0x0c, 0x0d, 0x00, 0x00, 0x00, 0x0c,
                                '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c'};
  memcpy(blob + n, ptr, sizeof(ptr));
  n += sizeof(ptr);
  CHECK(nw_awdl_proto_set_service_tlvs(&p, blob, n) == 0);
  CHECK(strcmp(p.hostname, host) == 0);
  CHECK(p.service_tlv_len == sizeof(ptr) && memcmp(p.service_tlvs, ptr, sizeof(ptr)) == 0);
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_proto_build_mif(&p, 1000000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_MIF);
  uint16_t l = 0;
  const uint8_t *v = find_meta_tlv(frame, &meta, NW_AWDL_TLV_ARPA, &l);
  CHECK(v != NULL && l == 4u + hlen);
  CHECK(v && v[0] == 0x03u && v[1] == hlen && memcmp(v + 2, host, hlen) == 0 && v[2u + hlen] == 0xc0u && v[3u + hlen] == 0x0cu);
  CHECK(count_meta_tlvs(frame, &meta, NW_AWDL_TLV_ARPA) == 1);
  /* Without a 0x10 the host name stays; a malformed 0x10 is dropped and changes nothing. */
  CHECK(nw_awdl_proto_set_service_tlvs(&p, ptr, sizeof(ptr)) == 0);
  CHECK(strcmp(p.hostname, host) == 0);
  uint8_t bad[] = {NW_AWDL_TLV_ARPA, 0x05, 0x00, 0x03, 0x03, 'a', 'b', 'c'}; /* no closing 0xc00c */
  CHECK(nw_awdl_proto_set_service_tlvs(&p, bad, sizeof(bad)) == 0);
  CHECK(strcmp(p.hostname, host) == 0 && p.service_tlv_len == 0u);
}

/* 0x07 (Enhanced Data Rate Capabilities): 00 00 + an HT Capabilities element body, 20 B like Apple's. Without it
 * the Mac's IO80211AWDLPeer::hasHTorVHTCaps() is false, addPeerToFWCache refuses the tablet ("have HTorVHT:0") and
 * unicast to the tablet never starts. 20 MHz only, matching the 20 MHz operating classes in the channel sequence. */
static void test_ht_caps_tlv(void) {
  const uint8_t mac[6] = {0x02, 0x44, 0x55, 0x66, 0x77, 0x8a};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  struct nw_awdl_rx_meta meta;
  for (int k = 0; k < 2; k++) {
    const uint64_t now = 1000000ULL + 100000ULL * (uint64_t)k;
    if (k == 0) {
      CHECK(nw_awdl_proto_build_psf(&p, now, frame, sizeof(frame), &flen) == 0);
      CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, now, &meta) == NW_MGMT_RX_AWDL_PSF);
    } else {
      CHECK(nw_awdl_proto_build_mif(&p, now, frame, sizeof(frame), &flen) == 0);
      CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, now, &meta) == NW_MGMT_RX_AWDL_MIF);
    }
    uint16_t l = 0;
    const uint8_t *v = find_meta_tlv(frame, &meta, NW_AWDL_TLV_ENH_DATA_RATE_CAPS, &l);
    CHECK(v != NULL && l == 20u);
    CHECK(v && v[0] == 0u && v[1] == 0u);
    const uint16_t cap = v ? (uint16_t)(v[2] | (v[3] << 8)) : 0u;
    CHECK((cap & 0x0002u) == 0u);      /* no 40 MHz */
    CHECK((cap & 0x000cu) == 0x000cu); /* SM power save disabled */
    CHECK(v && v[5] == 0xffu);         /* RX MCS 0-7 */
    CHECK(count_meta_tlvs(frame, &meta, NW_AWDL_TLV_ENH_DATA_RATE_CAPS) == 1);
  }
  p.omit_mask = NW_AWDL_OMIT_HT_CAPS;
  CHECK(nw_awdl_proto_build_mif(&p, 1300000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, 1300000ULL, &meta) == NW_MGMT_RX_AWDL_MIF);
  uint16_t l = 0;
  CHECK(find_meta_tlv(frame, &meta, NW_AWDL_TLV_ENH_DATA_RATE_CAPS, &l) == NULL);
}

static void test_peer_ready_on_chan_and_slot8_fallback(void) {
  const uint8_t slave_mac[6] = {0x02, 0x50, 0x00, 0x00, 0x00, 0x01};
  const uint8_t master_mac[6] = {0x02, 0x50, 0x00, 0x00, 0x00, 0x02};
  const uint8_t mac_peer_mac[6] = {0x02, 0x50, 0x00, 0x00, 0x00, 0x03};
  const uint8_t mcast[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0xfb};
  const uint8_t unknown[6] = {0x02, 0x50, 0x00, 0x00, 0x00, 0x99};
  struct nw_awdl_proto slave, master, lp_mac;
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&master, master_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&lp_mac, mac_peer_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&slave, "CN");
  nw_awdl_proto_set_country(&master, "CN");
  nw_awdl_proto_set_country(&lp_mac, "CN");
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&lp_mac, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  master.election.self_metric = 521u;
  master.election.master_metric = 521u;
  /* Master puts ch 149 in slots 0/2/10 and non-social ch 40 in slot 8 (no ch 6 anywhere):
   * slave must preserve slot 8 = ch 6 so 2.4 GHz-associated Mac peers stay reachable on slot 8. */
  uint16_t mseq[16];
  memset(mseq, 0, sizeof(mseq));
  mseq[0] = 5745u; mseq[2] = 5745u; mseq[10] = 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&master, mseq, 16u) == 0);
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  CHECK(nw_awdl_proto_build_psf(&master, 1000000ULL, frame, sizeof(frame), &flen) == 0);
  const uint8_t *cv = NULL;
  uint16_t cvl = 0;
  CHECK(find_tlv(frame, flen, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
  ((uint8_t *)cv)[6u + 8u * 2u] = 40u;
  ((uint8_t *)cv)[6u + 8u * 2u + 1u] = 115u;
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, 5745u, -35, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, 1000u) == 0);
  CHECK(slave.active_chanseq[8] == 6u);
  CHECK(slave.idle_chanseq[8] == 6u);

  /* Low-power Mac peer: only slot 2=149, slot 8=6, slot 10=149 (slot 0 = non-social ch 4). */
  uint16_t lpseq[16];
  memset(lpseq, 0, sizeof(lpseq));
  lpseq[2] = 5745u; lpseq[8] = 2437u; lpseq[10] = 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&lp_mac, lpseq, 16u) == 0);
  CHECK(nw_awdl_proto_build_psf(&lp_mac, 1000000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(find_tlv(frame, flen, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
  ((uint8_t *)cv)[6u] = 4u;
  ((uint8_t *)cv)[7u] = 81u;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, 5745u, -30, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, 1000u) == 0);

  /* Multicast and unknown peers are always ready. */
  uint64_t slot0_start = slave.aw_epoch_us - (uint64_t)(slave.aw_base % NW_AWDL_SLOT_AWS) * NW_AWDL_AW_US;
  uint8_t s0 = nw_awdl_proto_slot_at(&slave, slot0_start);
  uint64_t delta_to_s0 = (uint64_t)((16u - s0) % 16u) * (uint64_t)NW_AWDL_SLOT_US;
  uint64_t t_slot0 = slot0_start + delta_to_s0;
  uint64_t t_slot2 = t_slot0 + 2ULL * (uint64_t)NW_AWDL_SLOT_US;
  CHECK(nw_awdl_proto_slot_at(&slave, t_slot0) == 0u);
  CHECK(nw_awdl_proto_slot_at(&slave, t_slot2) == 2u);
  CHECK(nw_awdl_proto_peer_ready_on_chan(&slave, mcast, 5745u, t_slot0));
  CHECK(nw_awdl_proto_peer_ready_on_chan(&slave, unknown, 5745u, t_slot0));
  /* In slot 0 (Mac on ch 4), Mac is NOT ready on ch 149; in slot 2 (Mac on ch 149), ready with >= 8 ms left,
   * and NOT ready 7 ms or 2 ms before slot 2 ends (too close to hop boundary for 3x 1500 B offchan burst). */
  CHECK(!nw_awdl_proto_peer_ready_on_chan(&slave, mac_peer_mac, 5745u, t_slot0 + 10000ULL));
  CHECK(nw_awdl_proto_peer_ready_on_chan(&slave, mac_peer_mac, 5745u, t_slot2 + 10000ULL));
  CHECK(!nw_awdl_proto_peer_ready_on_chan(&slave, mac_peer_mac, 5745u, t_slot2 + NW_AWDL_SLOT_US - 7000ULL));
  CHECK(!nw_awdl_proto_peer_ready_on_chan(&slave, mac_peer_mac, 5745u, t_slot2 + NW_AWDL_SLOT_US - 2000ULL));

  /* Regression (cd88ap / Root Cause #8): in CN, ch 44 is NOT an AWDL social channel (only ch 6
   * and ch 149 are). An Apple Master associated on AP ch 44 advertises ch 44 in its infra slots
   * (either mixed with 149 in slots 2/10, or ch 44 across all 16 slots). Across MULTIPLE frames:
   *  - CN slave MUST drop ch 44 as an infra channel (never adopt CC:44 or waste ROCs on ch 44);
   *  - nw_awdl_proto_master_channel() MUST stay 149 (never corrupted to 44 on the 2nd frame);
   *  - BOTH active and idle schedules MUST overlap Apple CN Macs on slots 2=149, 8=6, 10=149,
   *    with slot 0 non-zero (149). */
  struct nw_awdl_proto cn_slave, ch44_master;
  const uint8_t ch44_mac[6] = {0x02, 0x50, 0x00, 0x00, 0x00, 0x44};
  CHECK(nw_awdl_proto_init(&cn_slave, slave_mac, 2000u) == 0);
  CHECK(nw_awdl_proto_init(&ch44_master, ch44_mac, 2000u) == 0);
  nw_awdl_proto_set_country(&cn_slave, "CN");
  nw_awdl_proto_set_country(&ch44_master, "CN");
  nw_awdl_proto_set_enabled(&cn_slave, true, NW_AWDL_OPER_MODE_AUTO, 2000u);
  nw_awdl_proto_set_enabled(&ch44_master, true, NW_AWDL_OPER_MODE_AUTO, 2000u);
  ch44_master.election.self_metric = 600u;
  ch44_master.election.master_metric = 600u;
  uint16_t mix44[16];
  for (size_t i = 0; i < 16u; ++i) mix44[i] = 5220u;
  mix44[2] = 5745u;
  mix44[4] = 5745u;
  mix44[10] = 5745u;
  mix44[12] = 5745u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&ch44_master, mix44, 16u) == 0);
  for (unsigned rep = 0; rep < 2u; ++rep) {
    uint64_t tus = 2000000ULL + (uint64_t)rep * 100000ULL;
    CHECK(nw_awdl_proto_build_psf(&ch44_master, tus, frame, sizeof(frame), &flen) == 0);
    CHECK(nw_awdl_classify_rx_frame(frame, flen, 5745u, -35, tus, &meta) == NW_MGMT_RX_AWDL_PSF);
    CHECK(nw_awdl_proto_ingest_rx(&cn_slave, &meta, frame, flen, (uint64_t)(tus / 1000ULL)) == 0);
    CHECK(nw_awdl_proto_master_channel(&cn_slave) == 149u);
    CHECK(cn_slave.active_chanseq[0] == 149u && cn_slave.active_chanseq[2] == 149u &&
          cn_slave.active_chanseq[8] == 6u && cn_slave.active_chanseq[10] == 149u);
    CHECK(cn_slave.idle_chanseq[0] == 149u && cn_slave.idle_chanseq[2] == 149u &&
          cn_slave.idle_chanseq[8] == 6u && cn_slave.idle_chanseq[10] == 149u);
    for (size_t i = 0; i < 16u; ++i) {
      CHECK(cn_slave.active_chanseq[i] != 44u);
      CHECK(cn_slave.idle_chanseq[i] != 44u);
    }
  }
  /* Even if a CN Master sends ch 44 in all 16 slots (zero 149/6), fallback keeps 0/2/10=149, 8=6. */
  uint16_t all44[16];
  for (size_t i = 0; i < 16u; ++i) all44[i] = 5220u;
  CHECK(nw_awdl_proto_set_chanseq_mhz(&ch44_master, all44, 16u) == 0);
  CHECK(nw_awdl_proto_build_psf(&ch44_master, 2300000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, 5220u, -35, 2300000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&cn_slave, &meta, frame, flen, 2300u) == 0);
  CHECK(nw_awdl_proto_master_channel(&cn_slave) == 149u);
  CHECK(cn_slave.active_chanseq[0] == 149u && cn_slave.active_chanseq[2] == 149u &&
        cn_slave.active_chanseq[8] == 6u && cn_slave.active_chanseq[10] == 149u);
  CHECK(cn_slave.idle_chanseq[0] == 149u && cn_slave.idle_chanseq[2] == 149u &&
        cn_slave.idle_chanseq[8] == 6u && cn_slave.idle_chanseq[10] == 149u);
}

/* Regression (cd88as):
 *  1. Auxiliary Action frames without TLV 0x04 must not overwrite sync timestamps or create fake drift.
 *  2. Same-master sync_addr switches (another slave echoes master_counter + 1) must go through the
 *     minimum-delay filter instead of blindly adopting late RX timestamps, and switching back to an
 *     earlier peer must not replay its already-processed sync frame.
 *  3. Bogus phy_tx - target_tx > 8192 us (e.g. 70-99 ms on real Apple peers) must clamp delay_us to 0
 *     rather than slamming aw_epoch_us 1 full slot into the past.
 *  4. Single-frame huge negative jumps (diff < -16384 us) require 2 consecutive fresh frames before moving
 *     aw_epoch_us, while genuine small/medium lag (-6 ms) still snaps on 1 frame.
 *  5. Ongoing IPv6 TCP payload (TLS AppData / Rapport PAKE on dynamic ports) and unicast UDP payload
 *     (QUIC short header) must refresh 5 GHz escalation; pure 0-payload TCP ACKs and non-mDNS multicast
 *     UDP must not escalate. */
static void test_cd88as_clock_sync_and_transfer_escalation(void) {
  const uint8_t master_mac[6] = {0x02, 0x70, 0x00, 0x00, 0x00, 0x99};
  const uint8_t peer_b_mac[6] = {0x02, 0x70, 0x00, 0x00, 0x00, 0x55};
  const uint8_t slave_mac[6]  = {0x02, 0x70, 0x00, 0x00, 0x00, 0x01};
  struct nw_awdl_proto master, peer_b, slave;
  CHECK(nw_awdl_proto_init(&master, master_mac, 0u) == 0);
  CHECK(nw_awdl_proto_init(&peer_b, peer_b_mac, 0u) == 0);
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  nw_awdl_proto_set_enabled(&peer_b, true, NW_AWDL_OPER_MODE_AUTO, 0u);
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 333u);

  master.election.self_metric = 500u;
  master.election.master_metric = 500u;
  master.election.master_counter = 100u;
  master.election.self_counter = 100u;
  master.aw_epoch_us = 2000000ULL;
  master.aw_base = 1000u;

  /* Peer B follows the same master with master_counter = 101 (simulating a slave echoing the counter tick). */
  peer_b.election = master.election;
  peer_b.election.dist_to_master = 1u;
  memcpy(peer_b.election.sync_addr, master_mac, 6u);
  peer_b.election.self_metric = 60u;
  peer_b.election.master_counter = 101u;
  peer_b.aw_epoch_us = master.aw_epoch_us;
  peer_b.aw_base = master.aw_base;

  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0u;
  struct nw_awdl_rx_meta meta;

  /* Initial sync to master. */
  uint64_t t = 2000000ULL + 3u * 16384u + 5000u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  int64_t off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* (1) Non-0x04 auxiliary Action frame from sync parent arriving 500 ms later must NOT cause drift or resync. */
  uint32_t rs = slave.stats.resync_count;
  uint32_t held = slave.stats.resync_late_held;
  uint32_t over8 = slave.stats.resync_over_8ms;
  uint64_t epoch_before = slave.aw_epoch_us;
  uint8_t aux_tlv[6] = {NW_AWDL_TLV_SERVICE_RESPONSE, 0x03u, 0x00u, 0x01u, 0x02u, 0x03u};
  struct nw_awdl_action_tx_params aux_p;
  memset(&aux_p, 0, sizeof(aux_p));
  memset(aux_p.da, 0xff, 6u);
  memcpy(aux_p.sa, master_mac, 6u);
  memcpy(aux_p.bssid, nw_awdl_default_bssid, 6u);
  aux_p.version = NW_AWDL_VERSION_1_0;
  aux_p.subtype = NW_AWDL_SUBTYPE_MIF;
  aux_p.phy_tx_time_us = (uint32_t)(t + 500000u);
  aux_p.target_tx_time_us = (uint32_t)(t + 500000u);
  aux_p.tlv_payload = aux_tlv;
  aux_p.tlv_len = sizeof(aux_tlv);
  CHECK(nw_awdl_build_action_frame(&aux_p, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 500300u, &meta) == NW_MGMT_RX_AWDL_MIF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 500300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);
  CHECK(slave.stats.resync_late_held == held);
  CHECK(slave.stats.resync_over_8ms == over8);
  CHECK(slave.aw_epoch_us == epoch_before);

  /* (2) Same-master sync_addr flip to Peer B with a 150 ms late RX stamp must be held by min-delay filter. */
  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&peer_b, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 150000u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 150000u) / 1000u) == 0);
  CHECK(memcmp(slave.election.master_addr, master_mac, 6u) == 0);
  CHECK(memcmp(slave.election.sync_addr, peer_b_mac, 6u) == 0);
  CHECK(slave.stats.resync_count == rs);
  CHECK(slave.stats.resync_late_held == held + 1u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* Switching sync_addr back to master via an election-only update (no 0x04) must NOT replay master's old sync frame. */
  uint32_t held_after_b = slave.stats.resync_late_held;
  uint8_t el2_only[3u + 40u];
  memset(el2_only, 0, sizeof(el2_only));
  el2_only[0] = NW_AWDL_TLV_ELECTION_V2;
  el2_only[1] = 40u;
  memcpy(el2_only + 3u, master_mac, 6u);
  memcpy(el2_only + 9u, master_mac, 6u);
  el2_only[3u + 12u] = 102u; /* master_counter = 102 beats Peer B's 101 */
  el2_only[3u + 20u] = (uint8_t)(500u & 0xffu);
  el2_only[3u + 21u] = (uint8_t)(500u >> 8);
  el2_only[3u + 24u] = (uint8_t)(500u & 0xffu);
  el2_only[3u + 25u] = (uint8_t)(500u >> 8);
  aux_p.tlv_payload = el2_only;
  aux_p.tlv_len = sizeof(el2_only);
  CHECK(nw_awdl_build_action_frame(&aux_p, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 160000u, &meta) == NW_MGMT_RX_AWDL_MIF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 160000u) / 1000u) == 0);
  CHECK(memcmp(slave.election.sync_addr, master_mac, 6u) == 0);
  CHECK(slave.stats.resync_count == rs);
  CHECK(slave.stats.resync_late_held == held_after_b);

  /* (3) Bogus phy_tx - target_tx > 8192 us (70610 us / 99920 us) must clamp delay_us to 0, never shift -1 slot. */
  master.election.master_counter = 102u;
  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  meta.phy_tx_time_us = meta.target_tx_time_us + 70610u;
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  meta.phy_tx_time_us = meta.target_tx_time_us + 99920u;
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);
  CHECK(slave.stats.last_sync_delay_us == 99920u);
  CHECK(slave.stats.max_sync_delay_us >= 99920u);
  CHECK(slave.stats.sync_delay_clamped >= 2u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* (4) Single-frame huge negative jump (diff < -16384 us, here -40 ms) is held on frame 1; an intervening
   *     normal frame resets the gate, while 2 consecutive frames agreeing on a genuine -40 ms jump snap on frame 2. */
  t += 8u * 16384u;
  struct nw_awdl_proto glitch = master;
  glitch.aw_epoch_us -= 40000u; /* 40 ms ahead -> diff ~ -40 ms */
  CHECK(nw_awdl_proto_build_psf(&glitch, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* Intervening prompt normal frame resets lag_win_n. */
  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);

  /* Genuine master jump of 40 ms: frame 1 held, frame 2 snaps cleanly. */
  master.aw_epoch_us -= 40000u;
  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs);

  t += 8u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs + 1u);
  off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* (5) Escalation refresh on ongoing TCP payload (TLS AppData / Rapport PAKE) & unicast UDP payload
   *     (QUIC short header), while 0-payload pure TCP ACK and non-mDNS multicast UDP do NOT escalate. */
  struct nw_awdl_proto esc;
  CHECK(nw_awdl_proto_init(&esc, slave_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&esc, "CN");
  nw_awdl_proto_set_enabled(&esc, true, NW_AWDL_OPER_MODE_AUTO, 1000u);

  /* Pure 0-payload TCP ACK on dynamic Rapport port 54140 -> must NOT escalate. */
  uint8_t pure_ack[14u + 40u + 20u];
  memset(pure_ack, 0, sizeof(pure_ack));
  memcpy(pure_ack + 0u, master_mac, 6u);
  memcpy(pure_ack + 6u, slave_mac, 6u);
  pure_ack[12] = 0x86u; pure_ack[13] = 0xddu;
  pure_ack[14] = 0x60u;
  pure_ack[14u + 5u] = 20u; /* ip6 payload len = 20 B TCP hdr only */
  pure_ack[14u + 6u] = 6u;  /* TCP */
  pure_ack[14u + 40u + 0u] = (uint8_t)(54140u >> 8); pure_ack[14u + 40u + 1u] = (uint8_t)(54140u & 0xffu);
  pure_ack[14u + 40u + 2u] = (uint8_t)(51234u >> 8); pure_ack[14u + 40u + 3u] = (uint8_t)(51234u & 0xffu);
  pure_ack[14u + 40u + 12u] = 0x50u; /* data offset = 5 (20 B) */
  pure_ack[14u + 40u + 13u] = 0x10u; /* ACK only */
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, pure_ack, sizeof(pure_ack), 5000u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 5000u));

  /* Single small (<= 512 B) TLS AppData / QUIC keepalive packet on TX must NOT escalate on its own;
   * a burst of >= 3 small data packets within 250 ms OR a large (> 512 B) frame MUST escalate for 1200 ms. */
  uint8_t tls_app[14u + 40u + 32u + 40u];
  memset(tls_app, 0, sizeof(tls_app));
  memcpy(tls_app + 0u, master_mac, 6u);
  memcpy(tls_app + 6u, slave_mac, 6u);
  tls_app[12] = 0x86u; tls_app[13] = 0xddu;
  tls_app[14] = 0x60u;
  tls_app[14u + 5u] = 72u; /* 32 B TCP hdr + 40 B payload */
  tls_app[14u + 6u] = 6u;  /* TCP */
  tls_app[14u + 40u + 0u] = (uint8_t)(54140u >> 8); tls_app[14u + 40u + 1u] = (uint8_t)(54140u & 0xffu);
  tls_app[14u + 40u + 2u] = (uint8_t)(51234u >> 8); tls_app[14u + 40u + 3u] = (uint8_t)(51234u & 0xffu);
  tls_app[14u + 40u + 12u] = 0x80u; /* data offset = 8 (32 B) */
  tls_app[14u + 40u + 13u] = 0x18u; /* PSH|ACK */
  tls_app[14u + 40u + 32u] = 0x17u; tls_app[14u + 40u + 33u] = 0x03u; tls_app[14u + 40u + 34u] = 0x03u;
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, tls_app, sizeof(tls_app), 5100u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 5100u));
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, tls_app, sizeof(tls_app), 5150u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 5150u));
  CHECK(nw_awdl_proto_note_tx_eth(&esc, tls_app, sizeof(tls_app), 5200u));
  CHECK(nw_awdl_proto_is_escalated(&esc, 6399u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 6401u));

  /* Large (> 512 B) TLS AppData frame escalates immediately for 1200 ms. */
  uint8_t tls_large[14u + 40u + 20u + 600u];
  memset(tls_large, 0, sizeof(tls_large));
  memcpy(tls_large + 0u, master_mac, 6u);
  memcpy(tls_large + 6u, slave_mac, 6u);
  tls_large[12] = 0x86u; tls_large[13] = 0xddu;
  tls_large[14] = 0x60u;
  tls_large[14u + 4u] = (uint8_t)(620u >> 8); tls_large[14u + 5u] = (uint8_t)(620u & 0xffu);
  tls_large[14u + 6u] = 6u;
  tls_large[14u + 40u + 0u] = (uint8_t)(54140u >> 8); tls_large[14u + 40u + 1u] = (uint8_t)(54140u & 0xffu);
  tls_large[14u + 40u + 2u] = (uint8_t)(51234u >> 8); tls_large[14u + 40u + 3u] = (uint8_t)(51234u & 0xffu);
  tls_large[14u + 40u + 12u] = 0x50u;
  tls_large[14u + 40u + 13u] = 0x18u;
  CHECK(nw_awdl_proto_note_tx_eth(&esc, tls_large, sizeof(tls_large), 7000u));
  CHECK(nw_awdl_proto_is_escalated(&esc, 8199u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 8201u));

  /* Single small unicast UDP QUIC short header does NOT escalate alone; 3-pkt burst within 250 ms DOES. */
  uint8_t quic_short[14u + 40u + 8u + 32u];
  memset(quic_short, 0, sizeof(quic_short));
  memcpy(quic_short + 0u, master_mac, 6u);
  memcpy(quic_short + 6u, slave_mac, 6u);
  quic_short[12] = 0x86u; quic_short[13] = 0xddu;
  quic_short[14] = 0x60u;
  quic_short[14u + 5u] = 40u;
  quic_short[14u + 6u] = 17u; /* UDP */
  quic_short[14u + 40u + 0u] = (uint8_t)(54141u >> 8); quic_short[14u + 40u + 1u] = (uint8_t)(54141u & 0xffu);
  quic_short[14u + 40u + 2u] = (uint8_t)(55555u >> 8); quic_short[14u + 40u + 3u] = (uint8_t)(55555u & 0xffu);
  quic_short[14u + 40u + 8u] = 0x43u; /* QUIC 1-RTT short header */
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, quic_short, sizeof(quic_short), 9000u));
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, quic_short, sizeof(quic_short), 9050u));
  CHECK(nw_awdl_proto_note_tx_eth(&esc, quic_short, sizeof(quic_short), 9100u));
  CHECK(nw_awdl_proto_is_escalated(&esc, 10299u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 10301u));

  /* Multicast non-mDNS UDP -> must NOT escalate. */
  uint8_t mcast_udp[14u + 40u + 8u + 16u];
  memset(mcast_udp, 0, sizeof(mcast_udp));
  mcast_udp[0] = 0x33u; mcast_udp[1] = 0x33u; mcast_udp[5] = 0x01u;
  memcpy(mcast_udp + 6u, slave_mac, 6u);
  mcast_udp[12] = 0x86u; mcast_udp[13] = 0xddu;
  mcast_udp[14] = 0x60u;
  mcast_udp[14u + 5u] = 24u;
  mcast_udp[14u + 6u] = 17u;
  mcast_udp[14u + 40u + 2u] = 0x12u; mcast_udp[14u + 40u + 3u] = 0x34u;
  CHECK(!nw_awdl_proto_note_tx_eth(&esc, mcast_udp, sizeof(mcast_udp), 11000u));
  CHECK(!nw_awdl_proto_is_escalated(&esc, 11000u));
}

/* Regression (cd88at):
 *  1. Embedded 0x04 SyncParams ChanSeq MUST update peer->chanseq on subsequent sync frames when
 *     TLV 0x12 is absent (so idle <-> active transitions are tracked), while explicit 0x12 in the
 *     same frame still takes precedence.
 *  2. Same-master clock sync outlier |diff| > 500 ms (e.g. 289.2 s cross-tree glitch) MUST be
 *     rejected cleanly without polluting resync_max_abs_us, resync_over_8ms, ahead_win, or lag_win. */
static void test_cd88at_chanseq_update_and_sync_outlier(void) {
  const uint8_t master_mac[6] = {0x02, 0x80, 0x00, 0x00, 0x00, 0x99};
  const uint8_t slave_mac[6]  = {0x02, 0x80, 0x00, 0x00, 0x00, 0x01};
  struct nw_awdl_proto master, slave;
  CHECK(nw_awdl_proto_init(&master, master_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&master, "CN");
  nw_awdl_proto_set_country(&slave, "CN");
  nw_awdl_proto_set_enabled(&master, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  master.election.self_metric = 500u;
  master.election.master_metric = 500u;

  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0u;
  struct nw_awdl_rx_meta meta;

  /* Frame 1: master sends idle chanseq [0:149, 2:149, 8:6, 10:149] with both 0x04 and 0x12. */
  uint64_t t = 2000000ULL;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.peers[0].has_chanseq);
  CHECK(slave.peers[0].chanseq[1] == 0u && slave.peers[0].chanseq[3] == 0u);

  /* Frame 2: master escalates to active chanseq [0..3:149, 8:6, 9..11:149] and sends ONLY 0x04 (no 0x12). */
  master.escalate_until_ms = 5000u;
  master.omit_mask = NW_AWDL_OMIT_CHANSEQ;
  t += 4u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.peers[0].chanseq[1] == 149u && slave.peers[0].chanseq[3] == 149u);

  /* Frame 3: master returns to idle chanseq (0x04 only) -> peer->chanseq updates back to idle! */
  master.escalate_until_ms = 0u;
  t += 4u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&master, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.peers[0].chanseq[1] == 0u && slave.peers[0].chanseq[3] == 0u);

  /* Same-master >500 ms outlier (+289.2 s and -289.2 s): MUST be rejected cleanly! */
  master.omit_mask = 0u;
  slave.stats.resync_max_abs_us = 0u;
  uint32_t rs0 = slave.stats.resync_count;
  uint32_t o8_0 = slave.stats.resync_over_8ms;
  uint32_t sup0 = slave.stats.resync_suppressed;
  struct nw_awdl_proto bogus = master;
  bogus.aw_base = (uint16_t)(master.aw_base + 17650u); /* ~289.2 s AW jump */
  t += 4u * 16384u;
  CHECK(nw_awdl_proto_build_psf(&bogus, t, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_149_MHZ, -40, t + 300u, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, frame, flen, (t + 300u) / 1000u) == 0);
  CHECK(slave.stats.resync_count == rs0);
  CHECK(slave.stats.resync_over_8ms == o8_0);
  CHECK(slave.stats.resync_max_abs_us == 0u);
  CHECK(slave.stats.resync_suppressed == sup0 + 1u);
  CHECK(slave.ahead_win_n == 0u && slave.lag_win_n == 0u);
  int64_t off = clock_pos_us(&slave, t) - clock_pos_us(&master, t);
  CHECK(off > -2048 && off < 2048);

  /* Inbound RX escalation (nw_awdl_proto_note_rx_eth): small keepalives NEVER escalate
   * (even 5 consecutive packets), while SYN / port 8770 / large (> 512 B) RX frames DO. */
  struct nw_awdl_proto rx_esc;
  CHECK(nw_awdl_proto_init(&rx_esc, slave_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&rx_esc, "CN");
  nw_awdl_proto_set_enabled(&rx_esc, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  uint8_t small_rx[14u + 40u + 20u + 32u];
  memset(small_rx, 0, sizeof(small_rx));
  memcpy(small_rx, slave_mac, 6u);
  memcpy(small_rx + 6u, master_mac, 6u);
  small_rx[12] = 0x86u; small_rx[13] = 0xddu;
  small_rx[14] = 0x60u;
  small_rx[14u + 5u] = 52u;
  small_rx[14u + 6u] = 6u;
  small_rx[14u + 40u + 0u] = 0xd0u; small_rx[14u + 40u + 1u] = 0x01u;
  small_rx[14u + 40u + 2u] = 0xd0u; small_rx[14u + 40u + 3u] = 0x02u;
  small_rx[14u + 40u + 12u] = 0x50u;
  small_rx[14u + 40u + 13u] = 0x18u;
  for (unsigned k = 0; k < 5u; k++) {
    CHECK(!nw_awdl_proto_note_rx_eth(&rx_esc, small_rx, sizeof(small_rx), 2000u + k * 20u));
  }
  CHECK(!nw_awdl_proto_is_escalated(&rx_esc, 2100u));
  uint8_t big_rx[14u + 40u + 20u + 600u];
  memset(big_rx, 0, sizeof(big_rx));
  memcpy(big_rx, slave_mac, 6u);
  memcpy(big_rx + 6u, master_mac, 6u);
  big_rx[12] = 0x86u; big_rx[13] = 0xddu;
  big_rx[14] = 0x60u;
  big_rx[14u + 4u] = (uint8_t)(620u >> 8); big_rx[14u + 5u] = (uint8_t)(620u & 0xffu);
  big_rx[14u + 6u] = 6u;
  big_rx[14u + 40u + 12u] = 0x50u;
  big_rx[14u + 40u + 13u] = 0x18u;
  CHECK(nw_awdl_proto_note_rx_eth(&rx_esc, big_rx, sizeof(big_rx), 3000u));
  CHECK(nw_awdl_proto_is_escalated(&rx_esc, 4199u));
  CHECK(!nw_awdl_proto_is_escalated(&rx_esc, 4201u));

  /* Slot remaining time helper (unclamped 0..66 ms). */
  uint64_t s_start = rx_esc.aw_epoch_us;
  CHECK(nw_awdl_proto_slot_remaining_ms(&rx_esc, s_start) == 66u);
  CHECK(nw_awdl_proto_slot_remaining_ms(&rx_esc, s_start + 16384ULL) == 49u);
  CHECK(nw_awdl_proto_slot_remaining_ms(&rx_esc, s_start + 55536ULL) == 10u);
  CHECK(nw_awdl_proto_slot_remaining_ms(&rx_esc, s_start + 65535ULL) == 0u);
}

static void test_native_wifi_full_mtu_fcs_and_htc(void) {
  const uint8_t self_mac[6] = {0x22, 0xe9, 0xd5, 0x00, 0x05, 0x66};
  const uint8_t peer_mac[6] = {0x02, 0x25, 0x36, 0x58, 0x57, 0xf7};

  /* Case 1: NATIVE_WIFI 满 1500 B MTU IPv6 报文末尾带 4 B 硬件 FCS (共 1544 B)，
   * 必须依据 ip6_plen 精确裁去 4 B FCS 后输出 1514 B 以太网帧。 */
  uint8_t eth_in[NW_AWDL_MAX_ETH_FRAME];
  memset(eth_in, 0, sizeof(eth_in));
  memcpy(eth_in + 0, self_mac, 6u);
  memcpy(eth_in + 6, peer_mac, 6u);
  eth_in[12] = 0x86u;
  eth_in[13] = 0xddu;
  eth_in[14] = 0x60u;
  uint16_t ip6_plen = NW_AWDL_MAX_MTU - 40u; /* 1460 */
  eth_in[18] = (uint8_t)(ip6_plen >> 8);
  eth_in[19] = (uint8_t)(ip6_plen & 0xffu);
  eth_in[20] = 6u; /* TCP */
  for (size_t i = 54u; i < sizeof(eth_in); i++) eth_in[i] = (uint8_t)(i ^ 0x5au);

  struct nw_awdl_proto peer;
  CHECK(nw_awdl_proto_init(&peer, peer_mac, 100u) == 0);
  uint8_t dot11_with_fcs[NW_AWDL_MAX_DOT11_DATA_FRAME + 4u];
  size_t dlen = 0;
  CHECK(nw_awdl_data_encap(&peer, eth_in, sizeof(eth_in), dot11_with_fcs, sizeof(dot11_with_fcs) - 4u, &dlen) == 0);
  dot11_with_fcs[dlen + 0u] = 0xdeu;
  dot11_with_fcs[dlen + 1u] = 0xadu;
  dot11_with_fcs[dlen + 2u] = 0xbeu;
  dot11_with_fcs[dlen + 3u] = 0xefu;

  uint8_t eth_out[NW_AWDL_MAX_ETH_FRAME];
  size_t elen = 0;
  CHECK(nw_awdl_data_decap(dot11_with_fcs, dlen + 4u, eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == sizeof(eth_in));
  CHECK(memcmp(eth_out, eth_in, sizeof(eth_in)) == 0);

  /* Case 2: RAW QoS + HTC (fc=0x8088, +6 B 头拓展) 携带满 MTU IPv6。 */
  uint8_t htc_frame[24u + 2u + 4u + NW_AWDL_LLC_LEN + NW_AWDL_DATA_SUBHDR_LEN + NW_AWDL_MAX_MTU];
  memcpy(htc_frame, dot11_with_fcs, 24u);
  htc_frame[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
  htc_frame[1] = (uint8_t)((NW_IEEE80211_FCTL_ORDER >> 8) & 0xffu);
  memset(htc_frame + 24u, 0, 6u); /* QoS (2) + HTC (4) */
  memcpy(htc_frame + 30u, dot11_with_fcs + 24u, dlen - 24u);
  elen = 0;
  CHECK(nw_awdl_data_decap(htc_frame, 30u + (dlen - 24u), eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == sizeof(eth_in));
  CHECK(memcmp(eth_out, eth_in, sizeof(eth_in)) == 0);

  /* Case 3: WCN7850 monitor buffer 带 4 B FCS + 5 B ATH12K_MON_RX_DOT11_OFFSET (= 9 B) 及 16 B 对齐填充，
   * 覆盖 1496 B / 1497 B / 1500 B IPv6（即实测 len=1547/1548 fc=0088/0888）均必须精确裁尾且不丢包。 */
  static const uint16_t ip6_sizes[3] = {1496u, 1497u, 1500u};
  static const size_t trail_sizes[2] = {9u, 16u};
  for (size_t si = 0; si < 3u; si++) {
    size_t ip_len = ip6_sizes[si];
    size_t eth_sz = 14u + ip_len;
    eth_in[18] = (uint8_t)((ip_len - 40u) >> 8);
    eth_in[19] = (uint8_t)((ip_len - 40u) & 0xffu);
    CHECK(nw_awdl_proto_init(&peer, peer_mac, 100u) == 0);
    for (size_t ti = 0; ti < 2u; ti++) {
      size_t trail = trail_sizes[ti];
      uint8_t buf[24u + 2u + NW_AWDL_LLC_LEN + NW_AWDL_DATA_SUBHDR_LEN + NW_AWDL_MAX_MTU + 32u];
      size_t qlen = 0;
      CHECK(nw_awdl_data_encap(&peer, eth_in, eth_sz, dot11_with_fcs, sizeof(dot11_with_fcs), &qlen) == 0);
      memcpy(buf, dot11_with_fcs, 24u);
      buf[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
      buf[1] = 0x00u;
      buf[24] = 0x00u; buf[25] = 0x00u; /* QoS Control */
      memcpy(buf + 26u, dot11_with_fcs + 24u, qlen - 24u);
      size_t total_len = 26u + (qlen - 24u) + trail;
      memset(buf + 26u + (qlen - 24u), 0xa5, trail);
      elen = 0;
      CHECK(nw_awdl_data_decap(buf, total_len, eth_out, sizeof(eth_out), &elen) == 0);
      CHECK(elen == eth_sz);
      CHECK(memcmp(eth_out, eth_in, eth_sz) == 0);
    }
  }

  /* Case 4: 原厂 macOS/iOS 发送 1485..1500 B IPv6 时外包 8 B RFC 1042/802.1H 长度头
   * (PID 0x05dd..0x05ec < 0x0600) -> 实测 len=1535..1550 (及 +4 B FCS = 1554)，
   * 以及内层含 14 B DA+SA+Len 的 802.3 包裹变体。 */
  static const uint16_t dbl_ip6_sizes[2] = {1485u, 1500u};
  static const uint8_t dbl_oui5[2] = {0x00u, 0xf8u};
  for (size_t di = 0; di < 2u; di++) {
    size_t ip_len = dbl_ip6_sizes[di];
    size_t eth_sz = 14u + ip_len;
    eth_in[18] = (uint8_t)((ip_len - 40u) >> 8);
    eth_in[19] = (uint8_t)((ip_len - 40u) & 0xffu);
    CHECK(nw_awdl_proto_init(&peer, peer_mac, 100u) == 0);
    size_t qlen = 0;
    CHECK(nw_awdl_data_encap(&peer, eth_in, eth_sz, dot11_with_fcs, sizeof(dot11_with_fcs), &qlen) == 0);
    uint16_t inner_len = (uint16_t)(qlen - 24u); /* 16 + ip_len (1501 / 1516) */
    CHECK(inner_len > 1500u && inner_len < 0x0600u);

    for (size_t fi = 0; fi < 2u; fi++) {
      size_t fcs_trail = fi == 0u ? 0u : 4u;
      uint8_t dbl[26u + 8u + 8u + 8u + NW_AWDL_MAX_MTU + 8u];
      memcpy(dbl, dot11_with_fcs, 24u);
      dbl[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
      dbl[1] = 0x00u;
      dbl[24] = 0x00u; dbl[25] = 0x00u;
      dbl[26] = 0xaa; dbl[27] = 0xaa; dbl[28] = 0x03;
      dbl[29] = 0x00; dbl[30] = 0x00; dbl[31] = dbl_oui5[di];
      dbl[32] = (uint8_t)(inner_len >> 8);
      dbl[33] = (uint8_t)(inner_len & 0xffu);
      memcpy(dbl + 34u, dot11_with_fcs + 24u, inner_len);
      memset(dbl + 34u + inner_len, 0xcc, fcs_trail);
      size_t total_len = 34u + inner_len + fcs_trail;
      if (ip_len == 1500u && fcs_trail == 0u) CHECK(total_len == 1550u);
      elen = 0;
      CHECK(nw_awdl_data_decap(dbl, total_len, eth_out, sizeof(eth_out), &elen) == 0);
      CHECK(elen == eth_sz);
      CHECK(memcmp(eth_out, eth_in, eth_sz) == 0);
    }

    /* 内层带 14 B DA+SA+Len 包裹的变体。 */
    uint8_t full8023[26u + 8u + 14u + 8u + 8u + NW_AWDL_MAX_MTU];
    uint16_t full_inner = (uint16_t)(14u + inner_len);
    CHECK(full_inner < 0x0600u);
    memcpy(full8023, dot11_with_fcs, 24u);
    full8023[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
    full8023[1] = 0x00u;
    full8023[24] = 0x00u; full8023[25] = 0x00u;
    full8023[26] = 0xaa; full8023[27] = 0xaa; full8023[28] = 0x03;
    full8023[29] = 0x00; full8023[30] = 0x00; full8023[31] = 0x00;
    full8023[32] = (uint8_t)(full_inner >> 8);
    full8023[33] = (uint8_t)(full_inner & 0xffu);
    memcpy(full8023 + 34u, self_mac, 6u);
    memcpy(full8023 + 40u, peer_mac, 6u);
    full8023[46] = (uint8_t)(inner_len >> 8);
    full8023[47] = (uint8_t)(inner_len & 0xffu);
    memcpy(full8023 + 48u, dot11_with_fcs + 24u, inner_len);
    elen = 0;
    CHECK(nw_awdl_data_decap(full8023, 48u + inner_len, eth_out, sizeof(eth_out), &elen) == 0);
    CHECK(elen == eth_sz);
    CHECK(memcmp(eth_out, eth_in, eth_sz) == 0);
  }
}

static void test_turbo_chanseq_follow_and_multi_slot_dwell(void) {
  struct nw_awdl_proto p;
  const uint8_t self_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
  const uint8_t peer_mac[6] = {0x02, 0xee, 0xff, 0x11, 0x22, 0x02};
  CHECK(nw_awdl_proto_init(&p, self_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&p, "CN");
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);

  /* 1. 4 槽空闲序列传给 set_chanseq_mhz() 后：idle 保持 4 槽，active 展开满 15 个 5 GHz 槽 + slot 8=6。 */
  uint16_t sparse4[16] = {5745u, 0, 5745u, 0, 0, 0, 0, 0, 2437u, 0, 5745u, 0, 0, 0, 0, 0};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, sparse4, 16u) == 0);
  CHECK(p.idle_chanseq[1] == 0u && p.idle_chanseq[8] == 6u && p.idle_chanseq[15] == 0u);
  for (size_t i = 0u; i < NW_AWDL_CHANSEQ_LEN; ++i) {
    CHECK(p.active_chanseq[i] == (i == 8u ? 6u : 149u));
  }

  /* 无升级时 idle 多槽连续：slot 0 孤立 (idle[1]==0) -> 仅 1 槽剩余时长 <= 66 ms。 */
  CHECK(nw_awdl_proto_multi_slot_dwell_ms(&p, 1000u, 8u) <= 66u);

  /* 2. 注入在 ch 157 (5785 MHz) 关联路由器的原厂 Apple CN 对端并进入单播升级态：
   *    - 社交锚点槽 0/2/10 保持 149，slot 8 保持 6；
   *    - 其余 12 个数据扩展槽动态跟随 ch 157 (5785 MHz)，且连续多槽合并返回 ~328 ms (5 槽 3..7)。 */
  struct nw_awdl_proto apple;
  CHECK(nw_awdl_proto_init(&apple, peer_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&apple, "CN");
  nw_awdl_proto_set_enabled(&apple, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  uint16_t apple_seq[16];
  for (size_t i = 0u; i < 16u; ++i) {
    if (i == 0u || i == 2u || i == 10u) apple_seq[i] = 5745u;
    else if (i == 8u) apple_seq[i] = 2437u;
    else apple_seq[i] = 5785u;
  }
  CHECK(nw_awdl_proto_set_chanseq_mhz(&apple, apple_seq, 16u) == 0);
  uint8_t psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  CHECK(nw_awdl_proto_build_psf(&apple, 1000000ULL, psf, sizeof(psf), &psf_len) == 0);
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(psf, psf_len, 5745u, -35, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&p, &meta, psf, psf_len, 1000u) == 0);

  uint8_t syn[74] = {};
  memcpy(syn, peer_mac, 6u);
  memcpy(syn + 6u, self_mac, 6u);
  syn[12] = 0x86; syn[13] = 0xdd; syn[14] = 0x60; syn[20] = 6u; syn[67] = 0x02u;
  CHECK(nw_awdl_proto_note_tx_eth(&p, syn, sizeof(syn), 1005u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 1010u) == 5745u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 1010u) == 5745u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 1010u) == 2437u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 10u, 1010u) == 5745u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 3u, 1010u) == 5785u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 7u, 1010u) == 5785u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 11u, 1010u) == 5785u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 15u, 1010u) == 5785u);
  /* 静态 active_chanseq 本身不被篡改。 */
  CHECK(p.active_chanseq[3] == 149u);

  /* 从 slot 3 开始，slots 3..7 连续 5 个槽在 5785 MHz -> multi_slot_dwell >= 300 ms。 */
  uint64_t aw_s3 = (uint64_t)p.aw_base * NW_AWDL_AW_US + 3ULL * NW_AWDL_SLOT_US;
  uint64_t t_s3_ms = (p.aw_epoch_us + 3ULL * NW_AWDL_SLOT_US + 500ULL) / 1000ULL;
  (void)aw_s3;
  uint32_t md = nw_awdl_proto_multi_slot_dwell_ms(&p, t_s3_ms, 8u);
  CHECK(md >= 300u && md <= 340u);

  /* 广播的 PSF TLV 0x12 同样携带动态 157 数据槽。 */
  CHECK(nw_awdl_proto_build_psf(&p, (t_s3_ms) * 1000ULL, psf, sizeof(psf), &psf_len) == 0);
  const uint8_t *cv = NULL;
  uint16_t cvl = 0u;
  CHECK(find_tlv(psf, psf_len, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
  CHECK(cv[6u + 0u * 2u] == 149u && cv[6u + 3u * 2u] == 157u && cv[6u + 8u * 2u] == 6u);

  /* 升级过期后回到 idle_chanseq。 */
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 3u, 1005u + NW_AWDL_ESCALATION_HOLD_MS + 10u) == 0u);
}

static void test_vht80_tlvs_opclass128_and_qos_encap(void) {
  const uint8_t self_mac[6] = {0x02u, 0xaau, 0xbbu, 0xccu, 0x01u, 0x01u};
  const uint8_t peer_mac[6] = {0x02u, 0xaau, 0xbbu, 0xccu, 0x02u, 0x02u};
  struct nw_awdl_proto p, rx;
  CHECK(nw_awdl_proto_init(&p, self_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&rx, peer_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&p, "CN");
  nw_awdl_proto_set_country(&rx, "CN");
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&rx, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_vht80(&p, true, true);

  uint8_t psf[NW_AWDL_MAX_FRAME_LEN];
  size_t psf_len = 0u;
  CHECK(nw_awdl_proto_build_psf(&p, 1000000ULL, psf, sizeof(psf), &psf_len) == 0);

  /* 验证 Opclass 128（5 GHz 槽）与 Opclass 81（ch 6 槽）。 */
  const uint8_t *cv = NULL;
  uint16_t cvl = 0u;
  CHECK(find_tlv(psf, psf_len, NW_AWDL_TLV_CHANSEQ, &cv, &cvl) && cvl >= 38u);
  CHECK(cv[6u + 0u * 2u] == 149u && cv[6u + 0u * 2u + 1u] == NW_AWDL_OPCLASS_5G_80MHZ);
  CHECK(cv[6u + 8u * 2u] == 6u && cv[6u + 8u * 2u + 1u] == 81u);

  /* 验证 2SS HT TLV 0x07 与 14 B VHT TLV 0x11。 */
  const uint8_t *ht = NULL;
  uint16_t htl = 0u;
  CHECK(find_tlv(psf, psf_len, NW_AWDL_TLV_ENH_DATA_RATE_CAPS, &ht, &htl) && htl == 20u);
  CHECK(ht[5] == 0xffu && ht[6] == 0xffu);
  const uint8_t *vht = NULL;
  uint16_t vhtl = 0u;
  CHECK(find_tlv(psf, psf_len, NW_AWDL_TLV_IEEE80211_CNTNR, &vht, &vhtl) && vhtl == 14u);
  CHECK(vht[0] == 0xbfu && vht[1] == 0x0cu);

  /* 对端 ingest 后能解析出 VHT80 + 2SS 能力。 */
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(psf, psf_len, 5745u, -35, 1000000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&rx, &meta, psf, psf_len, 1000u) == 0);
  CHECK(rx.peer_count == 1u);
  CHECK(rx.peers[0].has_ht_caps && rx.peers[0].has_vht_caps);
  CHECK(rx.peers[0].max_nss == 2u && rx.peers[0].chan_width_mhz == 80u);

  /* 满 1500 MTU QoS Data 往返加解封装校验。 */
  uint8_t eth_tx[14u + 1500u], dot11[NW_AWDL_MAX_DOT11_DATA_FRAME], eth_rx[14u + 1500u];
  memcpy(eth_tx + 0u, peer_mac, 6u);
  memcpy(eth_tx + 6u, self_mac, 6u);
  eth_tx[12] = 0x86u; eth_tx[13] = 0xddu;
  for (size_t i = 0u; i < 1500u; ++i) eth_tx[14u + i] = (uint8_t)(i & 0xffu);
  eth_tx[14u] = 0x60u;
  eth_tx[14u + 4u] = (uint8_t)((1500u - 40u) >> 8);
  eth_tx[14u + 5u] = (uint8_t)((1500u - 40u) & 0xffu);

  size_t dlen = 0u, rlen = 0u;
  CHECK(nw_awdl_data_encap_qos(&p, eth_tx, sizeof(eth_tx), 0u, dot11, sizeof(dot11), &dlen) == 0);
  CHECK((dot11[0] & 0x88u) == 0x88u); /* QoS Data */
  CHECK(nw_awdl_data_decap(dot11, dlen, eth_rx, sizeof(eth_rx), &rlen) == 0);
  CHECK(rlen == sizeof(eth_tx) && memcmp(eth_tx, eth_rx, sizeof(eth_tx)) == 0);

  /* 回归校验：VHT80 硬件数据面激活期间，slot 8 必须锁驻 5 GHz 主社交信道，不可跳去 2.4 GHz ch6。 */
  p.escalate_until_ms = 20000u;
  p.xfer_lock_until_ms = 20000u;
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 1000u) == 5745u);
  /* 关闭 suppress_ch6_in_xfer 后恢复 ch6 社交槽。 */
  nw_awdl_proto_set_vht80(&p, false, false);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 1000u) == 2437u);

  /* 5.07b：未升级（空闲）态。默认仍通告稀疏 idle 序列（slot 8 = ch6，空槽 = 0）。 */
  p.escalate_until_ms = 0u;
  p.xfer_lock_until_ms = 0u;
  for (size_t i = 0u; i < NW_AWDL_MAX_PEERS; ++i) p.peers[i].escalate_until_ms = 0u;
  nw_awdl_proto_set_vht80(&p, true, true);
  CHECK(!nw_awdl_proto_is_escalated(&p, 1000u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 1000u) == nw_awdl_chan_to_freq(p.idle_chanseq[8]));
  /* HWDP 锁驻 5 GHz：空闲态 16 槽全部如实通告 5 GHz 主社交信道。 */
  p.hwdp_5g_lock = true;
  for (uint8_t s8 = 0u; s8 < NW_AWDL_CHANSEQ_LEN; ++s8) CHECK(nw_awdl_proto_slot_freq_mhz(&p, s8, 1000u) == 5745u);
  /* 锁有效但 VHT80/suppress 关闭（非 HWDP）时不生效。 */
  nw_awdl_proto_set_vht80(&p, false, false);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 1000u) == nw_awdl_chan_to_freq(p.idle_chanseq[8]));
  p.hwdp_5g_lock = false;
}

int main(void) {
  test_channel_and_eui64_helpers();
  test_election_tie_breakers_and_rssi_gate();
  test_schedule_escalation_and_ch6_coex();
  test_data_encap_and_rfc1042_decap();
  test_mif_and_peer_table_cap();
  test_26c5035r_tlvs_service_params_and_coexistence();
  test_aw_clock_follows_parent();
  test_adopted_chanseq_slot0_never_empty();
  test_custom_chanseq_slot0_never_empty();
  test_service_tlvs_carry_the_arpa_host();
  test_ht_caps_tlv();
  test_slot_alignment_diagnostics();
  test_clock_min_delay_filter();
  test_mif_arpa_tlv();
  test_peer_ready_on_chan_and_slot8_fallback();
  test_cd88as_clock_sync_and_transfer_escalation();
  test_cd88at_chanseq_update_and_sync_outlier();
  test_native_wifi_full_mtu_fcs_and_htc();
  test_turbo_chanseq_follow_and_multi_slot_dwell();
  test_vht80_tlvs_opclass128_and_qos_encap();
  printf("PASS: awdl_proto_test (%d checks)\n", g_checks);
  return 0;
}
