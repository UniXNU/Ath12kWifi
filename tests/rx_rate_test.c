/* Included after the extracted production rate parser and upstream helpers. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static unsigned warnings;
void __ath12k_warn(struct device *device, const char *format, ...) { (void)device; (void)format; warnings++; }
int main(void) {
  struct ath12k_base *base = calloc(1, sizeof(*base));
  struct ath12k_dp *dp = calloc(1, sizeof(*dp));
  struct ath12k_pdev_dp *pdev = calloc(1, sizeof(*pdev));
  assert(base && dp && pdev); dp->ab = base; pdev->dp = dp;
  struct ieee80211_rx_status status;
  struct hal_rx_desc_data info = { .rx_status = &status, .pkt_type = RX_MSDU_START_PKT_TYPE_11AC,
                                  .bw = ATH12K_BW_80, .nss = 2, .sgi = 1 };
  for (unsigned mcs = 0; mcs <= 11; mcs++) {
    memset(&status, 0, sizeof(status)); info.rate_mcs = mcs; warnings = 0;
    ath12k_dp_rx_h_rate(pdev, &info);
    assert(status.encoding == RX_ENC_VHT && status.rate_idx == mcs && status.nss == 2);
    assert(status.bw == RATE_INFO_BW_80 && (status.enc_flags & RX_ENC_FLAG_SHORT_GI) && !warnings);
    if (mcs >= 10) {
      memset(&status, 0, sizeof(status)); warnings = 0;
      ath12k_dp_rx_h_rate_before(pdev, &info);
      assert(status.nss == 0 && warnings == 1);
    }
  }
  memset(&status, 0, sizeof(status)); info.rate_mcs = 12; warnings = 0;
  ath12k_dp_rx_h_rate(pdev, &info);
  assert(warnings == 1 && status.encoding == RX_ENC_VHT && status.rate_idx == 11 && status.nss == 2);

  /* Vendor HE 4096-QAM MCS 12/13: original ath12k leaves encoding=RX_ENC_LEGACY
   * with rate_idx=12/13 so mac80211/rx.c:5563 drops 100% of frames. Clamping to
   * ATH12K_HE_MCS_MAX (11) with RX_ENC_HE retains NSS, GI and BW without warning. */
  info = (struct hal_rx_desc_data){ .rx_status = &status, .pkt_type = RX_MSDU_START_PKT_TYPE_11AX,
                                    .bw = ATH12K_BW_160, .nss = 2, .sgi = 1 };
  for (unsigned mcs = 0; mcs <= 13; mcs++) {
    memset(&status, 0, sizeof(status)); info.rate_mcs = mcs; warnings = 0;
    ath12k_dp_rx_h_rate(pdev, &info);
    assert(status.encoding == RX_ENC_HE && status.rate_idx == (mcs > 11 ? 11 : mcs));
    assert(status.nss == 2 && status.bw == RATE_INFO_BW_160 && !warnings);
    if (mcs >= 12) {
      memset(&status, 0, sizeof(status)); warnings = 0;
      ath12k_dp_rx_h_rate_before(pdev, &info);
      assert(status.encoding == RX_ENC_LEGACY && status.rate_idx == mcs && warnings == 1);
    }
  }
  memset(&status, 0, sizeof(status)); info.rate_mcs = 14; info.nss = 0; warnings = 0;
  ath12k_dp_rx_h_rate(pdev, &info);
  assert(warnings == 1 && status.encoding == RX_ENC_HE && status.rate_idx == 11 && status.nss == 1);

  /* EHT out-of-range MCS and HT out-of-range MCS clamp instead of leaving invalid metadata. */
  info = (struct hal_rx_desc_data){ .rx_status = &status, .pkt_type = RX_MSDU_START_PKT_TYPE_11BE,
                                    .bw = ATH12K_BW_160, .nss = 2, .sgi = 1, .rate_mcs = 16 };
  memset(&status, 0, sizeof(status)); warnings = 0;
  ath12k_dp_rx_h_rate(pdev, &info);
  assert(warnings == 1 && status.encoding == RX_ENC_EHT && status.rate_idx == 15 && status.nss == 2);

  info = (struct hal_rx_desc_data){ .rx_status = &status, .pkt_type = RX_MSDU_START_PKT_TYPE_11N,
                                    .bw = ATH12K_BW_40, .nss = 2, .sgi = 1, .rate_mcs = 8 };
  memset(&status, 0, sizeof(status)); warnings = 0;
  ath12k_dp_rx_h_rate(pdev, &info);
  assert(warnings == 1 && status.encoding == RX_ENC_HT && status.rate_idx == 15 && status.bw == RATE_INFO_BW_40);

  free(pdev); free(dp); free(base);
  puts("PASS: VHT 0-11, HE 0-13 (4096-QAM clamp), and out-of-range HT/VHT/HE/EHT clamp retain valid encoding/NSS/BW without mac80211 drop");
}
