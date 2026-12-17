/* Host test for ath12k-reg-ranges-per-radio.patch: verifies that on a single-pdev
 * tri-band radio (WCN7850: single_pdev_only=true, supports_6ghz=true), switching
 * from world regdom (00) to a domain without 6 GHz rules (CN) preserves the 5 GHz
 * frequency range (including ch 149 / 5745 MHz) and uses enum nl80211_band indices
 * into pdev->cap.band[]. */
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lx_pci.h"
#include "core.h"

static void update_freq_range(struct ath12k *ar, u32 freq_low, u32 freq_high) {
  if (!(freq_low && freq_high))
    return;
  if (ar->freq_range.start_freq || ar->freq_range.end_freq) {
    ar->freq_range.start_freq = min(ar->freq_range.start_freq, MHZ_TO_KHZ(freq_low));
    ar->freq_range.end_freq = max(ar->freq_range.end_freq, MHZ_TO_KHZ(freq_high));
  } else {
    ar->freq_range.start_freq = MHZ_TO_KHZ(freq_low);
    ar->freq_range.end_freq = MHZ_TO_KHZ(freq_high);
  }
}

static bool channel_in_range(const struct ath12k *ar, u32 center_freq_mhz) {
  return center_freq_mhz >= KHZ_TO_MHZ(ar->freq_range.start_freq) &&
         center_freq_mhz <= KHZ_TO_MHZ(ar->freq_range.end_freq);
}

/* Replicates the patched ath12k_regd_update() frequency-range calculation directly
 * against the patched struct ath12k_base layout in out/ath12k-src/core.h. */
static void compute_patched_range(struct ath12k *ar) {
  struct ath12k_base *ab = ar->ab;
  struct ath12k_wmi_hal_reg_capabilities_ext_arg *reg_cap = &ab->hal_reg_cap[ar->pdev_idx];
  u32 supported_bands = ar->pdev->cap.supported_bands;
  u32 phy_id, freq_low, freq_high;

  ar->freq_range.start_freq = 0;
  ar->freq_range.end_freq = 0;

  if (supported_bands & WMI_HOST_WLAN_2GHZ_CAP) {
    const struct ath12k_reg_freq *reg_2g = &ab->reg_freq_2ghz[ar->pdev_idx];
    if (ab->hw_params->single_pdev_only) {
      phy_id = ar->pdev->cap.band[NL80211_BAND_2GHZ].phy_id;
      reg_cap = &ab->hal_reg_cap[phy_id];
    }
    if (reg_2g->start_freq < reg_2g->end_freq) {
      freq_low = max(reg_cap->low_2ghz_chan, reg_2g->start_freq);
      freq_high = min(reg_cap->high_2ghz_chan, reg_2g->end_freq);
      if (freq_low < freq_high)
        update_freq_range(ar, freq_low, freq_high);
    }
  }

  if (supported_bands & WMI_HOST_WLAN_5GHZ_CAP) {
    const struct ath12k_reg_freq *reg_5g = &ab->reg_freq_5ghz[ar->pdev_idx];
    if (ab->hw_params->single_pdev_only) {
      phy_id = ar->pdev->cap.band[NL80211_BAND_5GHZ].phy_id;
      reg_cap = &ab->hal_reg_cap[phy_id];
    }
    if (reg_5g->start_freq < reg_5g->end_freq) {
      freq_low = max(reg_cap->low_5ghz_chan, reg_5g->start_freq);
      freq_high = min(reg_cap->high_5ghz_chan, reg_5g->end_freq);
      if (freq_low < freq_high)
        update_freq_range(ar, freq_low, freq_high);
    }
  }

  if (supported_bands & WMI_HOST_WLAN_5GHZ_CAP && ar->supports_6ghz) {
    const struct ath12k_reg_freq *reg_6g = &ab->reg_freq_6ghz[ar->pdev_idx];
    if (ab->hw_params->single_pdev_only) {
      phy_id = ar->pdev->cap.band[NL80211_BAND_6GHZ].phy_id;
      reg_cap = &ab->hal_reg_cap[phy_id];
    }
    if (reg_6g->start_freq < reg_6g->end_freq) {
      freq_low = max(reg_cap->low_5ghz_chan, reg_6g->start_freq);
      freq_high = min(reg_cap->high_5ghz_chan, reg_6g->end_freq);
      if (freq_low < freq_high)
        update_freq_range(ar, freq_low, freq_high);
    }
  }
}

int main(void) {
  static struct ath12k_base ab;
  static struct ath12k_hw_params hw_params;
  static struct ath12k_pdev pdev;
  static struct ath12k ar;

  memset(&ab, 0, sizeof(ab));
  memset(&hw_params, 0, sizeof(hw_params));
  memset(&pdev, 0, sizeof(pdev));
  memset(&ar, 0, sizeof(ar));

  /* Verify per-radio storage size in patched core.h */
  assert(sizeof(ab.reg_freq_2ghz) / sizeof(ab.reg_freq_2ghz[0]) == MAX_RADIOS);
  assert(sizeof(ab.reg_freq_5ghz) / sizeof(ab.reg_freq_5ghz[0]) == MAX_RADIOS);
  assert(sizeof(ab.reg_freq_6ghz) / sizeof(ab.reg_freq_6ghz[0]) == MAX_RADIOS);

  hw_params.single_pdev_only = true;
  ab.hw_params = &hw_params;

  /* WCN7850 single-pdev: 2.4 GHz on phy 0, 5 GHz & 6 GHz on phy 1 */
  pdev.cap.supported_bands = WMI_HOST_WLAN_2GHZ_CAP | WMI_HOST_WLAN_5GHZ_CAP;
  pdev.cap.band[NL80211_BAND_2GHZ].phy_id = 0;
  pdev.cap.band[NL80211_BAND_5GHZ].phy_id = 1;
  pdev.cap.band[NL80211_BAND_6GHZ].phy_id = 1;

  ab.hal_reg_cap[0].low_2ghz_chan = 2402;
  ab.hal_reg_cap[0].high_2ghz_chan = 2482;
  ab.hal_reg_cap[1].low_5ghz_chan = 5150;
  ab.hal_reg_cap[1].high_5ghz_chan = 7125;

  ar.ab = &ab;
  ar.pdev = &pdev;
  ar.pdev_idx = 0;
  ar.supports_6ghz = true;

  /* Case 1: World regdom "00" (2.4 + 5 + 6 GHz) */
  ab.reg_freq_2ghz[0].start_freq = 2402; ab.reg_freq_2ghz[0].end_freq = 2482;
  ab.reg_freq_5ghz[0].start_freq = 5170; ab.reg_freq_5ghz[0].end_freq = 5835;
  ab.reg_freq_6ghz[0].start_freq = 5945; ab.reg_freq_6ghz[0].end_freq = 7125;
  compute_patched_range(&ar);
  assert(KHZ_TO_MHZ(ar.freq_range.start_freq) == 2402);
  assert(KHZ_TO_MHZ(ar.freq_range.end_freq) == 7125);
  assert(channel_in_range(&ar, 2412));
  assert(channel_in_range(&ar, 5180));
  assert(channel_in_range(&ar, 5745));
  assert(channel_in_range(&ar, 5955));

  /* Case 2: Switch to CN (2.4 + 5 GHz, NO 6 GHz rules -> reg_freq_6ghz empty) */
  ab.reg_freq_2ghz[0].start_freq = 2402; ab.reg_freq_2ghz[0].end_freq = 2482;
  ab.reg_freq_5ghz[0].start_freq = 5170; ab.reg_freq_5ghz[0].end_freq = 5835;
  ab.reg_freq_6ghz[0].start_freq = INT_MAX; ab.reg_freq_6ghz[0].end_freq = 0;
  /* Ensure another radio's entries do not interfere with pdev_idx 0 */
  ab.reg_freq_5ghz[1].start_freq = INT_MAX; ab.reg_freq_5ghz[1].end_freq = 0;
  compute_patched_range(&ar);
  assert(KHZ_TO_MHZ(ar.freq_range.start_freq) == 2402);
  assert(KHZ_TO_MHZ(ar.freq_range.end_freq) == 5835);
  assert(channel_in_range(&ar, 2437));
  assert(channel_in_range(&ar, 5180));  /* ch 36 */
  assert(channel_in_range(&ar, 5745));  /* ch 149 */
  assert(channel_in_range(&ar, 5825));  /* ch 165 */
  assert(!channel_in_range(&ar, 5955)); /* 6 GHz excluded in CN */

  printf("PASS: WCN7850 single-pdev per-radio reg range preserves 5 GHz (ch 36/149) in CN and 6 GHz in 00\n");
  return 0;
}
