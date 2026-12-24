// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>

static struct ath12k_dp_peer group = { .sec_type_grp = HAL_ENCRYPT_TYPE_CCMP_128 };
static struct ath12k_dp_link_peer ap = { .dp_peer = &group, .peer_id = 17 };
static bool zero_valid;
static int lookups;

struct ath12k_dp_peer *ath12k_dp_peer_find_by_peerid(struct ath12k_pdev_dp *pdev, u16 id)
{
    return (id == 17 || (zero_valid && !id)) ? &group : NULL;
}

struct ath12k_dp_link_peer *ath12k_dp_link_peer_find_by_addr(struct ath12k_dp *dp, const u8 *addr)
{
    ++lookups;
    return addr[5] == 1 ? &ap : NULL;
}

void ath12k_dp_rx_h_undecap(struct ath12k_pdev_dp *pdev, struct sk_buff *skb,
                            struct hal_rx_desc *desc, enum hal_encrypt_type enc,
                            bool decrypted, struct hal_rx_desc_data *info) {}

static void check(bool mcbc, int id, int ta, int len, int format, bool decrypted,
                  u32 errors, int expected, bool expect_decrypted, int probes)
{
    static struct ath12k_dp dp;
    static struct ath12k_pdev_dp pdev = { .dp = &dp };
    struct ieee80211_hdr hdr = {};
    struct ieee80211_rx_status status = {};
    struct sk_buff skb = { .data = (u8 *)&hdr, .len = len };
    struct hal_rx_desc_data info = { .rx_status = &status, .peer_id = id, .is_mcbc = mcbc,
        .decap_type = format, .is_decrypted = decrypted, .err_bitmap = errors };
    hdr.addr2[5] = ta;
    lookups = 0;
    ath12k_wifi7_dp_rx_h_mpdu(&pdev, &skb, NULL, &info);
    assert(info.peer_id == expected);
    assert(ATH12K_SKB_RXCB(&skb)->peer_id == expected);
    assert(!!(status.flag & RX_FLAG_DECRYPTED) == expect_decrypted);
    assert(lookups == probes);
}

int main(void)
{
    const int fmt = DP_RX_DECAP_TYPE_NATIVE_WIFI;
    check(true, 0, 1, 24, fmt, true, 0, 17, true, 1);
    check(true, 0, 1, 24, fmt, false, 0, 17, false, 1);
    check(true, 0, 1, 24, fmt, true, HAL_RX_MPDU_ERR_FCS, 17, false, 1);
    check(true, 0, 2, 24, fmt, true, 0, 0, false, 1);
    check(true, 0, 1, 23, fmt, true, 0, 0, false, 0);
    check(true, 0, 1, 24, DP_RX_DECAP_TYPE_ETHERNET2_DIX, true, 0, 0, false, 0);
    check(false, 0, 1, 24, fmt, true, 0, 0, false, 0);
    check(true, 7, 1, 24, fmt, true, 0, 7, false, 0);
    check(true, 17, 1, 24, fmt, true, 0, 17, true, 0);
    ap.peer_id = 7;  // Stale address entry without a matching ID in this radio.
    check(true, 0, 1, 24, fmt, true, 0, 0, false, 1);
    ap.peer_id = 17;
    zero_valid = true;
    check(true, 0, 1, 24, fmt, true, 0, 0, true, 0);
}
