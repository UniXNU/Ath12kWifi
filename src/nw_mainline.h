/* XNU boundary around original mac80211, not a second station state machine. */
#ifndef NW_MAINLINE_H
#define NW_MAINLINE_H
struct ieee80211_hw;
struct nw_vdev_table;
struct nw_sta_coex_state;
struct nw_roc_engine;
void nw_wifi_hw_ready(struct ieee80211_hw *hw);
int nw_mainline_init(void);
void nw_mainline_run(void);
void nw_mainline_poll(void);
unsigned nw_mainline_next_wait_ms(unsigned maximum);
void nw_mainline_rate_update(const unsigned char *bssid, unsigned rate);
void nw_mainline_link_info_update(const unsigned char *bssid, unsigned rate, unsigned char phy_mode,
                                  unsigned char mcs, unsigned char nss, unsigned char bw_code);
void nw_mainline_signal_update(const unsigned char *bssid, int signal);
void nw_mainline_shutdown(void);
int nw_mainline_pending(void);
unsigned nw_rx_backlog(void);
unsigned nw_rx_dropped(void);
struct nw_vdev_table *nw_mainline_p2p_vdevs(void);
void nw_mainline_p2p_coex_get(struct nw_sta_coex_state *out);
struct nw_roc_engine *nw_mainline_p2p_roc(void);
#endif
