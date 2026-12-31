/* The boundary between the board code and the WiFi module: what the board provides, and the calls into the module. Plain C types only. */
#ifndef NW_ABI_H
#define NW_ABI_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
struct lx_platform {
  uint64_t (*now_ms)(void);
  void (*sleep_ms)(unsigned int ms);        /* let the clock advance while nothing is ready */
  void (*poll)(void);                       /* gather device events */
  void (*log)(int level, const char *line);
  void (*halt)(void);
  void *(*alloc)(size_t n);
  void (*free)(void *p);
  void *(*dma_alloc)(size_t n, uint64_t *bus);     /* zeroed memory the endpoint reaches at *bus */
  void (*dma_free)(size_t n, void *p, uint64_t bus);
  uint64_t (*dma_map)(void *p, size_t n, int dir); /* bus address of memory that lies in the DMA window, 0 if it does not */
  void (*dma_sync)(uint64_t bus, size_t n, int dir);
  int (*fw_get)(const char *name, const uint8_t **data, size_t *size);   /* firmware file by its last path component */
  uint64_t (*now_ns)(void);                 /* optional monotonic clock */
  uint64_t (*boottime_ns)(void);            /* optional clock including system sleep */
  void (*busy_delay_us)(unsigned int us);   /* optional hardware delay; never dispatch callbacks */
  void (*preempt_disable)(void);           /* paired native hooks for shared control/status locks */
  void (*preempt_enable)(void);
};
struct nw_board {
  void *bar; size_t bar_len;                         /* register window of the endpoint, mapped */
  uint16_t device_id, msi_cap; int irq_base;         /* PCI device id; offset of the MSI capability; first irq number given to vectors */
  int (*cfg_read)(int off, int size, uint32_t *v);   /* config space; offsets with bit 31 set are inside the PCIe capability */
  int (*cfg_write)(int off, int size, uint32_t v);
  int (*msi_target)(uint32_t *lo, uint32_t *hi, uint32_t *data);   /* where the endpoint writes to raise vector 0 */
  void *(*map_phys)(uint64_t pa, size_t n);
  unsigned diagnostics;                              /* nonzero: also ask the firmware for its receive statistics while frames arrive */
  uint16_t pci_mrrs;                                 /* PCIe Max Read Request Size in bytes (0 = default 512; 128..4096) */
};
struct nw_wifi_stats { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };
/* Cumulative buffer counters; snapshots do not reset live ownership counts. */
struct nw_buffer_stats {
  uint64_t skb_allocations, skb_frees, dma_allocations, dma_frees;
  uint64_t live_dma, peak_dma, clones, cow, expansions, copied_bytes, allocation_failures;
  uint64_t pool_hits, pool_misses, pool_cached_bytes, pool_cached_blocks;
};
void nw_wifi_buffer_stats_get(struct nw_buffer_stats *out);
void nw_wifi_buffer_pool_configure(size_t maximum_bytes);
void nw_wifi_buffer_pool_trim(void);
/* ---- station interface, as the board's network code uses it ----
 * Calls may come from any board thread; each only queues a request (or copies a snapshot) and returns. The work runs, and the events below
 * are called, from whichever thread calls nw_wifi_step, so event handlers must not block. */
struct nw_bss_info {
  uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
  uint32_t freq_mhz; int8_t signal_dbm; uint16_t caps, beacon_int; uint32_t age_ms;
  uint16_t ie_len; uint8_t ie[384];                  /* the information elements as the access point sent them */
};
enum { NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP };
enum { NW_RES_OK = 0, NW_RES_NOT_FOUND = 1, NW_RES_TIMEOUT = 2, NW_RES_REJECTED = 3, NW_RES_BAD_KEY = 4, NW_RES_UNSUPPORTED = 5, NW_RES_FAILED = 6 };
enum { NW_PHY_NONE = 0, NW_PHY_11A = 1, NW_PHY_11B = 2, NW_PHY_11G = 3, NW_PHY_11N = 4, NW_PHY_11AC = 5, NW_PHY_11AX = 6, NW_PHY_11BE = 7 };
enum { NW_BW_UNKNOWN = 0, NW_BW_20 = 1, NW_BW_40 = 2, NW_BW_80 = 3, NW_BW_160 = 4, NW_BW_320 = 5 };
struct nw_wifi_status {
  uint32_t state; int32_t result; uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
  uint32_t freq_mhz; int8_t signal_dbm; uint8_t mac[6]; uint32_t channels, tx_rate_100kbps;
  uint8_t phy_mode, mcs, nss, bw_code;
};
enum {
  NW_CSUM_RX_VALID = 1u << 0,
  NW_CSUM_TX_TCP4  = 1u << 1,
  NW_CSUM_TX_UDP4  = 1u << 2,
  NW_CSUM_TX_TCP6  = 1u << 3,
  NW_CSUM_TX_UDP6  = 1u << 4,
};
typedef int (*nw_packet_reader)(void *context, size_t offset, void *destination, size_t length);
struct nw_wifi_events {
  void (*scan_done)(int success);                    /* 1: scan completed, 0: failed, cancelled or timed out */
  void (*connect_done)(int result);                  /* NW_RES_* */
  void (*link_lost)(int reason);
  void (*rx)(const uint8_t *eth, size_t len);        /* a frame for the host network stack: Ethernet header and payload */
  void (*rx_flush)(void);                          /* end of a bounded receive batch */
  void (*rx_packet)(void *context, size_t length, nw_packet_reader reader); /* synchronous borrowed fragments */
  void (*link_update)(const struct nw_wifi_status *status); /* cached peer signal changed */
  void (*rx_packet_ex)(void *context, size_t length, nw_packet_reader reader, uint32_t csum_flags); /* optional: with HW RX checksum status */
  void (*scan_cache_updated)(void);                  /* optional: successful scan refreshed held BSS entries */
};
void nw_wifi_set_events(const struct nw_wifi_events *ev);
int nw_wifi_scan(const uint8_t *ssid, size_t len);                       /* ssid may be NULL (all networks) */
/* As nw_wifi_scan, on the given channels (MHz) only; none (count 0) is every supported channel. -EINVAL above
 * NW_WIFI_SCAN_FREQUENCIES_MAX: the caller scans every channel instead. */
#define NW_WIFI_SCAN_FREQUENCIES_MAX 64
int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t len, const uint32_t *mhz, size_t count);
int nw_wifi_bss_count(void);
int nw_wifi_bss_get(int i, struct nw_bss_info *out);                     /* 0 on success; age_ms is taken at this call: the time since the
                                                                          * network was last heard, sleep included; 0 for the joined one */
int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen);   /* pass NULL: open network */
void nw_wifi_disconnect(void);
int nw_wifi_teardown_pending(void);                 /* nonzero while a queued disconnect or radio power change has not drained */
void nw_wifi_power(int enabled);                  /* queue radio on/off on the wireless worker */
/* MHI M3 across a platform sleep. 1 enters M3 with the radio already off, 0 leaves it: the firmware is told the host suspends
 * (WMI WoW enable until HTC suspend completes), MHI moves to M3, and leave moves it back to M0 and sends the WoW wakeup indication.
 * 2 enters the same power state with the station kept (WoW: keepalive, hardware filter, WMI WoW enable, interrupts off, MHI M3) and
 * 3 leaves it (MHI M0, interrupts on, WoW wakeup indication, clear keepalive/filter). Queued, run by the wireless worker at its next
 * step (the waits pump its work). nw_wifi_m3_state: NW_M3_AWAKE, NW_M3_SUSPENDED, NW_M3_BUSY while a request waits or runs, or a
 * negative errno from the last attempt (the link is then awake). */
#define NW_M3_AWAKE 0
#define NW_M3_SUSPENDED 1
#define NW_M3_BUSY 2
int nw_wifi_m3_request(int enter);
int nw_wifi_m3_state(void);
/* IPv4 addresses (network byte order) and IPv6 addresses (16 bytes each) for WoW ARP/NS offload while a keep-association suspend
 * is in effect. At most two IPv4 and sixteen IPv6 addresses are kept. */
void nw_wifi_set_arp_addresses(const uint32_t *addrs, unsigned count);
void nw_wifi_set_ipv6_addresses(const uint8_t *addrs, unsigned count);
/* Optional WoW wake events armed for the station at the next keep-association suspend: bit 0 disconnect/BSS miss,
 * bit 1 magic packet, bit 2 GTK rekey failure. Zero (default) arms only the protocol offloads. */
#define NW_WIFI_WOW_EVENT_DISCONNECT (1u << 0)
#define NW_WIFI_WOW_EVENT_MAGIC_PKT (1u << 1)
#define NW_WIFI_WOW_EVENT_GTK_REKEY_FAILURE (1u << 2)
#define NW_WIFI_WOW_EVENT_MASK (NW_WIFI_WOW_EVENT_DISCONNECT | NW_WIFI_WOW_EVENT_MAGIC_PKT | NW_WIFI_WOW_EVENT_GTK_REKEY_FAILURE)
void nw_wifi_set_wow_events(uint32_t events);
/* WoW keep-association features armed at the next suspend: bit 0 ARP/NS offload, bit 1 GTK rekey offload,
 * bit 2 hardware data filter, bit 3 keepalive. Default leaves ARP/NS off (it crashes this firmware on entry). */
#define NW_WIFI_WOW_FEATURE_ARP_NS (1u << 0)
#define NW_WIFI_WOW_FEATURE_GTK_REKEY (1u << 1)
#define NW_WIFI_WOW_FEATURE_HW_FILTER (1u << 2)
#define NW_WIFI_WOW_FEATURE_KEEPALIVE (1u << 3)
#define NW_WIFI_WOW_FEATURES_MASK (NW_WIFI_WOW_FEATURE_ARP_NS | NW_WIFI_WOW_FEATURE_GTK_REKEY | \
                                   NW_WIFI_WOW_FEATURE_HW_FILTER | NW_WIFI_WOW_FEATURE_KEEPALIVE)
#define NW_WIFI_WOW_FEATURES_DEFAULT (NW_WIFI_WOW_FEATURE_GTK_REKEY | NW_WIFI_WOW_FEATURE_HW_FILTER | NW_WIFI_WOW_FEATURE_KEEPALIVE)
void nw_wifi_set_wow_features(uint32_t features);
int nw_wifi_tx(const uint8_t *eth, size_t len);                          /* 0 queued */
/* A successful queue takes ownership; release runs once on the wireless worker.
 * A rejected queue leaves ownership with the caller. No payload copy here. */
int nw_wifi_tx_packet(void *context, size_t length, nw_packet_reader reader, void (*release)(void *));
int nw_wifi_tx_packet_ex(void *context, size_t length, nw_packet_reader reader, void (*release)(void *),
                         uint32_t csum_flags, int *wake_needed);
struct nw_tx_queue_stats {
  uint32_t queued_packets, queued_bytes;
  uint32_t max_packets, max_bytes;
  uint32_t peak_packets, peak_bytes;
  uint64_t enqueued, dequeued;
  uint64_t refused_down, refused_full;
  uint64_t batches, batch_packets;
  uint64_t netdev_busy, netdev_qfull, netdev_peak_packets;
};
void nw_wifi_tx_queue_configure(unsigned max_packets, size_t max_bytes);
void nw_wifi_tx_queue_stats_get(struct nw_tx_queue_stats *out);
void nw_wifi_status_get(struct nw_wifi_status *st);
#define NW_WIFI_CHANNELS_MAX 160
enum { NW_BAND_2GHZ = 0, NW_BAND_5GHZ = 1, NW_BAND_6GHZ = 2 };
enum {
  NW_CHAN_DISABLED  = 1u << 0,
  NW_CHAN_NO_IR     = 1u << 1,
  NW_CHAN_RADAR     = 1u << 2,
  NW_CHAN_NO_HT40P  = 1u << 3,
  NW_CHAN_NO_HT40M  = 1u << 4,
  NW_CHAN_NO_80MHZ  = 1u << 5,
  NW_CHAN_NO_160MHZ = 1u << 6,
  NW_CHAN_NO_20MHZ  = 1u << 7,
  NW_CHAN_INDOOR    = 1u << 8,
  NW_CHAN_NO_HE     = 1u << 9,
};
struct nw_wifi_channel {
  uint32_t freq_mhz;
  uint32_t flags;
  uint32_t orig_flags;
  uint8_t band;
  uint8_t hw_value;
  int8_t max_power;
  uint8_t reserved;
};
int nw_wifi_channels_get(struct nw_wifi_channel *out, int max_count, char *alpha2_out);
void nw_wifi_tx_reasons(char *text, int size);                          /* the driver's transmit completion counts, as text */
void nw_wifi_link_state(char *text, int size); /* worker only; reads cached peer rates, no firmware request */
size_t nw_wifi_diag_summary(char *text, size_t size); /* lock-protected cached regd/channel/5G BSS snapshot; safe from any thread */
void nw_wifi_country_get(char cc[3]); /* cached firmware/wiphy alpha2 ("XX" when unset); safe from any thread */
int nw_wifi_start(const struct lx_platform *p, const struct nw_board *b);
void nw_wifi_set_platform(const struct lx_platform *p); /* before exposing native socket callbacks */
int nw_wifi_step(void);                                                   /* nonzero while frames move: call again without sleeping */
/* Board poll delivers observed MSI bits from the worker, including nested waits. */
void nw_wifi_irq_mode(int delivered);
void nw_wifi_irq_pending(uint32_t vectors);
void nw_wifi_poll(void);                    /* worker poll, including nested firmware waits */
unsigned nw_wifi_wait_ms(unsigned maximum);
void nw_wifi_stop(void);
extern struct nw_wifi_stats nw_wifi_stats;
/* What the dispatcher runs now: kind (1 interrupt handler, 2 timer, 3 work, 4 board poll, 0 nothing), the function as an offset from
 * lx_now_ms, the nesting depth and the millisecond it started. A board can show it when the module stops making progress. */
extern volatile uint64_t nw_wifi_where[4];
/* ---- Software AWDL (Apple Wireless Direct Link) interface ----
 * Default-off; all protocol & ring state is dynamically allocated only when enabled.
 * Calls may come from any board thread; events fire on the wireless worker. */
#define NW_WIFI_AWDL_MAX_PEERS 16
struct nw_wifi_awdl_peer_info {
  uint8_t mac[6];
  int8_t rssi_dbm;
  uint8_t version;
  uint8_t devclass;
  uint8_t pad;
  uint16_t aw_seq;
  uint32_t last_freq_mhz;
  uint32_t age_ms;
  uint32_t metric;
};
struct nw_wifi_awdl_status {
  uint8_t enabled;
  uint8_t sync_enabled;
  uint8_t is_master;
  uint8_t ch6_active;
  uint32_t oper_mode;
  uint32_t current_freq_mhz;
  uint8_t self_mac[6];
  uint8_t master_mac[6];
  uint8_t sync_mac[6];
  uint8_t peer_count;
  uint8_t escalated;
  uint16_t dist_to_master;
  uint32_t self_metric;
  uint32_t master_metric;
  uint32_t master_counter;
  uint32_t tx_psf, tx_mif, rx_psf, rx_mif;
  uint32_t tx_data, rx_data, rx_dropped;
  uint8_t chanseq[16];
  struct nw_wifi_awdl_peer_info peers[NW_WIFI_AWDL_MAX_PEERS];
};
struct nw_wifi_awdl_action_meta {
  uint8_t src_mac[6];
  uint8_t dst_mac[6];
  uint8_t bssid[6];
  int8_t rssi_dbm;
  uint8_t subtype;
  uint32_t freq_mhz;
  uint64_t rx_ts_us;
};
struct nw_wifi_awdl_events {
  void (*rx)(const uint8_t *eth, size_t len);
  void (*state_changed)(const struct nw_wifi_awdl_status *status);
  void (*bt_coex_changed)(int ch6_active);
  void (*action_rx)(const struct nw_wifi_awdl_action_meta *meta,
                    const uint8_t *action_body, size_t len);
};
void nw_wifi_awdl_set_events(const struct nw_wifi_awdl_events *ev);
int nw_wifi_awdl_configure(int enable, uint32_t oper_mode, const uint8_t *mac_override);
int nw_wifi_awdl_tx(const uint8_t *eth, size_t len);
void nw_wifi_awdl_status_get(struct nw_wifi_awdl_status *out);
int nw_wifi_awdl_set_chanseq(const uint16_t *freqs_mhz, size_t count);
void nw_wifi_awdl_sleep_quiesce(void);
int nw_wifi_awdl_tx_action(const uint8_t *dst_mac, uint32_t freq_mhz,
                           const uint8_t *action_body, size_t len);
int nw_wifi_awdl_set_service_tlvs(const uint8_t *tlvs, size_t len);
void nw_awdl_set_offchan_tx_params(uint32_t dw0, uint32_t dw1);
int nw_awdl_get_offchan_tx_params(uint32_t *dw0, uint32_t *dw1);
struct nw_awdl_dp_stats {
  uint32_t dp_mode;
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
};
void nw_awdl_set_dp_mode(uint32_t mode);
uint32_t nw_awdl_get_dp_mode(void);
void nw_awdl_get_dp_stats(struct nw_awdl_dp_stats *out);
#ifdef __cplusplus
}
#endif
#endif
