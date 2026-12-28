#pragma once
/* The state of the Q8B native Wi-Fi driver, shared by its source files. One thread, the worker, owns all of it and
 * the card; macOS's requests arrive in `station` under station.lock (wifi_native_registry.cpp). */
#include "mt7925_ap.hpp"
#include "mt7925_link.hpp"
#include "wifi_native_registry.hpp"
#include "wifi_native_sae.hpp"
#include "wifi_native_wpa2.hpp"

namespace malum::q8b_wifi_native {

/* How far a connection is: kHandshake once associated, kConnected once the keys are in. */
enum class Phase : uint8_t { kIdle, kHandshake, kConnected };
inline constexpr uint32_t kRxGroup = 32; /* below the receive queue's capacity */

struct Native {
    wifi_native::native::StationEndpoint station;
    mt7925::Dev dev;
    mt7925::Capability cap;
    mt7925::Link link;
    wlan::ScanTable table;
    uint64_t polled_us;
    bool stop, stopped; /* atomic: quiesce() asks, the worker answers */
    Phase phase;
    mt7925::Ap *ap;         /* what the card can be lent to; null: nothing */
    bool lent;              /* the access point has the card: no command of ours may go to it */
    bool six;               /* 6 GHz is asked for */
    bool scanner_announced; /* the first scan was answered with the availability event */
    bool address_unset; /* the card did not take macOS's address: nothing can be joined */
    wifi_native::native::Wpa2Supplicant wpa2;
    wifi_native::native::SaeExchange sae; /* of the join that runs, else empty */
    wifi_native::native::PendingEapolReply eapol;
    wifi_native::native::InstalledKey keys;
    uint64_t deadline_us, report_us;
    uint32_t reported_heard;
    uint64_t reported_rx, reported_tx;
    /* the 802.11n report: the worker's rounds since the last one, and the traffic then */
    uint64_t stats_us, stats_rx, stats_tx;
    uint32_t rounds, longest_gap_ms, scans, busy_us; /* busy_us: spent in the rounds */
    uint64_t traffic_us;                             /* when a round last moved a packet */
    uint32_t most_waiting; /* most frames of macOS found queued in the period */
    ::IOSkywalkPacket *rx_group[kRxGroup];
    uint32_t rx_grouped;
    /* the access point a join has found, and its record for macOS */
    wlan::Bss found;
    uint8_t found_beacon[wifi_native::native::kWclBeaconBytesMax];
    size_t found_beacon_len;
};

bool stop_requested(const Native &n) noexcept;
void report_failed_handshake(const Native &n) noexcept;
/* One look at the card: what it received goes up, what waits goes out, the handshake goes on. */
void serve_link(Native &n) noexcept;
void nap(Native &n) noexcept; /* 100 us */

/* q8b_wifi_native_scan.cpp */
/* The channels macOS is told about: 2.4 and 5 GHz of the card's world domain. */
inline constexpr uint8_t kBands[] = {wlan::kBand2g, wlan::kBand5g, wlan::kBand6g};
uint16_t band_flag(uint8_t band) noexcept; /* macOS's channel flag; 0: no such band */
bool has_band(const Native &n, uint8_t band) noexcept;
void fill_channels(wifi_native::native::FirmwareScanChannels &channels, uint32_t bands) noexcept;
/* The elements of a beacon that fit the record macOS takes: whole ones only, at most kWclBeaconIeMax bytes. */
wifi_native::ByteView whole_elements(const uint8_t *ies, uint32_t size) noexcept;
/* A queued scan, from the request to exactly one "scan done". Blocks while the card scans. */
void service_scan(Native &n) noexcept;
/* One "scan done" for every queued scan that was cancelled before it started. */
void complete_dropped_scans(Native &n) noexcept;

/* q8b_wifi_native_join.cpp */
void wire_link(Native &n) noexcept;     /* the link's frames go to the handshake and to macOS */
void take_keys(Native &n) noexcept;     /* the PMK of a join; other keys are not ours to install */
void take_address(Native &n) noexcept;  /* macOS's setMacAddress */
void take_leave(Native &n) noexcept;    /* leave, join abort, radio off */
void service_join(Native &n) noexcept;  /* blocks while it looks for the access point and associates */
void service_eapol(Native &n) noexcept; /* the handshake's replies and keys */
void service_link(Native &n) noexcept;  /* connected, refused or lost: macOS is told */
void service_tx(Native &n) noexcept;
void deliver_received(Native &n) noexcept;
void service_report(Native &n) noexcept; /* every few seconds: macOS leaves a link nobody reports on */
/* q8b_wifi_native_report.cpp */
void restart_stats(Native &n) noexcept;    /* a new period of the 802.11n report */
void report_reception(Native &n) noexcept; /* with malum_q8b_wifi_ht=1, every 10 s with traffic */
/* Forgets the keys and leaves the network; macOS is not told. */
void drop_connection(Native &n) noexcept;
void end_connection(Native &n) noexcept; /* the same if there is a connection, and macOS is told */
/* q8b_wifi_native_ap.cpp */
void offer_card(Native &n) noexcept; /* once, when the card is up */
void lend_card(Native &n) noexcept;  /* if the access point asks: returns when it has given the card back */

} // namespace malum::q8b_wifi_native
