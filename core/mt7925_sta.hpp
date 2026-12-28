#pragma once
/* What the card must be told about the network we join, and how frames are handed to it. Commands and the transmit
 * descriptor as in Linux mt76 (mt7925/mcu.c, mac.c, mt76_connac_mcu.c); not yet seen on this board. Host-tested
 * (tests/mt7925_link_driver.cpp). */
#include "mt7925_radio.hpp"
#include "wlan_ap.hpp"

namespace malum::mt7925 {

inline constexpr uint16_t kUniRoc = 0x27;
inline constexpr uint8_t kEventRoc = 0x27, kRocToken = 1;
inline constexpr uint8_t kRateCck1 = 14, kRateOfdm6 = 18; /* entries of the card's fixed rate table */
inline constexpr uint8_t kCipherCcmpMcu = 4;

/* The CCK and OFDM rates in the card's fixed rate table, as Linux fills it; management frames use two. */
Err set_fixed_rates(const Io &io) noexcept;

/* The BSS record: the network's address, channel and security; `connected` once associated. */
Err bss_update(Dev &dev, const wlan::Bss &bss, const uint8_t own[6], bool connected,
               bool ht = false) noexcept;
/* The same record with this card as the access point: `bss` is our own network, `own` its address. */
Err ap_bss_update(Dev &dev, const wlan::Bss &bss, const uint8_t own[6], bool ht) noexcept;
/* The record frames to all stations are sent with. */
Err ap_group_update(Dev &dev) noexcept;
/* Tells the firmware that this BSS does not sleep between beacons, then when they come (mt7925_mcu_set_bss_pm). */
Err ap_beacon_times(Dev &dev, uint16_t interval, uint8_t dtim) noexcept;
/* What the card sends by itself every interval: a beacon from its capability field on, with the TIM element at
 * `tim_at`. The firmware keeps the TIM up to date. */
inline constexpr uint32_t kBeaconMax = 510;
Err ap_beacon(Dev &dev, const uint8_t *body, uint32_t len, uint32_t tim_at) noexcept;
/* Only the BSS's channel again. The first association after the card's start keeps the radio at 20 MHz until this is
 * sent once the granted time is over, and the access point's wider frames are lost. */
Err bss_channel(Dev &dev, const wlan::Bss &bss, bool ht) noexcept;
/* The record for the access point: before authentication, and again once associated. */
Err sta_update(Dev &dev, const wlan::Bss &bss, bool associated, uint16_t aid, bool ht = false) noexcept;
/* The card acknowledges the access point's aggregates of `tid`, up to `window` frames from `ssn`. */
Err sta_rx_ba(Dev &dev, uint8_t tid, uint16_t ssn, uint16_t window, uint8_t wlan = kWlanPeer) noexcept;
/* The card aggregates our frames of `tid` from `ssn`, `window` at most (mt7925_mcu_uni_tx_ba); off: stops. */
Err sta_tx_ba(Dev &dev, uint8_t tid, uint16_t ssn, uint16_t window, bool on,
              uint8_t wlan = kWlanPeer) noexcept;
Err sta_remove(Dev &dev, uint8_t wlan = kWlanPeer) noexcept;
/* As an access point: the record `wlan` for a station at `mac`, new before its association and with its number after
 * it; `ht`: what an 802.11n station said of itself, null for one with 802.11a or g rates only. */
Err ap_client_update(Dev &dev, uint8_t band, uint8_t wlan, const uint8_t mac[6], uint16_t aid, bool wmm,
                     bool associated, const wlan::Request *ht = nullptr) noexcept;
/* The access point's channel access parameters, after the association (mt7925_mcu_set_tx). */
Err set_edca(Dev &dev, const wlan::Edca (&ac)[4]) noexcept;
/* No power saving: the access point is not to hold frames back for us (mt7925_mcu_uni_bss_ps). */
Err set_power_save_off(Dev &dev) noexcept;
/* A CCMP key: the pairwise one for the other side at `bssid`, whose record is `wlan`, or the group key `index`
 * 1..3. */
Err set_key(Dev &dev, const uint8_t bssid[6], bool pairwise, uint8_t index, const uint8_t key[16],
            const uint8_t rsc[6], uint8_t wlan = kWlanPeer) noexcept;
/* Stay on the network's channel while joining; the card grants it with an event. */
Err roc_acquire(Dev &dev, const wlan::Bss &bss, uint32_t duration_ms) noexcept;
Err roc_abort(Dev &dev) noexcept;

/* Frames given to the card and not yet given back. */
struct Tx {
    uint32_t busy[kTxFramesMax / 32]; /* a bit per frame buffer */
    uint32_t in_card;                 /* bits set */
    uint16_t age[kTxFramesMax];       /* ticks since it was queued */
    uint32_t sent, full, reclaimed;
    /* for the report: how many ticks the card kept frames (0, 1-2, 3-9, 10-99, more), the most it had at once;
     * status_every: every so many data frames ask what the card did with one (0: never) */
    uint32_t done_ms[5], most_busy, status_every, data_frames;
    /* `probe`: the next data frame asks for its status, which names its sequence number; since_probe: data frames
     * queued after it */
    bool probe;
    uint32_t since_probe;
};
/* An 802.11 management frame at the basic rate `rate`. */
Err send_mgmt(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, uint8_t rate,
              uint8_t wlan = kWlanPeer) noexcept;
/* An 802.11 data frame from an access point to all its stations, which the card encrypts with the group key. */
Err send_group_data(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, uint8_t rate) noexcept;
/* An Ethernet frame to the access point; `protect` once the pairwise key is in, `qos` as an 802.11n station.
 * kNoBuffer: try again later. */
Err send_data(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, bool protect, bool qos = false,
              uint8_t wlan = kWlanPeer) noexcept;
/* A "frames are done" notice from the card (packet type 6); false if the buffer is something else. */
bool tx_done(Tx &tx, const uint8_t *buf, uint32_t len) noexcept;
/* One tick of time: buffers the card has kept for `limit` ticks are taken back. */
void tx_age(Tx &tx, uint32_t limit) noexcept;

} // namespace malum::mt7925
