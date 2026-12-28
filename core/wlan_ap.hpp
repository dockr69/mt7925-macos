#pragma once
/* IEEE 802.11 frames of an access point: what it sends about itself. Pure: host-tested against the station's own
 * parser (tests/wlan_ap_driver.cpp). */
#include "wlan_frames.hpp"

namespace malum::wlan {

struct ApNetwork {
    uint8_t ssid[32];
    uint8_t ssid_len; /* 1 to 32 */
    uint8_t band, channel;
    uint16_t interval; /* in 1.024 ms */
    uint8_t dtim;
    bool
        ht; /* 802.11n, two streams in 20 MHz; at 5 GHz also 802.11ac in 80 MHz, channels 36 to 48 together */
    char country[2]; /* at 5 GHz: where this is; the beacon says it */
};
/* False for a name, band or channel that cannot be, and for 5 GHz without a country. */
bool ap_valid(const ApNetwork &net) noexcept;

/* An access point's own channel access (802.11-2020 table 9-155 and 10.2.3.2): best effort, background, video, voice */
inline constexpr Edca kApEdca[4] = {{3, 4, 6, 0}, {7, 4, 10, 0}, {1, 3, 4, 94}, {1, 2, 3, 47}};

inline constexpr uint32_t kApBodyMax = 224;
/* the centre of the 80 MHz that hold the channels 36 to 48 */
inline constexpr uint8_t kApCentre80 = 42;
/* A beacon from its capability field on, WPA2-PSK with CCMP; `tim_at`: where the TIM element is. `out` needs
 * kApBodyMax bytes. Returns the length, 0 if the network is not valid. */
uint32_t build_beacon_body(uint8_t *out, const ApNetwork &net, uint32_t &tim_at) noexcept;

/* What a station wants from us. kLeave: a deauthentication or disassociation; the last three are about block acks. */
enum class Ask : uint8_t { kNone, kProbe, kAuth, kAssoc, kLeave, kAddba, kAddbaAnswer, kDelba };
struct Request {
    Ask kind;
    uint8_t from[6];
    uint16_t algorithm, sequence;  /* kAuth */
    uint16_t capability;           /* kAssoc */
    uint16_t rates;                /* kAssoc: a bit per rate, in the order of the card's table */
    bool wmm;                      /* kAssoc */
    uint8_t rsn_len, rsn[kRsnMax]; /* kAssoc: the whole element; 0: none, or one that is too long */
    bool ht;                       /* kAssoc: 802.11n, and what the station says about it */
    uint16_t ht_capability;
    uint8_t ht_ampdu, ht_mcs[2];
    bool vht; /* kAssoc: 802.11ac, the same way */
    uint32_t vht_capability;
    uint16_t vht_rx_map, vht_tx_map; /* as in Bss */
    uint8_t dialog, tid;             /* block acks */
    uint16_t status, size, ssn;
    bool initiator; /* kDelba: the station sends the frames of the session it ends */
};
/* A management frame to our network `net` at address `own`; kNone for everything else, for a protected frame, and
 * for a probe or association that names another network. */
Request parse_request(const uint8_t *frame, uint32_t len, const uint8_t own[6],
                      const ApNetwork &net) noexcept;

/* 802.11-2020, table 9-50 */
inline constexpr uint16_t kStatusOk = 0, kStatusRefused = 1, kStatusAlgorithm = 13, kStatusSequence = 14,
                          kStatusFull = 17, kStatusRates = 18, kStatusBadRsn = 40, kStatusGroupCipher = 41,
                          kStatusPairwiseCipher = 42, kStatusAkm = 43;
/* The status for an association: only WPA2-PSK with CCMP, as the beacon says. */
uint16_t judge_association(const Request &r, const ApNetwork &net) noexcept;

/* The answers; `out` needs kMacHeader + 12 + kApBodyMax bytes. Return the length. */
uint32_t build_probe_answer(uint8_t *out, const ApNetwork &net, const uint8_t own[6],
                            const uint8_t to[6]) noexcept;
uint32_t build_auth_answer(uint8_t *out, const uint8_t own[6], const uint8_t to[6], uint16_t status) noexcept;
uint32_t build_assoc_answer(uint8_t *out, const ApNetwork &net, const uint8_t own[6], const uint8_t to[6],
                            uint16_t status, uint16_t aid, bool wmm, bool ht = false,
                            bool vht = false) noexcept;
/* The RSN element of the beacon, kRsnElement bytes. */
void ap_rsn(uint8_t *out) noexcept;

/* An Ethernet frame to all stations as the 802.11 frame an access point sends, marked as encrypted; 0 if it does not
 * fit into `cap` or is not Ethernet II. */
uint32_t group_frame(uint8_t *out, uint32_t cap, const uint8_t own[6], const uint8_t *eth,
                     uint32_t len) noexcept;
/* A data frame of a station of network `own` as an Ethernet frame; 0 for everything else, for a piece of a frame
 * and for an A-MSDU. */
uint32_t station_to_ethernet(const uint8_t *frame, uint32_t len, const uint8_t own[6], uint8_t *out,
                             uint32_t cap) noexcept;

} // namespace malum::wlan
