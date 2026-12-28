#pragma once
/* Frames as they come from the air, for the parser and radio tests. */
#include <stdint.h>

#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

inline Bytes element(uint8_t id, const Bytes &body) {
    Bytes v = {id, static_cast<uint8_t>(body.size())};
    v.insert(v.end(), body.begin(), body.end());
    return v;
}
/* group CCMP, pairwise CCMP, the given AKM types, capabilities */
inline Bytes rsn_body(const std::vector<uint8_t> &akms, uint16_t caps = 0, uint8_t group = 4) {
    Bytes v = {1, 0, 0x00, 0x0f, 0xac, group, 1, 0, 0x00, 0x0f, 0xac, 4, static_cast<uint8_t>(akms.size()), 0};
    for (uint8_t a : akms) v.insert(v.end(), {0x00, 0x0f, 0xac, a});
    v.push_back(static_cast<uint8_t>(caps));
    v.push_back(static_cast<uint8_t>(caps >> 8));
    return v;
}
inline Bytes beacon(uint8_t who, const std::string &ssid, uint8_t channel, bool privacy, const Bytes &extra = {}) {
    Bytes v = {0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const Bytes bssid = {0x02, 0x11, 0x22, 0x33, 0x44, who};
    v.insert(v.end(), bssid.begin(), bssid.end());
    v.insert(v.end(), bssid.begin(), bssid.end());
    v.insert(v.end(), {0, 0});
    v.insert(v.end(), 8, 0); /* timestamp */
    v.insert(v.end(), {100, 0, static_cast<uint8_t>(privacy ? 0x11 : 0x01), 0});
    Bytes e = element(0, Bytes(ssid.begin(), ssid.end()));
    v.insert(v.end(), e.begin(), e.end());
    if (channel) {
        e = element(3, {channel});
        v.insert(v.end(), e.begin(), e.end());
    }
    v.insert(v.end(), extra.begin(), extra.end());
    return v;
}
inline void word(Bytes &v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}
/* A receive descriptor with groups 1 to 3 (as `groups` bits 1..5) and the frame behind it. */
inline Bytes rx_buffer(const Bytes &frame, uint8_t ch_freq, int dbm, uint32_t groups = 1u << 2,
                       uint32_t type = 2, uint32_t wlan = 0, uint32_t sec_mode = 0, bool translated = false,
                       uint64_t pn = 0, uint32_t pad = 0) {
    Bytes body;
    if (groups & (1u << 3)) body.insert(body.end(), 16, 0); /* group 4 */
    if (groups & (1u << 0)) { /* group 1: the packet number, least significant first */
        for (int i = 0; i < 6; ++i) body.push_back(static_cast<uint8_t>(pn >> (8 * i)));
        body.insert(body.end(), 10, 0);
    }
    if (groups & (1u << 1)) body.insert(body.end(), 16, 0); /* group 2 */
    if (groups & (1u << 2)) {                               /* group 3: P-RXV, RCPI in its fourth word */
        body.insert(body.end(), 12, 0);
        const uint32_t rcpi = static_cast<uint32_t>(2 * dbm + 220);
        word(body, rcpi | (rcpi - 10) << 8 | 0xffffu << 16);
        if (groups & (1u << 4)) body.insert(body.end(), 96, 0); /* group 5 */
    }
    body.insert(body.end(), 2 * pad, 0);
    body.insert(body.end(), frame.begin(), frame.end());
    Bytes v;
    word(v, static_cast<uint32_t>(32 + body.size()) | type << 27);
    word(v, wlan | (groups << 16));
    word(v, (translated ? 1u << 7 : 0u) | pad << 13 | sec_mode << 16);
    word(v, static_cast<uint32_t>(ch_freq) << 8);
    v.insert(v.end(), 16, 0);
    v.insert(v.end(), body.begin(), body.end());
    return v;
}

/* The elements of a WPA3 network on the 6 GHz channel `channel`, 160 MHz wide around `centre`. */
inline Bytes six_elements(uint8_t channel, uint8_t centre80, uint8_t centre) {
    Bytes ies = element(48, rsn_body({8}, 0xc0));
    for (const Bytes &e :
         {element(244, {0x20}),
          element(255, {35, 1,  2,  3,  4,  5,    6,    0x0c, 8,    9,    10,   11,   12,
                        13, 14, 15, 16, 17, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff}),
          element(255, {36, 0xf4, 0x3f, 0x02, 0x2a, 0xfc, 0xff, channel, 3, centre80, centre, 0}),
          element(255, {59, 0x3d, 0x06})})
        ies.insert(ies.end(), e.begin(), e.end());
    return ies;
}

/* EHT capabilities and operation of an access point with 160 MHz: three streams up to MCS 11, two above. */
inline Bytes eht_capability(bool full = true) {
    Bytes x = {108, 0x02, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x33, 0x33, 0x22};
    if (full) x.insert(x.end(), {0x33, 0x21, 0x12});
    return element(255, x);
}
inline Bytes eht_operation(uint16_t left_out = 0) {
    return element(255, {106, static_cast<uint8_t>(left_out ? 3 : 1), 0x44, 0x44, 0x44, 0x44, 3, 39, 47,
                         static_cast<uint8_t>(left_out), static_cast<uint8_t>(left_out >> 8)});
}
