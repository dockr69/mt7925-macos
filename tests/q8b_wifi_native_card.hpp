#pragma once
/* The radio side of tests/q8b_wifi_native_driver.cpp: the fake MT7925 (mt7925_fake.hpp) with beacons on the air,
 * the board functions of q8b_wifi_hw.hpp standing in front of it, and the Bluetooth gate open. The card is only
 * touched by the driver's worker thread; a test sets it up before the start or hands work to that thread. */
#include "mt7925_fake.hpp"
#include "wlan_frames_build.hpp"

#include <unistd.h>

#include <atomic>

#include "../macos/mt7925_bt_usb.hpp"
#include "../core/mt7925_link.hpp"
#include "../macos/q8b_wifi_hw.hpp"
#include "../macos/q8b_wifi_net.hpp"
#include "../core/wifi_native_sae.hpp"
#include "../core/wifi_native_wpa2.hpp"

namespace card {

struct OnAir {
    Bytes frame; /* from the frame control field on */
    uint8_t channel;
    int dbm;
};

Fake g_fake;
std::vector<OnAir> g_air;
std::vector<uint8_t> g_six; /* the 6 GHz channels of the last scan there */
bool g_bring_up_fails = false;
std::atomic<bool> g_hold_scan{false}; /* the card never says a scan is done */
std::atomic<int> g_scans{0}, g_cancels{0}, g_master_offs{0};
std::atomic<bool> g_master{false};
std::vector<std::pair<Bytes, malum::mt7925::Country>> g_starts; /* every bring_up: for whom, by whose rules */
std::vector<Bytes> g_interfaces; /* every DEV_INFO the card got */
std::vector<Bytes> g_stations, g_bsses; /* every STA_REC and BSS_INFO */

/* Real waiting, so that a scan the card never ends is still running when the test acts on it. */
void wait_us(void *, uint32_t us) {
    usleep(us);
}

void scan_done() {
    Bytes e(kEventHeader + 4, 0);
    e[kEventEid] = kEventScanDone;
    CHECK(g_fake.receive(kRxqMcu, e));
}

using malum::wifi_native::native::aes128_encrypt_block;
using malum::wifi_native::native::SaeExchange;
using malum::wifi_native::native::Wpa2Supplicant;

/* not the station's numbers */
void ap_random(void *out, uint32_t bytes) {
    static uint8_t next = 0x51;
    for (uint32_t i = 0; i < bytes; ++i)
        static_cast<uint8_t *>(out)[i] = next = static_cast<uint8_t>(next * 5 + 7);
}

/* The access point of beacon(1, ...) with its half of the WPA2 handshake (IEEE 802.11 12.7). */
struct AccessPoint {
    static constexpr uint8_t kBssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 1};
    uint8_t pmk[32], anonce[32], ptk[48], station[6]{}, gtk[16] = {9, 8, 7};
    uint8_t gtk_index = 1, channel = 36;
    uint16_t auth_status = 0;
    bool silent_auth = false, silent_m2 = false;
    bool ht = false; /* answers the association with an HT element */
    std::vector<Bytes> actions, assocs;
    std::atomic<int> auths{0}, m2{0}, m4{0}, g2{0}, deauths{0};
    uint64_t replay = 0, pn = 0;
    std::vector<Bytes> data; /* what reached it besides EAPOL */
    std::vector<bool> data_protected;
    /* WPA3: the exchange is symmetric, so the driver's own code plays the other side; tests/test_wifi_sae.py holds it
     * against an independent one */
    const char *sae_password = nullptr;
    bool has_rsnxe = false;  /* in the beacon and message 3 */
    bool offers_sae = false; /* message 3 says so */
    SaeExchange sae;

    uint16_t version() const { return sae_password ? 0 : 2; }
    void mic(const Bytes &e, uint8_t (&out)[16]) const {
        uint8_t d[20];
        if (sae_password)
            Wpa2Supplicant::aes_cmac(ptk, e.data(), e.size(), d);
        else
            Wpa2Supplicant::hmac_sha1(ptk, 16, e.data(), e.size(), d);
        memcpy(out, d, 16);
    }
    void sae_message(const Bytes &f) {
        const auto reply = [this] {
            const auto b = sae.frame();
            management(0xb0, Bytes(b.bytes, b.bytes + b.count));
        };
        if (f[26] == 1) {
            const auto *p = reinterpret_cast<const uint8_t *>(sae_password);
            CHECK(sae.start({p, strlen(sae_password)}, {reinterpret_cast<const uint8_t *>("test"), 4}, kBssid,
                            station, f[28] == 126, ap_random));
            reply();
            CHECK(sae.input({f.data() + 24, f.size() - 24}) == SaeExchange::Step::Send);
        } else if (sae.input({f.data() + 24, f.size() - 24}) == SaeExchange::Step::Accepted) {
            memcpy(pmk, sae.pmk(), 32);
            reply();
        } else {
            management(0xb0, {3, 0, 2, 0, 15, 0});
        }
    }
    void derive(const uint8_t *snonce) {
        if (!sae_password) {
            Wpa2Supplicant::derive_ptk(pmk, kBssid, station, anonce, snonce, ptk);
            return;
        }
        const bool ap_first = memcmp(kBssid, station, 6) < 0, a_first = memcmp(anonce, snonce, 32) < 0;
        Bytes c;
        const auto add = [&c](const uint8_t *p, size_t n) { c.insert(c.end(), p, p + n); };
        add(ap_first ? kBssid : station, 6), add(ap_first ? station : kBssid, 6);
        add(a_first ? anonce : snonce, 32), add(a_first ? snonce : anonce, 32);
        malum::wifi_native::native::kdf_sha256(pmk, "Pairwise key expansion", c.data(), c.size(), ptk, 384);
    }

    AccessPoint() {
        for (int i = 0; i < 32; ++i) {
            pmk[i] = static_cast<uint8_t>(3 * i + 1);
            anonce[i] = static_cast<uint8_t>(100 + i);
        }
    }

    /* a frame onto the card's data ring */
    void send(const Bytes &b) { CHECK(g_fake.receive(kRxqData, b)); }
    void management(uint8_t fc, const Bytes &body) {
        Bytes v = {fc, 0, 0, 0};
        v.insert(v.end(), station, station + 6);
        v.insert(v.end(), kBssid, kBssid + 6);
        v.insert(v.end(), kBssid, kBssid + 6);
        v.insert(v.end(), {0, 0});
        v.insert(v.end(), body.begin(), body.end());
        send(rx_buffer(v, channel, -50));
    }
    /* a translated data frame, encrypted once the station has sent message 4 */
    void ethernet(uint16_t type, const Bytes &body, bool group = false) {
        Bytes f(station, station + 6);
        if (group) f.assign(6, 0xff);
        f.insert(f.end(), kBssid, kBssid + 6);
        f.push_back(static_cast<uint8_t>(type >> 8));
        f.push_back(static_cast<uint8_t>(type));
        f.insert(f.end(), body.begin(), body.end());
        Bytes v = rx_buffer(f, channel, -50, 0x5, 2, kWlanPeer, m4 ? 4 : 0, true, ++pn);
        if (m4 && group) v[6] |= static_cast<uint8_t>(gtk_index << 5);
        send(v);
    }

    /* a QoS data frame as the card hands it over: translated, with the frame control and sequence group */
    void qos(uint16_t sn, uint16_t type, const Bytes &body) {
        Bytes f(station, station + 6);
        f.insert(f.end(), kBssid, kBssid + 6);
        f.push_back(static_cast<uint8_t>(type >> 8));
        f.push_back(static_cast<uint8_t>(type));
        f.insert(f.end(), body.begin(), body.end());
        Bytes v = rx_buffer(f, channel, -50, 0x5 | 1u << 3, 2, kWlanPeer, 4, true, 1000 + sn);
        v[32] = 0x88, v[33] = 0x02; /* group 4 is first: frame control, ..., sequence and QoS control */
        v[40] = static_cast<uint8_t>(sn << 4), v[41] = static_cast<uint8_t>(sn >> 4);
        send(v);
    }
    void addba(uint8_t tid, uint16_t ssn) {
        const uint16_t params = static_cast<uint16_t>(1 | 2 | tid << 2 | 64 << 6);
        management(0xd0, {3, 0, 9, static_cast<uint8_t>(params), static_cast<uint8_t>(params >> 8), 0, 0,
                          static_cast<uint8_t>(ssn << 4), static_cast<uint8_t>(ssn >> 4)});
    }

    void key_message(uint16_t info, const Bytes &key_data, bool with_mic, bool nonce) {
        Bytes e(99, 0);
        e[0] = 2, e[1] = 3, e[4] = 2;
        const size_t body = 95 + key_data.size();
        info = static_cast<uint16_t>((info & ~7u) | version());
        e[2] = static_cast<uint8_t>(body >> 8), e[3] = static_cast<uint8_t>(body);
        e[5] = static_cast<uint8_t>(info >> 8), e[6] = static_cast<uint8_t>(info);
        e[8] = 16;
        ++replay;
        for (int i = 0; i < 8; ++i)
            e[9 + i] = static_cast<uint8_t>(replay >> (56 - 8 * i));
        if (nonce) memcpy(&e[17], anonce, 32);
        e[97] = static_cast<uint8_t>(key_data.size() >> 8), e[98] = static_cast<uint8_t>(key_data.size());
        e.insert(e.end(), key_data.begin(), key_data.end());
        if (with_mic) {
            uint8_t d[16];
            mic(e, d);
            memcpy(&e[81], d, 16);
        }
        ethernet(0x888e, e);
    }
    /* RFC 3394 with the key encryption key */
    Bytes wrapped(bool with_rsn) {
        Bytes p = with_rsn ? element(48, sae_password || offers_sae ? rsn_body({2, 8}, 0x80) : rsn_body({2}))
                           : Bytes();
        if (with_rsn && has_rsnxe) p.insert(p.end(), {244, 1, 0x20}); /* as in the beacon */
        if (sae_password) p.insert(p.end(), {0xdd, 28, 0, 15, 172, 9, 4, 0}), p.insert(p.end(), 6 + 16, 5);
        p.insert(p.end(), {0xdd, 22, 0, 15, 172, 1, gtk_index, 0});
        p.insert(p.end(), gtk, gtk + 16);
        if (p.size() % 8) {
            p.push_back(0xdd);
            while (p.size() % 8)
                p.push_back(0);
        }
        const size_t n = p.size() / 8;
        Bytes c(8, 0xa6);
        c.insert(c.end(), p.begin(), p.end());
        for (unsigned j = 0; j < 6; ++j)
            for (size_t i = 1; i <= n; ++i) {
                uint8_t in[16], out[16];
                memcpy(in, c.data(), 8);
                memcpy(in + 8, c.data() + 8 * i, 8);
                aes128_encrypt_block(ptk + 16, in, out);
                memcpy(c.data(), out, 8);
                c[7] ^= static_cast<uint8_t>(n * j + i);
                memcpy(c.data() + 8 * i, out + 8, 8);
            }
        return c;
    }
    bool mic_ok(const Bytes &f) {
        Bytes e(f.begin() + 14, f.end());
        uint8_t got[16], d[16];
        memcpy(got, &e[81], 16);
        memset(&e[81], 0, 16);
        mic(e, d);
        return !memcmp(got, d, 16);
    }
    void message1() { key_message(0x008a, {}, false, true); }
    void group_message() { key_message(0x1382, wrapped(false), true, false); }

    /* a frame the station queued */
    void take(const Bytes &f, bool protect) {
        if (f.size() >= 24 && f[1] == 0 && (f[0] == 0xb0 || f[0] == 0x00 || f[0] == 0xc0)) {
            memcpy(station, f.data() + 10, 6);
            if (f[0] == 0xc0) ++deauths;
            if (f[0] == 0xb0) {
                ++auths;
                if (sae_password)
                    sae_message(f);
                else if (!silent_auth)
                    management(0xb0, {0, 0, 2, 0, static_cast<uint8_t>(auth_status), 0});
            }
            if (f[0] == 0x00) {
                m4 = 0;
                assocs.push_back(f);
                Bytes answer = {0x11, 0, 0, 0, 3, 0xc0};
                if (ht) {
                    Bytes e = element(45, Bytes(26, 0));
                    answer.insert(answer.end(), e.begin(), e.end());
                    e = element(221, {0x00, 0x50, 0xf2, 2, 1,    1,    0,    0, 0x03, 0xa4, 0,    0,
                                      0x27, 0xa4, 0,    0, 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0});
                    answer.insert(answer.end(), e.begin(), e.end());
                }
                management(0x10, answer);
                message1();
            }
            return;
        }
        if (f.size() >= 24 && f[0] == 0xd0 && f[1] == 0) {
            actions.push_back(f);
            return;
        }
        CHECK(f.size() >= 14);
        if (f[12] != 0x88 || f[13] != 0x8e) {
            data.push_back(f);
            data_protected.push_back(protect);
            return;
        }
        CHECK(f.size() >= 14 + 99);
        const uint16_t info = static_cast<uint16_t>(f[19] << 8 | f[20]);
        if (info == (0x0108 | version())) { /* message 2: its nonce completes the pairwise key */
            ++m2;
            derive(f.data() + 14 + 17);
            if (silent_m2) return;
            if (!mic_ok(f)) { /* another password: what a real access point does */
                management(0xc0, {15, 0});
                return;
            }
            key_message(0x13ca, wrapped(true), true, true);
        } else if (info == (0x0308 | version())) {
            CHECK(mic_ok(f));
            ++m4;
        } else if (info == (0x0300 | version())) {
            CHECK(mic_ok(f) && protect);
            ++g2;
        }
    }
};
AccessPoint g_ap;

void transmitted(uint32_t q, const Bytes &d) {
    CHECK(q == kTxqBand0);
    const uint32_t pa = Fake::le32(&d[40]), len = (d[44] | d[45] << 8) & 0xfff;
    const uint8_t *p = g_fake.at(pa, len);
    const Bytes frame(p, p + len);
    const bool protect = d[12] & 2;
    Bytes done; /* "that one is done" */
    word(done, 12 | 1u << 16 | 6u << 27), word(done, 4u << 16);
    word(done, static_cast<uint32_t>(d[32] | (d[33] & 0x7f) << 8) | 0x7fffu << 15);
    CHECK(g_fake.receive(kRxqMcu, done));
    g_ap.take(frame, protect);
}

void command(const Bytes &m) {
    const uint16_t cid = static_cast<uint16_t>(m[34] | m[35] << 8);
    const Bytes p(m.begin() + kUniHeader, m.end());
    g_fake.event(m[39], {static_cast<uint8_t>(cid), 0, 0, 0, 0, 0, 0, 0});
    if (cid == kUniDevInfo) g_interfaces.push_back(p);
    if (cid == kUniStaRec) g_stations.push_back(p);
    if (cid == kUniBssInfo) g_bsses.push_back(p);
    if (cid == kUniRoc && p[4] == 0) { /* the channel is granted */
        Bytes e(kEventHeader + 28, 0);
        e[kEventEid] = kEventRoc;
        e[kEventHeader + 9] = kRocToken;
        CHECK(g_fake.receive(kRxqMcu, e));
    }
    if (cid != kUniScan) return;
    if (p[4] == 2) { /* cancel */
        ++g_cancels;
        scan_done();
        return;
    }
    ++g_scans;
    for (size_t at = 4; at + 4 <= p.size(); at += p[at + 2] | p[at + 3] << 8) {
        if (p[at] != 12) continue;
        const uint8_t band = p[at + 8];
        if (band == 3) {
            g_six.clear();
            for (unsigned i = 0; i < p[at + 5]; ++i)
                g_six.push_back(p[at + 9 + 2 * i]);
        }
        for (unsigned i = 0; i < p[at + 5]; ++i) {
            const uint8_t number = p[at + 9 + 2 * i];
            for (const auto &a : g_air)
                if (a.channel == number && (a.channel > 14) == (band == 2))
                    CHECK(g_fake.receive(kRxqData, rx_buffer(a.frame, a.channel, a.dbm)));
        }
    }
    if (!g_hold_scan) scan_done();
}

} // namespace card

namespace malum::bt_usb {
bt_wlan_gate::Bt gate_phase() noexcept {
    return bt_wlan_gate::Bt::kOff;
}
} // namespace malum::bt_usb

namespace malum::q8b_wifi_hw {

bool open_card(mt7925::Io &io) noexcept {
    card::g_fake.on_uni = card::command;
    card::g_fake.on_tx = card::transmitted;
    card::g_fake.reg[0xf0140] = kWfsysResetB | kWfsysInitDone;
    io = {&card::g_fake, rd, wr, card::wait_us, nullptr, 0x200000};
    return true;
}
bool state_readable(const mt7925::Io &) noexcept {
    return true;
}
bool stage(const char *, mt7925::Err e) noexcept {
    return e == mt7925::Err::kOk;
}
bool bring_up(mt7925::Dev &dev, mt7925::Io &io, mt7925::Capability &cap, const uint8_t *address, bool,
              mt7925::Country country) noexcept {
    card::g_starts.push_back({Bytes(address, address + 6), country});
    static mt7925::Work work;
    dev.work = &work;
    dev.io = io;
    dev.pool = {card::g_fake.mem.data(), kPa, kPoolBytes};
    card::g_master = true;
    if (card::g_bring_up_fails) return false;
    cap.has_5ghz = 1;
    cap.has_6ghz = 1;
    return mt7925::wfsys_reset(dev.io) == mt7925::Err::kOk && mt7925::dma_start(dev) == mt7925::Err::kOk &&
           mt7925::add_interface(dev, address) == mt7925::Err::kOk;
}
mt7925::Country country_argument() noexcept {
    return mt7925::Country::kGermany;
}
bool mastering() noexcept {
    return card::g_master;
}
void master_off(const mt7925::Io &) noexcept {
    card::g_master = false;
    ++card::g_master_offs;
}

} // namespace malum::q8b_wifi_hw

/* The access point's port, for a worker that lends the card: the test asks, the worker answers. */
namespace malum::q8b_wifi_net {

mt7925::Ap *g_offered = nullptr;
std::atomic<Ask> g_ask{Ask::kNone};
std::atomic<int> g_begun{0}, g_served{0}, g_ended{0};
std::atomic<bool> g_ready{false};

bool offer(mt7925::Ap &ap, mt7925::Country country) noexcept {
    CHECK(country == mt7925::Country::kGermany);
    g_offered = &ap;
    return true;
}
Ask asked() noexcept {
    return g_ask;
}
bool begin(bool card_ready) noexcept {
    g_ready = card_ready;
    g_ask = Ask::kNone;
    ++g_begun;
    return card_ready;
}
bool serve() noexcept {
    if (g_ask != Ask::kNone) return false;
    ++g_served;
    kpi_IOSleep(1);
    return true;
}
void end() noexcept {
    if (g_ask == Ask::kStop) g_ask = Ask::kNone;
    ++g_ended;
}

} // namespace malum::q8b_wifi_net
