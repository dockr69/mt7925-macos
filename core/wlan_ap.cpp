/* See wlan_ap.hpp. */
#include "wlan_ap.hpp"

namespace malum::wlan {

namespace {

constexpr uint8_t kSsid = 0, kRates = 1, kMoreRates = 50, kRsn = 48, kVendor = 221, kHtCapability = 45,
                  kHtOperation = 61, kVhtCapability = 191, kVhtOperation = 192, kCountry = 7;

bool same(const uint8_t *a, const uint8_t *b, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return false;
    return true;
}

struct Out {
    uint8_t *p;
    uint32_t at;
    void byte(uint32_t v) noexcept { p[at++] = static_cast<uint8_t>(v); }
    void element(uint8_t id, const uint8_t *body, uint32_t n) noexcept {
        byte(id), byte(n);
        for (uint32_t i = 0; i < n; ++i)
            byte(body[i]);
    }
};

/* From an access point to one station: both its addresses are the network's. */
Out answer(uint8_t *out, uint8_t kind, const uint8_t own[6], const uint8_t to[6]) noexcept {
    Out o{out, 0};
    o.byte(kind), o.byte(0), o.byte(0), o.byte(0);
    const uint8_t *const addresses[] = {to, own, own};
    for (const uint8_t *a : addresses)
        for (int i = 0; i < 6; ++i)
            o.byte(a[i]);
    o.byte(0), o.byte(0);
    return o;
}
void two(Out &o, uint32_t v) noexcept {
    o.byte(v), o.byte(v >> 8);
}

/* basic rates with the high bit: 1, 2, 5.5, 11 at 2.4 GHz; 6, 12, 24 at 5 GHz */
constexpr uint8_t k2g[] = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24},
                  k2gMore[] = {0x30, 0x48, 0x60, 0x6c};
constexpr uint8_t k5g[] = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
/* WMM with 802.11's usual parameters for an access point's stations */
constexpr uint8_t kWmm[] = {0x00, 0x50, 0xf2, 2, 1,    1,    0,    0, 0x03, 0xa4, 0,    0,
                            0x27, 0xa4, 0,    0, 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0};

bool wide(const ApNetwork &n) noexcept {
    return n.ht && n.band == kBand5g;
}

/* What our own station says of itself (wlan_frames.cpp): short guard interval, no power saving of streams, MCS 0 to
 * 15, A-MPDU up to 32 KiB with 2 us between frames, in 80 MHz also 40 MHz with its short guard interval and LDPC; and
 * the network's channel, where the second 20 MHz lie (1 above, 3 below) and that stations may use them. */
void add_ht(Out &o, const ApNetwork &n) noexcept {
    uint8_t cap[26] = {0x2c, 0, 0x12, 0xff, 0xff}, operation[22] = {n.channel};
    if (wide(n)) {
        cap[0] |= 0x43;
        operation[1] = static_cast<uint8_t>(4u | (n.channel % 8 == 4 ? 1u : 3u));
    }
    o.element(kHtCapability, cap, sizeof(cap));
    o.element(kHtOperation, operation, sizeof(operation));
}
/* 802.11ac as our station has it: LDPC, short guard interval at 80 MHz, A-MPDU up to 32 KiB, two streams with MCS 0
 * to 9. Every station must know MCS 0 to 7 with one stream. */
void add_vht(Out &o) noexcept {
    static constexpr uint8_t kCap[12] = {0x30, 0, 0, 0x01, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0},
                             kOperation[5] = {1, kApCentre80, 0, 0xfc, 0xff};
    o.element(kVhtCapability, kCap, sizeof(kCap));
    o.element(kVhtOperation, kOperation, sizeof(kOperation));
}

} // namespace

bool ap_valid(const ApNetwork &n) noexcept {
    if (!n.ssid_len || n.ssid_len > sizeof(n.ssid) || n.interval < 20 || n.interval > 1000 || !n.dtim)
        return false;
    if (n.band == kBand2g) return n.channel >= 1 && n.channel <= 13;
    /* 52 to 144 need radar detection, which this driver does not have */
    return n.band == kBand5g && n.country[0] && n.country[1] && n.channel % 4 == 0 && n.channel >= 36 &&
           n.channel <= 48;
}

uint32_t build_beacon_body(uint8_t *out, const ApNetwork &n, uint32_t &tim_at) noexcept {
    if (!ap_valid(n)) return 0;
    const bool g = n.band == kBand2g;
    Out o{out, 0};
    o.byte(g ? 0x11 | 0x20 : 0x11),
        o.byte(g ? 0x04 : 0x00); /* an ESS with privacy; short preamble, short slots */
    o.element(0, n.ssid, n.ssid_len);
    o.element(1, g ? k2g : k5g, 8);
    if (g) o.element(3, &n.channel, 1);
    tim_at = o.at;
    const uint8_t tim[] = {0, n.dtim, 0, 0};
    o.element(5, tim, sizeof(tim));
    if (!g) { /* indoors or out; the four channels from 36 on, 23 dBm */
        const uint8_t country[] = {
            static_cast<uint8_t>(n.country[0]), static_cast<uint8_t>(n.country[1]), ' ', 36, 4, 23};
        o.element(kCountry, country, sizeof(country));
    } else {
        const uint8_t erp = 0;
        o.element(42, &erp, 1);
        o.element(50, k2gMore, sizeof(k2gMore));
    }
    o.at += build_rsn(out + o.at);
    if (n.ht) add_ht(o, n);
    if (wide(n)) add_vht(o);
    o.element(221, kWmm, sizeof(kWmm));
    return o.at;
}

Request parse_request(const uint8_t *f, uint32_t len, const uint8_t own[6], const ApNetwork &net) noexcept {
    constexpr Request kNothing{};
    static constexpr uint8_t kAll[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (len < kMacHeader || (f[0] & 0x0f) || f[1] & 0x47)
        return kNothing; /* management; no DS, no piece, clear */
    const uint32_t kind = f[0] >> 4;
    const bool to_all = same(f + 4, kAll, 6);
    if (!(same(f + 4, own, 6) || (kind == 4 && to_all)) || f[10] & 1 || same(f + 10, own, 6)) return kNothing;
    if (!same(f + 16, own, 6) && !(kind == 4 && same(f + 16, kAll, 6))) return kNothing;
    Request r{};
    for (int i = 0; i < 6; ++i)
        r.from[i] = f[10 + i];
    const uint8_t *const body = f + kMacHeader;
    const uint32_t size = len - kMacHeader;
    const auto word = [body](uint32_t at) { return static_cast<uint16_t>(body[at] | body[at + 1] << 8); };
    uint32_t n = 0;
    if (kind == 4) {
        const uint8_t *const name = find_element(body, size, kSsid, n);
        if (!name || (n && (n != net.ssid_len || !same(name, net.ssid, n)))) return kNothing;
        r.kind = Ask::kProbe;
    } else if (kind == 11) {
        if (size < 6 || word(4)) return kNothing;
        r.algorithm = word(0), r.sequence = word(2);
        r.kind = Ask::kAuth;
    } else if (kind == 0 || kind == 2) { /* association; reassociation with the old network's address */
        const uint32_t fixed = kind ? 10 : 4;
        if (size < fixed) return kNothing;
        const uint8_t *const ies = body + fixed;
        const uint32_t left = size - fixed;
        const uint8_t *const name = find_element(ies, left, kSsid, n);
        if (!name || n != net.ssid_len || !same(name, net.ssid, n)) return kNothing;
        r.capability = word(0);
        static constexpr uint8_t kLists[] = {kRates, kMoreRates};
        for (const uint8_t id : kLists) {
            static constexpr uint8_t kTable[] = {2, 4, 11, 22, 0, 0, 12, 18, 24, 36, 48, 72, 96, 108};
            const uint8_t *const rates = find_element(ies, left, id, n);
            for (uint32_t i = 0; rates && i < n; ++i)
                for (uint32_t k = 0; k < sizeof(kTable); ++k)
                    if (kTable[k] && (rates[i] & 0x7f) == kTable[k])
                        r.rates |= static_cast<uint16_t>(1u << k);
        }
        const uint8_t *const rsn = find_element(ies, left, kRsn, n);
        if (rsn && n + 2 <= sizeof(r.rsn)) {
            r.rsn_len = static_cast<uint8_t>(n + 2);
            for (uint32_t i = 0; i < r.rsn_len; ++i)
                r.rsn[i] = rsn[static_cast<int32_t>(i) - 2];
        }
        for (uint32_t at = 0; at + 2 <= left && at + 2 + ies[at + 1] <= left; at += 2u + ies[at + 1])
            if (ies[at] == kVendor && ies[at + 1] >= 5 && same(ies + at + 2, kWmm, 4)) r.wmm = true;
        const uint8_t *const ht = find_element(ies, left, kHtCapability, n);
        if (net.ht && r.wmm && ht && n >= 26) {
            r.ht = true;
            r.ht_capability = static_cast<uint16_t>(ht[0] | ht[1] << 8);
            r.ht_ampdu = ht[2], r.ht_mcs[0] = ht[3], r.ht_mcs[1] = ht[4];
            const uint8_t *const vht = find_element(ies, left, kVhtCapability, n);
            if (wide(net) && vht && n >= 12) {
                r.vht = true;
                r.vht_capability =
                    vht[0] | uint32_t(vht[1]) << 8 | uint32_t(vht[2]) << 16 | uint32_t(vht[3]) << 24;
                r.vht_rx_map = static_cast<uint16_t>(vht[4] | vht[5] << 8);
                r.vht_tx_map = static_cast<uint16_t>(vht[8] | vht[9] << 8);
            }
        }
        r.kind = Ask::kAssoc;
    } else if (kind == 10 || kind == 12) {
        r.kind = Ask::kLeave;
    } else if (kind == 13 && size >= 6 && body[0] == 3) { /* block ack; no A-MSDU, immediate */
        const auto parameters = [&r](uint16_t v) {
            r.tid = (v >> 2) & 15u, r.size = v >> 6;
            return (v & 2u) != 0;
        };
        if (body[1] == 0 && size >= 9 && parameters(word(3))) {
            r.dialog = body[2], r.ssn = word(7) >> 4;
            r.kind = Ask::kAddba;
        } else if (body[1] == 1 && size >= 9) {
            r.dialog = body[2], r.status = word(3);
            if (!parameters(word(5)) && !r.status) r.status = kStatusRefused;
            r.kind = Ask::kAddbaAnswer;
        } else if (body[1] == 2) {
            r.initiator = word(2) & 0x800u, r.tid = static_cast<uint8_t>(word(2) >> 12);
            r.kind = Ask::kDelba;
        }
    }
    return r.kind == Ask::kNone ? kNothing : r;
}

uint16_t judge_association(const Request &r, const ApNetwork &net) noexcept {
    const uint16_t needed = net.band == kBand2g ? 0x000f : 0x0540; /* our basic rates */
    if ((r.rates & needed) != needed) return kStatusRates;
    Rsn rsn{};
    if (r.rsn_len < 2 || !parse_rsn(r.rsn + 2, r.rsn_len - 2u, rsn)) return kStatusBadRsn;
    if (rsn.group != kCipherCcmp) return kStatusGroupCipher;
    if (rsn.pairwise != 1u << kCipherCcmp) return kStatusPairwiseCipher;
    if (rsn.akm != kAkmPsk) return kStatusAkm;
    return kStatusOk;
}

uint32_t build_probe_answer(uint8_t *out, const ApNetwork &net, const uint8_t own[6],
                            const uint8_t to[6]) noexcept {
    uint8_t body[kApBodyMax];
    uint32_t tim = 0;
    const uint32_t n = build_beacon_body(body, net, tim);
    if (!n) return 0;
    Out o = answer(out, 0x50, own, to);
    for (int i = 0; i < 8; ++i)
        o.byte(0); /* the card fills the time in */
    two(o, net.interval);
    for (uint32_t i = 0; i < n; ++i) /* the beacon without its TIM */
        if (i < tim || i >= tim + 6) o.byte(body[i]);
    return o.at;
}

uint32_t build_auth_answer(uint8_t *out, const uint8_t own[6], const uint8_t to[6],
                           uint16_t status) noexcept {
    Out o = answer(out, 0xb0, own, to);
    two(o, 0), two(o, 2), two(o, status); /* open system, second of two */
    return o.at;
}

uint32_t build_assoc_answer(uint8_t *out, const ApNetwork &net, const uint8_t own[6], const uint8_t to[6],
                            uint16_t status, uint16_t aid, bool wmm, bool ht, bool vht) noexcept {
    const bool g = net.band == kBand2g;
    Out o = answer(out, 0x10, own, to);
    two(o, g ? 0x0431 : 0x0011), two(o, status), two(o, status ? 0 : aid | 0xc000);
    o.element(kRates, g ? k2g : k5g, 8);
    if (g) o.element(kMoreRates, k2gMore, sizeof(k2gMore));
    if (ht) add_ht(o, net);
    if (vht) add_vht(o);
    if (wmm) o.element(kVendor, kWmm, sizeof(kWmm));
    return o.at;
}

void ap_rsn(uint8_t *out) noexcept {
    (void)build_rsn(out);
}

namespace {
constexpr uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
}

uint32_t group_frame(uint8_t *out, uint32_t cap, const uint8_t own[6], const uint8_t *eth,
                     uint32_t len) noexcept {
    if (len < kEthHeader || (uint32_t(eth[12]) << 8 | eth[13]) < 0x600u) return 0;
    const uint32_t body = len - 12; /* from the type on */
    if (cap < kMacHeader + sizeof(kSnap) || body > cap - kMacHeader - sizeof(kSnap)) return 0;
    Out o{out, 0};
    o.byte(0x08), o.byte(0x42), o.byte(0), o.byte(0); /* data, from the DS, protected */
    const uint8_t *const addresses[] = {eth, own, eth + 6};
    for (const uint8_t *a : addresses)
        for (int i = 0; i < 6; ++i)
            o.byte(a[i]);
    o.byte(0), o.byte(0); /* the card numbers it */
    for (const uint8_t b : kSnap)
        o.byte(b);
    for (uint32_t i = 0; i < body; ++i)
        o.byte(eth[12 + i]);
    return o.at;
}

uint32_t station_to_ethernet(const uint8_t *f, uint32_t len, const uint8_t own[6], uint8_t *out,
                             uint32_t cap) noexcept {
    if (len < kMacHeader || (f[0] & 0x4c) != 0x08) return 0;                       /* data with a body */
    if ((f[1] & 0x07) != 0x01 || (f[22] & 0x0f) || !same(f + 4, own, 6)) return 0; /* to the DS, whole */
    uint32_t at = kMacHeader;
    if (f[0] & 0x80) {
        if (len - at < 2 || (f[at] & 0x80)) return 0;
        at += 2;
        if (f[1] & 0x80) at += 4; /* HT control */
    }
    if (f[1] & 0x40) at += 8; /* a CCMP header the card left in */
    if (len < at || len - at < 8 || !same(f + at, kSnap, 6)) return 0;
    const uint32_t body = len - at - 6; /* from the type on */
    if (cap < 12 || body > cap - 12) return 0;
    Out o{out, 0};
    const uint8_t *const addresses[] = {f + 16, f + 10}; /* to, from */
    for (const uint8_t *a : addresses)
        for (int i = 0; i < 6; ++i)
            o.byte(a[i]);
    for (uint32_t i = 0; i < body; ++i)
        o.byte(f[at + 6 + i]);
    return o.at;
}

} // namespace malum::wlan
