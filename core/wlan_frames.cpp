/* See wlan_frames.hpp. */
#include "wlan_frames.hpp"

namespace malum::wlan {

namespace {

constexpr uint8_t kIeHtCapability = 45, kIeRsnxe = 244, kCategoryBlockAck = 3, kCategorySaQuery = 8;
constexpr uint8_t kIeSsid = 0, kIeDsParams = 3, kIeRsn = 48, kIeHtOperation = 61, kIeVendor = 221, kIeTim = 5,
                  kIeVhtCapability = 191, kIeVhtOperation = 192, kIeExtension = 255, kExtHeCapability = 35,
                  kExtHeOperation = 36, kExtHe6gCapability = 59, kExtEhtOperation = 106,
                  kExtEhtCapability = 108;
/* HE PHY capabilities, first byte: 40 and 80 MHz, and 160 MHz, above 2.4 GHz */
constexpr uint8_t kHe80 = 1u << 2, kHe160 = 1u << 3;
constexpr uint16_t kHt40 = 1u << 1, kHtShortGuard40 = 1u << 6, kHtLdpc = 1u << 0;
constexpr uint16_t kCapPrivacy = 1u << 4;

uint32_t le16(const uint8_t *p) noexcept {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8;
}
bool rsn_oui(const uint8_t *p) noexcept {
    return p[0] == 0x00 && p[1] == 0x0f && p[2] == 0xac;
}
void copy(uint8_t *to, const uint8_t *from, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        to[i] = from[i];
}

/* A count and that many 4-byte suites at `at`: the known types as bits. */
bool suites(const uint8_t *body, uint32_t len, uint32_t &at, uint32_t &bits) noexcept {
    if (len - at < 2) return false;
    const uint32_t n = le16(body + at);
    at += 2;
    if (n > (len - at) / 4) return false;
    for (uint32_t i = 0; i < n; ++i, at += 4)
        if (rsn_oui(body + at) && body[at + 3] < 32) bits |= 1u << body[at + 3];
    return true;
}

Security classify(const Bss &b, bool wpa1) noexcept {
    if (b.rsn.present) {
        const bool psk = b.rsn.akm & (kAkmPsk | kAkmPskSha256 | kAkmFtPsk), sae = b.rsn.akm & (kAkmSae | kAkmSaeExt);
        if (psk && sae) return Security::kWpa2Wpa3;
        if (sae) return Security::kWpa3Sae;
        if (psk) return Security::kWpa2Psk;
        if (b.rsn.akm & kAkm8021x) return Security::k8021x;
        if (b.rsn.akm & kAkmOwe) return Security::kOwe;
        return Security::kOther;
    }
    if (wpa1) return Security::kWpa;
    return b.capability & kCapPrivacy ? Security::kWep : Security::kOpen;
}

} // namespace

const char *security_name(Security s) noexcept {
    switch (s) {
    case Security::kOpen: return "open";
    case Security::kWep: return "WEP";
    case Security::kWpa: return "WPA";
    case Security::kWpa2Psk: return "WPA2-PSK";
    case Security::kWpa3Sae: return "WPA3-SAE";
    case Security::kWpa2Wpa3: return "WPA2/WPA3";
    case Security::k8021x: return "802.1X";
    case Security::kOwe: return "OWE";
    case Security::kOther: break;
    }
    return "other";
}

const uint8_t *find_element(const uint8_t *ies, uint32_t size, uint8_t id, uint32_t &len) noexcept {
    for (uint32_t at = 0; size - at >= 2;) {
        const uint32_t n = ies[at + 1];
        if (n > size - at - 2) break;
        if (ies[at] == id) {
            len = n;
            return ies + at + 2;
        }
        at += 2 + n;
    }
    len = 0;
    return nullptr;
}

const uint8_t *find_extension(const uint8_t *ies, uint32_t size, uint8_t ext, uint32_t &len) noexcept {
    for (uint32_t at = 0; at < size;) {
        const uint8_t *const e = find_element(ies + at, size - at, kIeExtension, len);
        if (!e) break;
        if (len && e[0] == ext) {
            --len;
            return e + 1;
        }
        at = static_cast<uint32_t>(e - ies) + len;
    }
    len = 0;
    return nullptr;
}

bool parse_rsn(const uint8_t *body, uint32_t len, Rsn &rsn) noexcept {
    rsn = {};
    /* everything after the version is optional; the defaults are CCMP and 802.1X */
    if (len < 2 || le16(body) != 1) return false;
    rsn.present = true;
    rsn.group = kCipherCcmp;
    rsn.pairwise = 1u << kCipherCcmp;
    rsn.akm = kAkm8021x;
    uint32_t at = 2;
    if (at == len) return true;
    if (len - at < 4) return false;
    rsn.group = rsn_oui(body + at) ? body[at + 3] : 0;
    at += 4;
    if (at == len) return true;
    rsn.pairwise = 0;
    if (!suites(body, len, at, rsn.pairwise)) return false;
    if (at == len) return true;
    rsn.akm = 0;
    if (!suites(body, len, at, rsn.akm)) return false;
    if (len - at >= 2) rsn.capabilities = static_cast<uint16_t>(le16(body + at));
    return true;
}

namespace {

/* HE capabilities (802.11-2024 9.4.2.248) and HE operation (9.4.2.249). */
void find_he(const uint8_t *ies, uint32_t size, Bss &bss) noexcept {
    uint32_t n = 0;
    const uint8_t *const cap = find_extension(ies, size, kExtHeCapability, n);
    if (!cap || n < 21) return;
    const bool full = cap[6] & kHe160;
    if (full && n < 25) return;
    copy(bss.he_mac, cap, 6);
    copy(bss.he_phy, cap + 6, 11);
    bss.he_rx_80 = static_cast<uint16_t>(le16(cap + 17));
    bss.he_rx_160 = full ? static_cast<uint16_t>(le16(cap + 21)) : 0xffff;
    const uint8_t *const op = find_extension(ies, size, kExtHeOperation, n);
    if (!op || n < 6) return;
    bss.he = true;
    bss.he_packet_extension = op[0] & 7u;
    bss.he_rts_threshold = static_cast<uint16_t>((le16(op) >> 4) & 0x3ffu);
    bss.he_color = op[3] & 0x80u ? 0 : op[3] & 0x3fu; /* bit 7: colours are off */
}

/* EHT capabilities and operation (802.11be 9.4.2.313 and 9.4.2.311) of an access point with 802.11ax. */
void find_eht(const uint8_t *ies, uint32_t size, Bss &bss) noexcept {
    uint32_t n = 0;
    const uint8_t *const cap = find_extension(ies, size, kExtEhtCapability, n);
    const bool full = bss.he_phy[0] & kHe160;
    if (!cap || n < (full ? 17u : 14u)) return;
    copy(bss.eht_mac, cap, 2);
    copy(bss.eht_phy, cap + 2, 9);
    copy(bss.eht_80, cap + 11, 3);
    if (full) copy(bss.eht_160, cap + 14, 3);
    const uint8_t *const op = find_extension(ies, size, kExtEhtOperation, n);
    if (!op || n < 5) return;
    /* bit 0: control and two centres follow, bit 1: and the map of the channels left out */
    if ((op[0] & 3u) == 3 && (n < 10 || le16(op + 8))) return;
    bss.eht = true;
}

/* The 6 GHz part of the HE operation element (802.11-2024 9.4.2.249): primary channel, control, and the centres of
 * the 80 MHz and of the 160 MHz channel. Null: none. */
const uint8_t *six_operation(const uint8_t *ies, uint32_t size) noexcept {
    uint32_t n = 0;
    const uint8_t *const op = find_extension(ies, size, kExtHeOperation, n);
    if (!op || n < 6) return nullptr;
    const uint32_t params = le16(op) | uint32_t(op[2]) << 16;
    const uint32_t skip = 6u + (params & (1u << 14) ? 3u : 0u) + (params & (1u << 15) ? 1u : 0u);
    return (params & (1u << 17)) && n >= skip + 5u ? op + skip : nullptr;
}

/* Whether a channel of `span` channel numbers around `centre` holds the 20 MHz channel `primary`. */
bool holds(uint32_t centre, uint32_t primary, uint32_t span) noexcept {
    const uint32_t apart = centre > primary ? centre - primary : primary - centre;
    return centre && apart < span / 2 && (apart & 3u) == 2;
}

/* IEEE 802.11-2020 9.4.2.56 (HT operation), 9.4.2.158 (VHT operation) and table 11-23. Channel numbers count in
 * 5 MHz. 40 MHz at 2.4 GHz is left out: it takes most of that band. */
void find_width(const uint8_t *ies, uint32_t size, Bss &bss) noexcept {
    bss.width = Width::k20;
    bss.centre = bss.channel;
    uint32_t n = 0;
    const uint8_t *op = find_element(ies, size, kIeHtOperation, n);
    if (!op || n < 2 || op[0] != bss.channel || bss.channel < 36 || !(bss.ht_capability & kHt40)) return;
    const uint32_t side = op[1] & 3u;
    if (!(op[1] & 4u) || (side != 1 && side != 3)) return;
    const uint32_t centre = side == 1 ? bss.channel + 2u : bss.channel - 2u;
    /* the pairs start at 36 and at 149: 36+40, 44+48, ..., 149+153 */
    const uint32_t lower = centre - 2u;
    if ((lower - (lower >= 149 ? 149u : 36u)) % 8u) return;
    bss.width = Width::k40;
    bss.centre = static_cast<uint8_t>(centre);
    const uint8_t *const vht = bss.vht ? find_element(ies, size, kIeVhtOperation, n) : nullptr;
    if (!vht || n < 5) return;
    const uint32_t first = vht[1], second = vht[2], apart = first > second ? first - second : second - first;
    if (vht[0] == 1 && holds(first, bss.channel, 16)) {
        const bool wide = second && apart == 8 && holds(second, bss.channel, 32);
        bss.width = wide ? Width::k160 : Width::k80;
        bss.centre = vht[wide ? 2 : 1];
    } else if (vht[0] == 2 && holds(first, bss.channel, 32)) {
        bss.width = Width::k160;
        bss.centre = vht[1];
    }
}

void find_six(const uint8_t *ies, uint32_t size, Bss &bss) noexcept {
    uint32_t n = 0;
    const uint8_t *const cap = find_extension(ies, size, kExtHe6gCapability, n);
    const uint8_t *const op = six_operation(ies, size);
    if (!cap || n < 2 || !op || op[0] != bss.channel || (bss.channel & 3u) != 1) return;
    find_he(ies, size, bss);
    if (!bss.he) return;
    bss.six = true;
    bss.six_capability = static_cast<uint16_t>(le16(cap));
    const uint32_t width = op[1] & 3u;
    if (width == 1 && holds(op[2], bss.channel, 8)) {
        bss.width = Width::k40, bss.centre = op[2];
    } else if (width >= 2 && holds(op[2], bss.channel, 16)) {
        const bool full = width == 3 && holds(op[3], bss.channel, 32) && (bss.he_phy[0] & kHe160);
        bss.width = full ? Width::k160 : Width::k80;
        bss.centre = op[full ? 3 : 2];
    }
}

} // namespace

void narrow(Bss &bss) noexcept {
    bss.width = Width::k20;
    bss.centre = bss.channel;
    bss.vht = bss.he = bss.eht = false;
}

uint32_t link_mbps(Width width, bool vht, bool he, bool eht) noexcept {
    static constexpr uint16_t kHt[] = {144, 300, 300, 300}, kVht[] = {173, 400, 866, 1733},
                              kHe[] = {286, 573, 1201, 2401}, kEht[] = {344, 688, 1441, 2882};
    return (eht ? kEht : he ? kHe : vht ? kVht : kHt)[static_cast<uint8_t>(width)];
}

bool parse_beacon(const uint8_t *frame, uint32_t len, Bss &bss) noexcept {
    bss = {};
    if (len < kMacHeader + kBeaconFixed || (frame[0] != 0x80 && frame[0] != 0x50)) return false;
    copy(bss.bssid, frame + 16, 6);
    bss.interval = static_cast<uint16_t>(le16(frame + kMacHeader + 8));
    bss.capability = static_cast<uint16_t>(le16(frame + kMacHeader + 10));
    const uint8_t *ies = frame + kMacHeader + kBeaconFixed;
    const uint32_t size = len - kMacHeader - kBeaconFixed;
    uint32_t n = 0;

    const uint8_t *e = find_element(ies, size, kIeSsid, n);
    if (e && n <= sizeof(bss.ssid)) {
        copy(bss.ssid, e, n);
        bss.ssid_len = static_cast<uint8_t>(n);
    }
    if ((e = find_element(ies, size, kIeDsParams, n)) && n >= 1)
        bss.channel = e[0];
    else if ((e = find_element(ies, size, kIeHtOperation, n)) && n >= 1)
        bss.channel = e[0];
    else if ((e = six_operation(ies, size)))
        bss.channel = e[0];

    bool wpa1 = false, bad_rsn = false, seen_rsn = false;
    for (uint32_t at = 0; size - at >= 2;) {
        const uint32_t id = ies[at], bytes = ies[at + 1];
        if (bytes > size - at - 2) break;
        const uint8_t *body = ies + at + 2;
        if (id == kIeRsn &&
            !seen_rsn) { /* only the first: what is judged has to be what the handshake compares */
            seen_rsn = true;
            bad_rsn = !parse_rsn(body, bytes, bss.rsn);
            if (bytes + 2 <= kRsnMax) {
                copy(bss.rsn_element, ies + at, bytes + 2);
                bss.rsn_len = static_cast<uint8_t>(bytes + 2);
            }
        }
        if (id == kIeVendor && bytes >= 4 && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xf2 && body[3] == 1)
            wpa1 = true;
        if (id == kIeVendor && bytes >= 5 && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xf2 &&
            body[3] == 2 && (body[4] == 0 || body[4] == 1)) /* WMM information or parameters */
            bss.wmm = true;
        at += 2 + bytes;
    }
    if ((e = find_element(ies, size, kIeHtCapability, n)) && n >= 26) {
        bss.ht = true;
        bss.ht_capability = static_cast<uint16_t>(le16(e));
        bss.ht_ampdu = e[2];
        bss.ht_mcs[0] = e[3], bss.ht_mcs[1] = e[4];
    }
    /* some access points offer VHT rates at 2.4 GHz too, which no standard describes */
    if (bss.ht && bss.channel >= 36 && (e = find_element(ies, size, kIeVhtCapability, n)) && n >= 12) {
        bss.vht = true;
        bss.vht_capability = le16(e) | le16(e + 2) << 16;
        bss.vht_rx_map = static_cast<uint16_t>(le16(e + 4));
        bss.vht_tx_map = static_cast<uint16_t>(le16(e + 8));
    }
    if ((e = find_element(ies, size, kIeRsnxe, n)) && n && n + 2 <= kRsnxeMax) {
        bss.rsnxe_len = static_cast<uint8_t>(n + 2);
        copy(bss.rsnxe, e - 2, n + 2);
        bss.sae_h2e = e[0] & 1u << 5;
    }
    if (bss.ht) find_he(ies, size, bss);
    find_width(ies, size, bss);
    if (!bss.ht) find_six(ies, size, bss);
    if (bss.he) find_eht(ies, size, bss);
    bss.security = bad_rsn && !bss.rsn.present ? Security::kOther : classify(bss, wpa1);
    if (bad_rsn) bss.rsn = {};
    return true;
}

uint32_t build_rsn(uint8_t *out, Proof proof) noexcept {
    static constexpr uint8_t kPsk[kRsnElement] = {48,   20,   1,    0,             /* RSN version 1 */
                                                  0x00, 0x0f, 0xac, 4,             /* group CCMP */
                                                  1,    0,    0x00, 0x0f, 0xac, 4, /* pairwise CCMP */
                                                  1,    0,    0x00, 0x0f, 0xac, 2, /* pre-shared key */
                                                  0,    0};
    static constexpr uint8_t kSae[] = {48,
                                       26,
                                       1,
                                       0,
                                       0x00,
                                       0x0f,
                                       0xac,
                                       4,
                                       1,
                                       0,
                                       0x00,
                                       0x0f,
                                       0xac,
                                       4,
                                       1,
                                       0,
                                       0x00,
                                       0x0f,
                                       0xac,
                                       8, /* SAE */
                                       kMfpCapable | kMfpRequired,
                                       0,
                                       0,
                                       0, /* no PMKID */
                                       0x00,
                                       0x0f,
                                       0xac,
                                       6, /* group management frames: BIP-CMAC-128 */
                                       kIeRsnxe,
                                       1,
                                       1u << 5}; /* hash-to-element */
    static_assert(sizeof(kSae) == kOwnRsnMax);
    const uint32_t n = proof == Proof::kPsk   ? kRsnElement
                       : proof == Proof::kSae ? kOwnRsnMax - 3
                                              : kOwnRsnMax;
    copy(out, proof == Proof::kPsk ? kPsk : kSae, n);
    return n;
}

bool joinable(const Bss &b) noexcept {
    return b.band != kBand6g && (b.security == Security::kWpa2Psk || b.security == Security::kWpa2Wpa3) &&
           (b.rsn.akm & kAkmPsk) && b.rsn.group == kCipherCcmp && (b.rsn.pairwise & (1u << kCipherCcmp)) &&
           !(b.rsn.capabilities & kMfpRequired) && b.rsn_len;
}

bool joinable_sae(const Bss &b) noexcept {
    /* 6 GHz (802.11-2024 12.12.2): SAE only with hash-to-element, and no WPA2 beside it */
    if (b.band == kBand6g &&
        (!b.six || !b.sae_h2e || b.security != Security::kWpa3Sae || b.channel > kLast6gChannel))
        return false;
    return (b.security == Security::kWpa3Sae || b.security == Security::kWpa2Wpa3) && (b.rsn.akm & kAkmSae) &&
           b.rsn.group == kCipherCcmp && (b.rsn.pairwise & (1u << kCipherCcmp)) &&
           (b.rsn.capabilities & kMfpCapable) && b.rsn_len;
}

namespace {

void put16(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
uint32_t header(uint8_t *out, uint8_t fc, const uint8_t own[6], const uint8_t bssid[6]) noexcept {
    for (uint32_t i = 0; i < kMacHeader; ++i)
        out[i] = 0;
    out[0] = fc;
    copy(out + 4, bssid, 6);
    copy(out + 10, own, 6);
    copy(out + 16, bssid, 6);
    return kMacHeader;
}
bool same(const uint8_t *a, const uint8_t *b) noexcept {
    for (int i = 0; i < 6; ++i)
        if (a[i] != b[i]) return false;
    return true;
}

} // namespace

uint32_t build_auth(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6]) noexcept {
    uint32_t at = header(out, 0xb0, own, bssid);
    put16(out + at, 0), put16(out + at + 2, 1), put16(out + at + 4, 0); /* open system, first of two */
    return at + 6;
}

uint32_t build_auth_body(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6], const uint8_t *body,
                         uint32_t len) noexcept {
    const uint32_t at = header(out, 0xb0, own, bssid);
    copy(out + at, body, len);
    return at + len;
}

uint32_t build_sa_query(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6], bool answer,
                        uint16_t id) noexcept {
    const uint32_t at = header(out, 0xd0, own, bssid);
    out[at] = kCategorySaQuery, out[at + 1] = answer;
    put16(out + at + 2, id);
    return at + 4;
}

uint32_t build_assoc(uint8_t *out, const uint8_t own[6], const Bss &b, bool ht, bool long_ampdu,
                     Proof proof) noexcept {
    /* without `ht` a legacy station: no aggregation and no block-ack sessions to keep */
    static constexpr uint8_t k2g[] = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
    static constexpr uint8_t k2gMore[] = {0x30, 0x48, 0x60, 0x6c};
    static constexpr uint8_t k5g[] = {0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c};
    uint32_t at = header(out, 0x00, own, b.bssid);
    put16(out + at, b.band == kBand2g ? 0x0431 : 0x0011), put16(out + at + 2, 10); /* capability, listen interval */
    at += 4;
    out[at++] = 0, out[at++] = b.ssid_len;
    copy(out + at, b.ssid, b.ssid_len);
    at += b.ssid_len;
    out[at++] = 1, out[at++] = 8;
    copy(out + at, b.band == kBand2g ? k2g : k5g, 8);
    at += 8;
    if (b.band == kBand2g) {
        out[at++] = 50, out[at++] = sizeof(k2gMore);
        copy(out + at, k2gMore, sizeof(k2gMore));
        at += sizeof(k2gMore);
    }
    at += build_rsn(out + at, proof);
    if (!ht) return at;
    const bool six = b.band == kBand6g;
    if (!six) {
        /* HT capabilities: 20 MHz, short guard interval, no power saving of streams, A-MSDU up to 3839 bytes;
     * MCS 0 to 15. A-MPDU up to 32 KiB with 2 us between frames; with the large receive ring 64 KiB and Linux's
     * spacing (mt76: none at 5 GHz, mt7925/init.c: 1 us at 2.4 GHz). */
        out[at++] = kIeHtCapability, out[at++] = 26;
        for (int i = 0; i < 26; ++i)
            out[at + i] = 0;
        const bool wide = b.width != Width::k20;
        put16(out + at, 0x002c | (wide ? kHt40 | kHtShortGuard40 : 0) | (wide || b.vht ? kHtLdpc : 0));
        out[at + 2] = !long_ampdu ? 0x12 : b.band == kBand2g ? 0x0f : 0x03;
        out[at + 3] = out[at + 4] = 0xff;
        at += 26;
    }
    if (b.vht && !six) {
        /* MPDUs up to 3895 bytes, LDPC, short guard interval at 80 MHz (and 160), A-MPDU up to what the receive
         * ring holds: 2^(13 + n) - 1 bytes. Two streams with MCS 0 to 9 both ways. No beamforming. */
        const bool full = b.width == Width::k160;
        const uint32_t cap =
            (full ? 1u << 2 | 1u << 6 : 0u) | 1u << 4 | 1u << 5 | (long_ampdu ? 3u : 2u) << 23;
        out[at++] = kIeVhtCapability, out[at++] = 12;
        put16(out + at, cap & 0xffffu), put16(out + at + 2, cap >> 16);
        put16(out + at + 4, 0xfffa), put16(out + at + 6, 0);
        put16(out + at + 8, 0xfffa), put16(out + at + 10, 0);
        at += 12;
    }
    if (b.he) {
        /* As Linux has it for this card (mt7925_init_he_caps), but: no A-MSDU in A-MPDU, no longer A-MPDU than VHT
         * says, 160 MHz only where it is used, and 16 us of padding instead of a table of thresholds. */
        static constexpr uint8_t kMac[6] = {0x01, 0x08, 0, 0x02, 0, 0};
        static constexpr uint8_t kPhy[11] = {0, 0x70, 0xce, 0x12, 0x6d, 0xc0, 0x33, 0x06, 0x4e, 0xbf, 0};
        const bool full = b.width == Width::k160;
        out[at++] = kIeExtension, out[at++] = full ? 26 : 22, out[at++] = kExtHeCapability;
        copy(out + at, kMac, sizeof(kMac));
        copy(out + at + 6, kPhy, sizeof(kPhy));
        if (b.band != kBand2g) out[at + 6] = static_cast<uint8_t>(kHe80 | (full ? kHe160 : 0));
        at += 17;
        for (int i = 0; i < (full ? 4 : 2); ++i, at += 2)
            put16(out + at, 0xfffa); /* two streams with MCS 0 to 11: reception, transmission */
    }
    if (b.he && b.eht) {
        /* Again Linux's (mt7925_init_eht_caps) without what only an access point does. MCS 0 to 13 with two streams;
         * the map has another form where our 802.11ax says 20 MHz only. */
        const uint8_t wide_bit = b.band == kBand2g ? 1 : b.width == Width::k160 ? 7 : 3; /* MCS 15 by width */
        const uint8_t cap[11] = {
            0x02, 0, 0xc8, 0x0d, 0, 0xfe, 0x10, 0x61, static_cast<uint8_t>(4 | wide_bit << 3), 0x06, 0};
        const uint32_t map = b.band == kBand2g ? 4 : b.width == Width::k160 ? 6 : 3;
        out[at++] = kIeExtension, out[at++] = static_cast<uint8_t>(1 + sizeof(cap) + map),
        out[at++] = kExtEhtCapability;
        copy(out + at, cap, sizeof(cap));
        at += sizeof(cap);
        for (uint32_t i = 0; i < map; ++i)
            out[at++] = 0x22;
    }
    if (six) { /* no gap between the frames of an A-MPDU, its length as for VHT, no power saving of streams */
        out[at++] = kIeExtension, out[at++] = 3, out[at++] = kExtHe6gCapability;
        put16(out + at, (long_ampdu ? 3u : 2u) << 3 | 3u << 9);
        at += 2;
    }
    static constexpr uint8_t kWmmInfo[] = {221, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0};
    copy(out + at, kWmmInfo, sizeof(kWmmInfo));
    return at + sizeof(kWmmInfo);
}

uint32_t build_addba_request(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6], uint8_t dialog,
                             uint8_t tid, uint16_t buffers, uint16_t ssn) noexcept {
    uint32_t at = header(out, 0xd0, own, bssid);
    out[at++] = kCategoryBlockAck, out[at++] = 0, out[at++] = dialog;
    put16(out + at, 2u | (tid & 0xfu) << 2 | (buffers & 0x3ffu) << 6); /* immediate block ack */
    put16(out + at + 2, 0);                                            /* no timeout */
    put16(out + at + 4, (ssn & 0xfffu) << 4);
    return at + 6;
}

uint32_t build_addba_response(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6], uint8_t dialog,
                              uint8_t tid, uint16_t status, uint16_t buffers) noexcept {
    uint32_t at = header(out, 0xd0, own, bssid);
    out[at++] = kCategoryBlockAck, out[at++] = 1, out[at++] = dialog;
    put16(out + at, status);
    put16(out + at + 2, 2u | (tid & 0xfu) << 2 | (buffers & 0x3ffu) << 6); /* immediate block ack */
    put16(out + at + 4, 0);                                                /* no timeout */
    return at + 6;
}

uint32_t build_null(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6]) noexcept {
    const uint32_t at = header(out, 0x48, own, bssid);
    out[1] = 1; /* to the access point */
    return at;
}

bool beacon_holds(const uint8_t *frame, uint32_t len, uint16_t aid) noexcept {
    if (!aid || len < kMacHeader + kBeaconFixed || frame[0] != 0x80) return false;
    uint32_t n = 0;
    const uint8_t *const tim =
        find_element(frame + kMacHeader + kBeaconFixed, len - kMacHeader - kBeaconFixed, kIeTim, n);
    if (!tim || n < 4)
        return false; /* DTIM count and period, bitmap control, then the bitmap from an even byte on */
    const uint32_t first = tim[2] & 0xfeu, byte = aid / 8u;
    return byte >= first && byte - first < n - 3 && (tim[3 + byte - first] & (1u << (aid % 8u)));
}

uint32_t build_deauth(uint8_t *out, const uint8_t own[6], const uint8_t bssid[6], uint16_t reason) noexcept {
    uint32_t at = header(out, 0xc0, own, bssid);
    put16(out + at, reason);
    return at + 2;
}

namespace {

/* The WMM parameter element (vendor 00:50:f2, type 2, subtype 1) among the elements of an association answer. */
bool wmm_parameters(const uint8_t *ies, uint32_t size, Edca (&out)[4]) noexcept {
    static constexpr uint8_t kHead[] = {0x00, 0x50, 0xf2, 2, 1, 1};
    for (uint32_t at = 0; size - at >= 2;) {
        const uint32_t n = ies[at + 1];
        if (n > size - at - 2) break;
        const uint8_t *e = ies + at + 2;
        at += 2 + n;
        if (ies[at - n - 2] != 221 || n < 24 || !same(e, kHead)) continue;
        for (uint32_t i = 0; i < 4; ++i) {
            const uint8_t *r = e + 8 + 4 * i;
            /* by access category index, the order the card takes them in (mt7925_conf_tx) */
            out[(r[0] >> 5) & 3u] = {static_cast<uint8_t>(r[0] & 0x0fu), static_cast<uint8_t>(r[1] & 0x0fu),
                                     static_cast<uint8_t>(r[1] >> 4), static_cast<uint16_t>(le16(r + 2))};
        }
        return true;
    }
    return false;
}

} // namespace

namespace {
/* Where a management frame's body starts: with the order bit an HT control field sits behind the header. */
uint32_t mgmt_body(const uint8_t *frame) noexcept {
    return kMacHeader + (!(frame[0] & 0x0c) && (frame[1] & 0x80) ? 4u : 0u);
}
} // namespace

bool robust(const uint8_t *frame, uint32_t len) noexcept {
    if (len < kMacHeader) return false;
    const uint32_t head = mgmt_body(frame);
    if (frame[0] == 0xc0 || frame[0] == 0xa0) return true;
    if (frame[0] != 0xd0) return false;
    if ((frame[1] & 0x40) || len <= head) return true;
    /* 802.11-2020 table 9-51: public, HT, unprotected WNM, self-protected, unprotected DMG, VHT, unprotected S1G,
     * HE, vendor-specific */
    static constexpr uint8_t kOpen[] = {4, 7, 11, 15, 20, 21, 22, 30, 127};
    for (const uint8_t category : kOpen)
        if (frame[head] == category) return false;
    return true;
}

MgmtInfo parse_mgmt(const uint8_t *frame, uint32_t len, const uint8_t own[6], const uint8_t bssid[6],
                    bool decrypted) noexcept {
    MgmtInfo m{};
    if (len < kMacHeader + 2 || ((frame[1] & 0x40) && !decrypted)) return m;
    static constexpr uint8_t kAll[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const bool to_us = same(frame + 4, own), to_all = same(frame + 4, kAll);
    if (!same(frame + 10, bssid) || !(to_us || to_all)) return m;
    const uint32_t head = mgmt_body(frame);
    if (len < head + 2) return m;
    const uint8_t *body = frame + head;
    const uint32_t n = len - head;
    if (frame[0] == 0xd0 && to_us && n >= 3 && body[0] == kCategoryBlockAck) {
        if (body[1] == 0 && n >= 9) {
            const uint32_t params = le16(body + 3);
            m.kind = Mgmt::kAddba;
            m.dialog = body[2];
            m.tid = static_cast<uint8_t>((params >> 2) & 0xfu);
            m.size = static_cast<uint16_t>(params >> 6);
            m.ssn = static_cast<uint16_t>(le16(body + 7) >> 4);
        } else if (body[1] == 1 && n >= 9) {
            const uint32_t params = le16(body + 5);
            m.kind = Mgmt::kAddbaAnswer;
            m.dialog = body[2];
            m.status = static_cast<uint16_t>(le16(body + 3));
            m.immediate = params & 2u;
            m.tid = static_cast<uint8_t>((params >> 2) & 0xfu);
            m.size = static_cast<uint16_t>(params >> 6);
        } else if (body[1] == 2 && n >= 6) {
            m.kind = Mgmt::kDelba;
            m.initiator = le16(body + 2) & 1u << 11;
            m.tid = static_cast<uint8_t>(le16(body + 2) >> 12);
        }
    } else if (frame[0] == 0xd0 && to_us && n >= 4 && body[0] == kCategorySaQuery && body[1] < 2) {
        m.kind = body[1] ? Mgmt::kSaAnswer : Mgmt::kSaQuery;
        m.query = static_cast<uint16_t>(le16(body + 2));
    } else if (frame[0] == 0xb0 && to_us && n >= 6) {
        m.kind = Mgmt::kAuth;
        m.algorithm = static_cast<uint16_t>(le16(body));
        m.sequence = static_cast<uint16_t>(le16(body + 2));
        m.status = static_cast<uint16_t>(le16(body + 4));
    } else if (frame[0] == 0x10 && to_us && n >= 6) {
        m.kind = Mgmt::kAssoc;
        m.status = static_cast<uint16_t>(le16(body + 2));
        m.aid = static_cast<uint16_t>(le16(body + 4) & 0x3fffu);
        uint32_t bytes = 0;
        m.ht = find_element(body + 6, n - 6, kIeHtCapability, bytes) && bytes >= 26;
        m.vht = m.ht && find_element(body + 6, n - 6, kIeVhtCapability, bytes) && bytes >= 12;
        m.he = find_extension(body + 6, n - 6, kExtHeCapability, bytes) && bytes >= 21;
        m.eht = m.he && find_extension(body + 6, n - 6, kExtEhtCapability, bytes) && bytes >= 14;
        m.has_edca = wmm_parameters(body + 6, n - 6, m.edca);
    } else if (frame[0] == 0xc0 || frame[0] == 0xa0) {
        m.kind = frame[0] == 0xc0 ? Mgmt::kDeauth : Mgmt::kDisassoc;
        m.reason = static_cast<uint16_t>(le16(body));
    }
    return m;
}

uint32_t to_ethernet(const uint8_t *frame, uint32_t len, const uint8_t bssid[6], uint8_t *out, uint32_t cap) noexcept {
    static constexpr uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
    if (len < kMacHeader || (frame[0] & 0x0c) != 0x08 || (frame[0] & 0x40)) return 0; /* data with a body */
    if ((frame[1] & 0x03) != 0x02 || (frame[1] & 0x04) || (frame[22] & 0x0f) || !same(frame + 10, bssid))
        return 0; /* from the access point, whole */
    uint32_t at = kMacHeader;
    if (frame[0] & 0x80) { /* QoS control; an A-MSDU is not expected without aggregation */
        if (len - at < 2 || (frame[at] & 0x80)) return 0;
        at += 2;
        if (frame[1] & 0x80) at += 4; /* HT control */
    }
    if (frame[1] & 0x40) at += 8; /* a CCMP header the card left in */
    if (len < at || len - at < 8 || !same(frame + at, kSnap)) return 0;
    const uint32_t body = len - at - 8;
    if (cap < kEthHeader || body > cap - kEthHeader) return 0;
    copy(out, frame + 4, 6);       /* to */
    copy(out + 6, frame + 16, 6);  /* from */
    copy(out + 12, frame + at + 6, 2);
    copy(out + kEthHeader, frame + at + 8, body);
    return kEthHeader + body;
}

void scan_add(ScanTable &t, const Bss &bss) noexcept {
    ScanEntry *e = nullptr;
    for (uint32_t i = 0; i < t.count && !e; ++i) {
        bool same = true;
        for (int k = 0; k < 6; ++k)
            same = same && t.entry[i].bssid[k] == bss.bssid[k];
        if (same) e = &t.entry[i];
    }
    if (e && bss.signal <= e->signal) return;
    if (!e) {
        if (t.count >= kScanEntries) {
            ++t.dropped;
            return;
        }
        e = &t.entry[t.count++];
        copy(e->bssid, bss.bssid, 6);
    }
    e->band = bss.band;
    e->channel = bss.channel;
    e->signal = bss.signal;
    e->security = bss.security;
}

} // namespace malum::wlan
