/* See mt7925_sta.hpp. Payloads are built byte by byte (little endian). */
#include "mt7925_sta.hpp"
#include "mt7925_diag.hpp"

namespace malum::mt7925 {

namespace {

constexpr uint32_t kWtblItcr = 0x820d43b0u, kWtblItdr0 = 0x820d43b8u, kWtblItdr1 = 0x820d43bcu;
constexpr uint32_t kItcrWrite = 1u << 16, kItcrExec = 1u << 31, kSpeIdxSel = 1u << 6;
constexpr uint32_t kTxwi = 32, kTxp = 32, kQueueMgmt = 0x10, kQueueBestEffort = 1;
constexpr uint32_t kTxTypeNotify = 6;

constexpr uint32_t kRecordBytes = 384;

void put16(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
void put32(uint8_t *p, uint32_t v) noexcept {
    put16(p, v);
    put16(p + 2, v >> 16);
}
void copy(uint8_t *to, const uint8_t *from, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        to[i] = from[i];
}

/* A command about the BSS or a station: 4 or 8 fixed bytes whose third and fourth count the elements. */
struct Record {
    Tlv t;
    uint32_t count;
    uint8_t *add(uint16_t tag, uint32_t body) noexcept {
        uint8_t *p = t.add(tag, body);
        if (p) put16(t.buf + 2, ++count);
        return p;
    }
    Err send(Dev &dev, uint16_t cid) noexcept { return t.full ? Err::kTooLong : uni(dev, cid, t.buf, t.len); }
};
Record bss_record(Dev &dev) noexcept {
    uint8_t *p = dev.work->cmd;
    for (uint32_t i = 0; i < kRecordBytes; ++i)
        p[i] = 0;
    p[0] = kBssIndex;
    return {{p, kRecordBytes, 4, false}, 0};
}
void add_channel(Record &r, const wlan::Bss &bss, bool ht) noexcept { /* mt7925_mcu_bss_rlm_tlv */
    if (uint8_t *p = r.add(2, 12)) {
        const bool wide = ht && bss.width != wlan::Width::k20;
        p[0] = p[1] = bss.channel;
        if (wide) {
            p[1] = bss.centre;
            p[3] = static_cast<uint8_t>(bss.width);
            p[6] = 4;                                /* 40 MHz allowed */
            p[7] = bss.channel < bss.centre ? 1 : 3; /* the primary channel is below or above the centre */
        }
        p[4] = p[5] = 2; /* both antennas */
        p[8] = bss.band;
    }
}
Record sta_record(Dev &dev, uint8_t wlan, uint8_t muar) noexcept {
    uint8_t *p = dev.work->cmd;
    for (uint32_t i = 0; i < kRecordBytes; ++i)
        p[i] = 0;
    p[0] = kBssIndex;
    p[1] = wlan;
    p[4] = 1; /* append */
    p[5] = muar;
    return {{p, kRecordBytes, 8, false}, 0};
}

/* mt76_connac_mcu.h CONNECTION_INFRA_STA and _AP: a BSS record names our side, a station record the other one */
constexpr uint32_t kInfraStation = 1u | 1u << 16, kInfraAccessPoint = 1u << 1 | 1u << 16,
                   kInfraGroup = 1u << 5 | 1u << 16;

Err queue(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, uint32_t txwi[8]) noexcept {
    uint32_t token = 0;
    while (token < dev.tx_frames && (tx.busy[token / 32] & (1u << token % 32)))
        ++token;
    if (token == dev.tx_frames || !ring_ready(dev, dev.data_tx)) {
        ++tx.full;
        return Err::kNoBuffer;
    }
    const uint32_t at = dev.tx_bufs + token * kTxFrameBytes;
    pool_write(dev.pool, at, frame, len);
    uint8_t desc[kTxwi + kTxp] = {};
    for (int i = 0; i < 8; ++i)
        put32(desc + 4 * i, txwi[i]);
    put16(desc + kTxwi, token | 1u << 15); /* the frame's number, which the card returns */
    put32(desc + kTxwi + 8, static_cast<uint32_t>(dev.pool.pa) + at);
    put16(desc + kTxwi + 12, len | 1u << 15); /* the last piece */
    tx.busy[token / 32] |= 1u << token % 32;
    tx.age[token] = 0;
    if (++tx.in_card > tx.most_busy) tx.most_busy = tx.in_card;
    const Err e = ring_post(dev, dev.data_tx, desc, sizeof(desc), nullptr, 0);
    if (e == Err::kOk) ++tx.sent;
    return e;
}

void release(Tx &tx, uint32_t token) noexcept {
    tx.busy[token / 32] &= ~(1u << token % 32);
    --tx.in_card;
}

/* The words every frame shares (mt7925_mac_write_txwi) */
void txwi_common(uint32_t w[8], uint32_t len, uint32_t queue_idx, uint32_t wlan) noexcept {
    for (int i = 0; i < 8; ++i)
        w[i] = 0;
    w[0] = (len + kTxwi) | queue_idx << 25; /* packet format 0: cut-through */
    w[1] = wlan;
    w[3] = 15u << 11;              /* tries */
    w[6] = 1u << 2 | 1u << 4 | 1u << 3; /* DAS, one MSDU, no address translation by the card */
}

} // namespace

Err set_fixed_rates(const Io &io) noexcept {
    /* mode << 6 | index, in the order of mt76_rates: 1, 2, 5.5, 11 (CCK), then 6 to 54 (OFDM) */
    static constexpr uint8_t kRates[] = {0, 1, 2, 3, 75, 79, 74, 78, 73, 77, 72, 76};
    static_assert(kRates[0] == 0 && kRates[kRateOfdm6 - kRateCck1] == (1u << 6 | 11u));
    for (uint32_t i = 0; i < sizeof(kRates); ++i) {
        Err e = write32(io, kWtblItdr0, kRates[i]);
        if (e == Err::kOk) e = write32(io, kWtblItdr1, kSpeIdxSel);
        if (e == Err::kOk) e = write32(io, kWtblItcr, kItcrWrite | kItcrExec | (kRateCck1 + i));
        if (e != Err::kOk) return e;
    }
    return Err::kOk;
}

namespace {

Err bss_send(Dev &dev, const wlan::Bss &bss, const uint8_t own[6], bool connected, bool ht,
             bool ap) noexcept {
    const bool g = bss.band == wlan::kBand2g, six = bss.band == wlan::kBand6g;
    Record r = bss_record(dev);
    if (uint8_t *p = r.add(0, 28)) { /* basic: must be first */
        p[0] = 1;                    /* active; own MAC, hardware BSS and band 0 */
        put32(p + 4, ap ? kInfraAccessPoint : kInfraStation);
        if (ap) p[3] = kAnyRadio;
        p[8] = connected ? 0 : 1;
        copy(p + 10, bss.bssid, 6);
        put16(p + 16, kWlanSelf);
        put16(p + 18, bss.interval ? bss.interval : 100);
        p[20] = 1;                   /* DTIM period */
        /* B and G, or A, and their 802.11n and ac forms */
        p[21] = static_cast<uint8_t>(g ? 2 | 4 | (ht ? 8 : 0) : 1 | (ht ? 16 : 0) | (ht && bss.vht ? 32 : 0));
        if (ht && bss.he) p[21] |= g ? 64 : 128; /* and 802.11ax */
        if (ht && six) p[21] |= 32, p[26] = 1;   /* at 6 GHz, as Linux has it: also ac, and "ax in 6 GHz" */
        if (ht && bss.eht) p[26] |= g ? 2 : six ? 8 : 4; /* 802.11be, by band */
        put16(p + 22, ap ? kWlanSelf : kWlanPeer);
        put16(p + 24, g ? 1 : 3);    /* basic PHY: ERP or OFDM */
    }
    if (uint8_t *p = r.add(16, 4)) p[0] = 7, p[1] = 6, p[2] = kCipherCcmpMcu; /* WPA2-PSK */
    if (uint8_t *p = r.add(11, 12)) {
        put16(p + 2, g ? 0xfu : (1u << 6 | 1u << 8 | 1u << 10)); /* basic rates */
        p[8] = g;
        p[9] = p[10] = g ? kRateCck1 : kRateOfdm6;
    }
    if (uint8_t *p = r.add(15, 4)) p[0] = ht; /* QoS */
    if (uint8_t *p = r.add(26, 16)) {
        p[0] = 0xff, p[1] = 32; /* not a multi-link device */
        copy(p + 2, own, 6);
        p[8] = 0xff, p[9] = 0xff;
    }
    if (uint8_t *p = r.add(23, 12)) p[0] = 1, put16(p + 4, 9); /* slot time */
    if (ht && bss.he) {
        if (uint8_t *p =
                r.add(5, 12)) { /* UNI_BSS_INFO_HE_BASIC, Linux's defaults where the network says nothing */
            put16(p, bss.he_rts_threshold ? bss.he_rts_threshold : 1023u);
            p[2] = bss.he_packet_extension ? bss.he_packet_extension : 4;
            put16(p + 4, 0xfffa), put16(p + 6, 0xfffa), put16(p + 8, 0xffff); /* ours: 80, 160, 80+80 MHz */
        }
        if (uint8_t *p = r.add(4, 4)) p[0] = connected && bss.he_color, p[1] = connected ? bss.he_color : 0;
    }
    add_channel(r, bss, ht);
    if (ap) (void)r.add(6, 4); /* UNI_BSS_INFO_11V_MBSSID: only one network */
    return r.send(dev, kUniBssInfo);
}

} // namespace

Err bss_update(Dev &dev, const wlan::Bss &bss, const uint8_t own[6], bool connected, bool ht) noexcept {
    return bss_send(dev, bss, own, connected, ht, false);
}

Err ap_bss_update(Dev &dev, const wlan::Bss &bss, const uint8_t own[6], bool ht) noexcept {
    return bss_send(dev, bss, own, true, ht, true);
}

Err ap_group_update(Dev &dev) noexcept {
    Record r = sta_record(dev, kWlanSelf, 0xe);
    if (uint8_t *p = r.add(0, 16)) {
        put32(p, kInfraGroup);
        p[4] = 2; /* port secure */
        for (int i = 0; i < 6; ++i)
            p[8 + i] = 0xff;
        put16(p + 14, 3); /* version, new */
    }
    if (uint8_t *p = r.add(0x2b, 4)) p[0] = 1; /* from the DS */
    return r.send(dev, kUniStaRec);
}

Err ap_beacon_times(Dev &dev, uint16_t interval, uint8_t dtim) noexcept {
    uint8_t off[8] = {kBssIndex};
    put16(off + 4, 27); /* UNI_BSS_INFO_PM_DISABLE */
    put16(off + 6, 4);
    const Err e = uni(dev, kUniBssInfo, off, sizeof(off));
    if (e != Err::kOk) return e;
    uint8_t req[16] = {kBssIndex};
    put16(req + 4, 22); /* UNI_BSS_INFO_BCNFT */
    put16(req + 6, 12);
    put16(req + 8, interval);
    req[10] = dtim;
    return uni(dev, kUniBssInfo, req, sizeof(req));
}

Err ap_beacon(Dev &dev, const uint8_t *body, uint32_t len, uint32_t tim_at) noexcept {
    constexpr uint32_t kHead = 4, kBytes = kHead + 14 + kBeaconMax;
    static_assert(kBytes <= kUniMax);
    if (len > kBeaconMax || tim_at >= len) return Err::kTooLong;
    uint8_t *const req = dev.work->cmd;
    for (uint32_t i = 0; i < kBytes; ++i)
        req[i] = 0;
    req[0] = kBssIndex;
    put16(req + kHead, 7); /* UNI_BSS_INFO_BCN_CONTENT, always at its full length */
    put16(req + kHead + 2, kBytes - kHead);
    put16(req + kHead + 4, tim_at);
    req[kHead + 10] = 1; /* on */
    req[kHead + 11] = 1; /* the body only, no descriptor in front */
    put16(req + kHead + 12, len);
    copy(req + kHead + 14, body, len);
    return uni(dev, kUniBssInfo, req, kBytes);
}

Err bss_channel(Dev &dev, const wlan::Bss &bss, bool ht) noexcept {
    Record r = bss_record(dev);
    add_channel(r, bss, ht);
    return r.send(dev, kUniBssInfo);
}

Err sta_update(Dev &dev, const wlan::Bss &bss, bool associated, uint16_t aid, bool ht) noexcept {
    const bool g = bss.band == wlan::kBand2g, vht = ht && bss.vht, he = ht && bss.he;
    const bool six = ht && bss.band == wlan::kBand6g;
    Record r = sta_record(dev, kWlanPeer, 0);
    if (uint8_t *p = r.add(0, 16)) {
        put32(p, kInfraAccessPoint);
        p[4] = 2; /* port secure, as Linux says it for every enabled station */
        p[5] = ht; /* QoS */
        put16(p + 6, aid);
        copy(p + 8, bss.bssid, 6);
        put16(p + 14, associated ? 1u : 3u); /* version, and new before association */
    }
    if (uint8_t *p = r.add(0x15, 8)) {
        put16(p, g ? 0xfu : 0x15u); /* basic rates as places in the band's table: 6, 12 and 24 Mbit/s */
        p[2] =
            static_cast<uint8_t>((g ? 1 | 2 : 8) | (ht && !six ? 16 : 0) | (vht ? 32 : 0) | (he ? 64 : 0) |
                                 (he && bss.eht ? 128 : 0)); /* HR-DSSS and ERP, or OFDM; HT; VHT; HE; EHT */
        if (ht) {
            /* the longest A-MPDU it takes, 2^(13 + n) - 1 bytes, and the spacing of the frames in it */
            const uint32_t longest = vht ? (bss.vht_capability >> 23) & 7u : 0u, by_ht = bss.ht_ampdu & 3u;
            p[6] = static_cast<uint8_t>(longest > by_ht ? longest : by_ht);
            p[3] = static_cast<uint8_t>((bss.ht_ampdu & 0x1cu) | (p[6] & 3u));
        }
        if (six) {
            p[6] = (bss.six_capability >> 3) & 7u;
            p[3] = static_cast<uint8_t>((bss.six_capability & 7u) << 2 | (p[6] & 3u));
        }
    }
    if (ht && !six)
        if (uint8_t *p = r.add(9, 4)) put16(p, bss.ht_capability);
    if (vht)
        if (uint8_t *p = r.add(10, 12)) { /* STA_REC_VHT */
            put32(p, bss.vht_capability);
            put16(p + 4, bss.vht_rx_map | 0xfff0u); /* we have two streams */
            put16(p + 6, bss.vht_tx_map | 0xfff0u);
        }
    if (six) {
        (void)r.add(10, 12); /* STA_REC_VHT, empty: Linux says the card needs it here */
        if (uint8_t *p = r.add(0x17, 4)) put16(p, bss.six_capability); /* STA_REC_HE_6G */
    }
    if (he)
        if (uint8_t *p = r.add(0x19, 24)) { /* STA_REC_HE_V2 */
            copy(p, bss.he_mac, 6);
            copy(p + 6, bss.he_phy, 11);
            p[17] = 2; /* 16 us of packet extension */
            put16(p + 18, bss.he_rx_80 | 0xfff0u);
            put16(p + 20, bss.width == wlan::Width::k160 ? bss.he_rx_160 | 0xfff0u : 0u);
        }
    if (he && bss.eht)
        if (uint8_t *p = r.add(0x22, 36)) { /* STA_REC_EHT */
            p[0] = 0xff;                    /* every TID */
            copy(p + 2, bss.eht_mac, 2);
            copy(p + 4, bss.eht_phy, 9);
            const auto streams = [](uint8_t v) { /* we have two */
                                                 const uint8_t rx = v & 15u, tx = v >> 4;
                                                 return static_cast<uint8_t>((rx < 2 ? rx : 2) |
                                                                             (tx < 2 ? tx : 2) << 4);
            };
            for (uint32_t i = 0; i < 3; ++i) {
                p[24 + i] = streams(bss.eht_80[i]);
                if (bss.width == wlan::Width::k160) p[27 + i] = streams(bss.eht_160[i]);
            }
            if (bss.width == wlan::Width::k20) { /* MCS 0-7, 8-9, 10-11, 12-13 */
                p[20] = p[21] = p[24];
                p[22] = p[25], p[23] = p[26];
            }
        }
    if (uint8_t *p = r.add(1, 12)) {
        put16(p, g ? 0x3fcfu : 0x3fc0u); /* legacy rates */
        if (ht) p[2] = bss.ht_mcs[0], p[3] = bss.ht_mcs[1];
    }
    if (uint8_t *p = r.add(7, 12)) {
        p[0] = associated ? 2 : 0;
        if (vht || he)
            p[8] = static_cast<uint8_t>(static_cast<uint32_t>(bss.width) | 2u << 4); /* width, streams */
    }
    if (associated)
        if (uint8_t *p = r.add(0x20, 24)) { /* one link */
            copy(p, bss.bssid, 6);
            put16(p + 6, kWlanPeer);
            put16(p + 10, kWlanPeer);
            p[12] = 1;
            put16(p + 16, kWlanPeer);
        }
    if (uint8_t *p = r.add(0x2b, 4)) p[1] = 1; /* to the DS; the card translates headers */
    return r.send(dev, kUniStaRec);
}

namespace {

/* STA_REC_BA (mt7925_mcu_sta_ba): `type` 1 we send the aggregates, 2 we receive them. */
Err sta_ba(Dev &dev, uint8_t wlan, uint8_t tid, uint8_t type, bool on, uint16_t ssn,
           uint16_t window) noexcept {
    Record r = sta_record(dev, wlan, 0);
    if (uint8_t *p = r.add(6, 12)) {
        p[0] = tid;
        p[1] = type;
        p[3] = static_cast<uint8_t>(on ? 1u << tid : 0u);
        put16(p + 4, ssn);
        put16(p + 6, window);
    }
    return r.send(dev, kUniStaRec);
}

} // namespace

Err sta_rx_ba(Dev &dev, uint8_t tid, uint16_t ssn, uint16_t window, uint8_t wlan) noexcept {
    return sta_ba(dev, wlan, tid, 2, true, ssn, window);
}

Err sta_tx_ba(Dev &dev, uint8_t tid, uint16_t ssn, uint16_t window, bool on, uint8_t wlan) noexcept {
    return sta_ba(dev, wlan, tid, 1, on, ssn, window);
}

Err set_edca(Dev &dev, const wlan::Edca (&ac)[4]) noexcept {
    uint8_t *const req = dev.work->cmd;
    constexpr uint32_t kBytes = 4 + 4 * 12;
    for (uint32_t i = 0; i < kBytes; ++i)
        req[i] = 0;
    req[0] = kBssIndex;
    for (uint32_t q = 0; q < 4; ++q) {
        uint8_t *const p = req + 4 + 12 * q;
        put16(p + 2, 12);
        p[4] = static_cast<uint8_t>(q);
        p[5] = 0x0f; /* AIFS, both windows and the transmit opportunity are given */
        p[6] = ac[q].cw_min ? ac[q].cw_min : 5;
        p[7] = ac[q].cw_max ? ac[q].cw_max : 10;
        put16(p + 8, ac[q].txop);
        p[10] = ac[q].aifs;
    }
    return uni(dev, kUniEdca, req, kBytes);
}

Err set_power_save_off(Dev &dev) noexcept {
    uint8_t req[12] = {};
    req[0] = kBssIndex;
    put16(req + 4, 21); /* UNI_BSS_INFO_PS; state 0: always awake */
    put16(req + 6, 8);
    return uni(dev, kUniBssInfo, req, sizeof(req));
}

Err ap_client_update(Dev &dev, uint8_t band, uint8_t wlan, const uint8_t mac[6], uint16_t aid, bool wmm,
                     bool associated, const wlan::Request *ht) noexcept {
    const bool g = band == wlan::kBand2g, vht = ht && ht->vht;
    Record r = sta_record(dev, wlan, 0);
    if (uint8_t *p = r.add(0, 16)) {
        put32(p, kInfraStation);
        p[4] = 2; /* port secure, as Linux says it for every enabled station */
        p[5] = wmm;
        put16(p + 6, aid);
        copy(p + 8, mac, 6);
        put16(p + 14, associated ? 1u : 3u); /* version, and new */
    }
    if (uint8_t *p = r.add(0x15, 8)) {
        put16(p, g ? 0xfu : 0x15u); /* basic rates */
        p[2] = static_cast<uint8_t>((g ? 1 | 2 : 8) | (ht ? 16 : 0) |
                                    (vht ? 32 : 0)); /* HR-DSSS and ERP, or OFDM; HT; VHT */
        if (ht) {
            /* the longest A-MPDU it takes, and the spacing of the frames in it */
            const uint32_t longest = vht ? (ht->vht_capability >> 23) & 7u : 0u, by_ht = ht->ht_ampdu & 3u;
            p[6] = static_cast<uint8_t>(longest > by_ht ? longest : by_ht);
            p[3] = static_cast<uint8_t>((ht->ht_ampdu & 0x1cu) | (p[6] & 3u));
        }
    }
    if (ht)
        if (uint8_t *p = r.add(9, 4)) put16(p, ht->ht_capability);
    if (vht)
        if (uint8_t *p = r.add(10, 12)) { /* STA_REC_VHT */
            put32(p, ht->vht_capability);
            put16(p + 4, ht->vht_rx_map | 0xfff0u); /* we have two streams */
            put16(p + 6, ht->vht_tx_map | 0xfff0u);
        }
    if (uint8_t *p = r.add(1, 12)) {
        put16(p, g ? 0x3fcfu : 0x3fc0u); /* legacy rates */
        if (ht) p[2] = ht->ht_mcs[0], p[3] = ht->ht_mcs[1];
    }
    if (uint8_t *p = r.add(7, 12)) {
        p[0] = associated ? 2 : 0;
        if (vht) { /* width, and the streams it receives */
            const uint32_t streams = (ht->vht_rx_map & 0xcu) == 0xcu ? 1u : 2u;
            p[8] = static_cast<uint8_t>(static_cast<uint32_t>(wlan::Width::k80) | streams << 4);
        }
    }
    if (associated)
        if (uint8_t *p = r.add(0x20, 24)) { /* one link */
            copy(p, mac, 6);
            put16(p + 6, wlan);
            put16(p + 10, wlan);
            p[12] = 1;
            put16(p + 16, wlan);
        }
    if (uint8_t *p = r.add(0x2b, 4)) p[0] = 1; /* from the DS; the card translates headers */
    return r.send(dev, kUniStaRec);
}

Err sta_remove(Dev &dev, uint8_t wlan) noexcept {
    Record r = sta_record(dev, wlan, 0);
    (void)r.add(0x25, 4);
    return r.send(dev, kUniStaRec);
}

Err set_key(Dev &dev, const uint8_t bssid[6], bool pairwise, uint8_t index, const uint8_t key[16],
            const uint8_t rsc[6], uint8_t peer) noexcept {
    const uint8_t wlan = pairwise ? peer : kWlanSelf;
    Record r = sta_record(dev, wlan, pairwise ? 0 : 0xe);
    if (uint8_t *p = r.add(0x27, 64)) {
        p[0] = 1; /* add */
        p[1] = p[2] = pairwise ? 1 : 0;
        copy(p + 4, bssid, 6);
        p[10] = kBssIndex;
        p[11] = kCipherCcmpMcu;
        p[12] = index;
        p[13] = 16;
        p[14] = wlan;
        p[15] = 1;
        copy(p + 16, key, 16);
        if (rsc) copy(p + 48, rsc, 6);
    }
    const Err e = r.send(dev, kUniStaRec);
    for (uint32_t i = 0; i < kRecordBytes; ++i)
        dev.work->cmd[i] = 0; /* no key stays behind */
    return e;
}

Err roc_acquire(Dev &dev, const wlan::Bss &bss, uint32_t duration_ms) noexcept {
    Record r = bss_record(dev);
    r.t.buf[0] = 0; /* this command has no BSS header */
    if (uint8_t *p = r.t.add(0, 20)) {
        p[0] = kBssIndex;
        p[1] = kRocToken;
        p[2] = bss.channel;
        p[4] = bss.band;
        p[6] = p[9] = bss.channel; /* 20 MHz: the centre is the channel */
        put32(p + 12, duration_ms);
        p[16] = 0xff; /* either radio */
    }
    return r.send(dev, kUniRoc);
}

Err roc_abort(Dev &dev) noexcept {
    Record r = bss_record(dev);
    r.t.buf[0] = 0;
    if (uint8_t *p = r.t.add(1, 8)) p[0] = kBssIndex, p[1] = kRocToken, p[2] = 0xff;
    return r.send(dev, kUniRoc);
}

Err send_mgmt(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, uint8_t rate, uint8_t wlan) noexcept {
    if (len < wlan::kMacHeader || len > kTxFrameBytes) return Err::kTooLong;
    uint32_t w[8];
    txwi_common(w, len, kQueueMgmt, wlan);
    w[1] |= 2u << 14 | (wlan::kMacHeader / 2) << 16 | 1u << 31; /* 802.11 header, fixed rate */
    w[2] = ((frame[0] >> 2) & 3u) << 4 | ((frame[0] >> 4) & 0xfu); /* type and subtype */
    w[3] |= 1u << 28;                                           /* no block ack */
    w[6] |= uint32_t(rate) << 16;
    if (frame[1] & 0x40) w[3] |= 1u << 1; /* the card encrypts it and adds the CCMP header */
    /* a block-ack request is marked as such (MT_TX_ADDBA, mt7925_mac_write_txwi_80211) */
    if (frame[0] == 0xd0 && len > wlan::kMacHeader + 1 && frame[wlan::kMacHeader] == 3 &&
        !frame[wlan::kMacHeader + 1])
        w[1] |= 2u << 21;
    return queue(dev, tx, frame, len, w);
}

Err send_group_data(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, uint8_t rate) noexcept {
    if (len < wlan::kMacHeader || len > kTxFrameBytes) return Err::kTooLong;
    uint32_t w[8];
    txwi_common(w, len, kQueueBestEffort, kWlanSelf);
    w[1] |= 2u << 14 | (wlan::kMacHeader / 2) << 16 | 1u << 31; /* 802.11 header, fixed rate */
    w[2] = 2u << 4;                                             /* data */
    w[3] |= 1u << 28 | 1u << 4 | 1u << 1; /* no block ack; to all (MT_TXD3_BCM); encrypted */
    w[6] |= uint32_t(rate) << 16;
    return queue(dev, tx, frame, len, w);
}

Err send_data(Dev &dev, Tx &tx, const uint8_t *frame, uint32_t len, bool protect, bool qos,
              uint8_t wlan) noexcept {
    if (len < wlan::kEthHeader || len > wlan::kEthMax) return Err::kTooLong;
    uint32_t w[8];
    txwi_common(w, len, kQueueBestEffort, wlan);
    if ((uint32_t(frame[12]) << 8 | frame[13]) >= 0x600u) w[1] |= 1u << 20; /* Ethernet II */
    w[2] = 2u << 4 | (qos ? 8u : 0u); /* data, or QoS data of TID 0 (mt7925_mac_write_txwi_8023) */
    if (protect) w[3] |= 1u << 1;
    const bool counted = tx.status_every && ++tx.data_frames % tx.status_every == 0, probe = tx.probe;
    if (probe || counted) {
        w[5] = (probe ? kTxsBaPid : kTxsPid) | 1u << 10; /* MT_TXD5_TX_STATUS_HOST */
        w[3] |= 1u << 28;                                /* as Linux does for such a frame: not aggregated */
    }
    const Err e = queue(dev, tx, frame, len, w);
    if (e == Err::kOk) {
        if (probe)
            tx.probe = false, tx.since_probe = 0;
        else
            ++tx.since_probe;
    }
    return e;
}

bool tx_done(Tx &tx, const uint8_t *buf, uint32_t len) noexcept {
    const auto word = [buf](uint32_t i) {
        return uint32_t(buf[i]) | uint32_t(buf[i + 1]) << 8 | uint32_t(buf[i + 2]) << 16 | uint32_t(buf[i + 3]) << 24;
    };
    if (len < 8 || word(0) >> 27 != kTxTypeNotify) return false;
    uint32_t left = (word(0) >> 16) & 0x3ffu;
    if (((word(4) >> 16) & 0xfu) < 4) return true; /* a format we do not know: the age limit frees the buffers */
    for (uint32_t at = 8; left && at <= len - 4; at += 4) {
        const uint32_t info = word(at);
        if (info & (3u << 30)) continue; /* which station, or how it went */
        for (int i = 0; i < 2; ++i) {
            const uint32_t id = (info >> (15 * i)) & 0x7fffu;
            if (id == 0x7fffu || !left) continue;
            --left;
            if (id < kTxFramesMax && (tx.busy[id / 32] & (1u << id % 32))) {
                const uint32_t ms = tx.age[id];
                ++tx.done_ms[ms == 0 ? 0 : ms < 3 ? 1 : ms < 10 ? 2 : ms < 100 ? 3 : 4];
                release(tx, id);
            }
        }
    }
    return true;
}

void tx_age(Tx &tx, uint32_t limit) noexcept {
    for (uint32_t i = 0; tx.in_card && i < kTxFramesMax; ++i)
        if ((tx.busy[i / 32] & (1u << i % 32)) && ++tx.age[i] >= limit) {
            release(tx, i);
            ++tx.reclaimed;
        }
}

} // namespace malum::mt7925
