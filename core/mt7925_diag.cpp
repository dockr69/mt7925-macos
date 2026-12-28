/* See mt7925_diag.hpp. */
#include "mt7925_diag.hpp"
#include "mt7925_radio.hpp"

namespace malum::mt7925 {

namespace {

void count_action(RxDiag &d, uint8_t category, uint8_t code) noexcept {
    for (auto &a : d.action)
        if (!a.count || (a.category == category && a.code == code)) {
            a.category = category, a.code = code;
            ++a.count;
            return;
        }
    ++d.action_more;
}

uint32_t word_at(const uint8_t *p) noexcept {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

void count_rate(RateCount &c, uint8_t mode, uint8_t idx, uint8_t nss, uint8_t bw, bool sgi) noexcept {
    const uint32_t m = mode == 0                  ? kRateCck
                       : mode == 1                ? kRateOfdm
                       : mode <= 3                ? kRateHt
                       : mode == 4                ? kRateVht
                       : mode >= 8 && mode <= 11  ? kRateHe
                       : mode >= 13 && mode <= 15 ? kRateEht
                                                  : kRateOtherMode;
    ++c.mode[m];
    if (m == kRateOfdm) { /* the hardware's numbers of 6 to 54 Mbit/s */
        static constexpr uint8_t kHw[8] = {11, 15, 10, 14, 9, 13, 8, 12};
        for (uint32_t i = 0; i < 8; ++i)
            c.ofdm[i] += (idx & 0xfu) == kHw[i];
    } else if (m != kRateCck && m != kRateOtherMode) {
        ++c.mcs[idx & 15u];
        c.nss2 += nss >= 2 || (m == kRateHt && idx >= 8);
    }
    c.bw40 += bw == 1;
    c.bw80 += bw == 2;
    c.sgi += sgi;
}

/* The transmit status records of a status packet: from the fifth word, twelve words apart (mt7925_rx_check, the
 * PCIe path) or from the third, eight apart (mt7925_queue_rx_skb); which of the two this card does is not known. Or
 * those of an event, as tags (mt7925_mcu_tx_done_event). `take` says whether a record of eight words is one it
 * looks for. True if any was. */
template <typename Take> bool records_in_packet(const uint8_t *buf, uint32_t len, Take take) noexcept {
    static constexpr uint32_t kStarts[] = {16u, 8u};
    for (const uint32_t at : kStarts) {
        const uint32_t step = at == 16u ? 48u : 32u;
        bool any = false;
        for (uint32_t i = at; i + 32u <= len; i += step)
            any = take(buf + i) || any;
        if (any) return true;
    }
    return false;
}

template <typename Take> void records_in_event(const uint8_t *buf, uint32_t len, Take take) noexcept {
    constexpr uint32_t kTags = 48; /* the event header and a version word */
    for (uint32_t at = kTags; at + 4u <= len;) {
        const uint32_t tag = buf[at] | uint32_t(buf[at + 1]) << 8, n = buf[at + 2] | uint32_t(buf[at + 3])
                                                                                         << 8;
        if (n < 4u || n > len - at) return;
        if (tag == 1u && n >= 8u + 32u) (void)take(buf + at + 8); /* after a version word */
        at += n;
    }
}

/* A record about a frame to the access point, asked for with `pid`. */
bool about(const uint8_t *t, uint8_t pid) noexcept {
    return ((word_at(t) >> 23) & 3u) <= 1u && (word_at(t + 12) >> 24) == pid &&
           ((word_at(t + 8) >> 16) & 0xfffu) == kWlanPeer;
}

/* One transmit status record (mt7925_mac_add_txs); false if it is not about our data frames. */
bool tx_status(RxDiag &d, const uint8_t *t) noexcept {
    const uint32_t t0 = word_at(t), t3 = word_at(t + 12);
    if (!about(t, kTxsPid) && !about(t, kTxsBaPid)) return false;
    ++d.tx_status;
    d.tx_failed += (t0 & (7u << 16)) != 0; /* no acknowledgement, for any of three reasons */
    d.tx_tries += (word_at(t + 20) >> 25) & 0x1fu;
    d.tx_dbm = word_at(t + 4) & 0xffu;
    uint8_t nss = static_cast<uint8_t>(((t0 >> 10) & 0xfu) + 1u);
    if ((t3 & (1u << 7)) && nss > 1) nss /= 2; /* space-time block code */
    count_rate(d.tx_rate, static_cast<uint8_t>((t0 >> 6) & 0xfu), static_cast<uint8_t>(t0 & 0x3fu), nss,
               static_cast<uint8_t>(t0 >> 29), false);
    return true;
}

void status_packet(RxDiag &d, const uint8_t *buf, uint32_t len) noexcept {
    if (records_in_packet(buf, len, [&d](const uint8_t *t) { return tx_status(d, t); })) return;
    if (!d.tx_unmatched++)
        for (uint32_t i = 0; i < 8 && 4 * i + 4 <= len; ++i)
            d.raw[i] = word_at(buf + 4 * i);
}

/* An event: its number, and the transmit status it may carry. */
void event_packet(RxDiag &d, const uint8_t *buf, uint32_t len) noexcept {
    if (len <= kEventEid) return;
    const uint8_t eid = buf[kEventEid];
    bool counted = false;
    for (auto &e : d.event)
        if (!counted && (!e.count || e.eid == eid)) {
            e.eid = eid;
            ++e.count;
            counted = true;
        }
    d.event_more += !counted;
    if (eid == kEventTxDone) records_in_event(buf, len, [&d](const uint8_t *t) { return tx_status(d, t); });
}

} // namespace

void diag_buffer(RxDiag &d, bool data_ring, const uint8_t *buf, uint32_t len,
                 const uint8_t bssid[6]) noexcept {
    if (len < 4) return;
    const uint32_t d0 =
        uint32_t(buf[0]) | uint32_t(buf[1]) << 8 | uint32_t(buf[2]) << 16 | uint32_t(buf[3]) << 24;
    const uint32_t type = d0 >> 27;
    RxFrame rx;
    const bool frame = parse_rx(buf, len, rx);
    ++d.types[data_ring][frame       ? kDiagFrame
                         : type == 6 ? kDiagTxNotice
                         : type == 7 ? kDiagEvent
                                     : kDiagOtherType];
    if (!frame) {
        if (type == 7)
            event_packet(d, buf, len);
        else if (type == 0 && (d0 & 0xffffu) >= 48u && (d0 & 0xffffu) <= len)
            status_packet(d, buf, d0 & 0xffffu);
        return;
    }
    if (rx.header_translated) {
        if (rx.has_rate && !(rx.data[0] & 1u) && rx.wlan_idx == kWlanPeer)
            count_rate(d.rx_rate, rx.rate_mode, rx.rate_idx, rx.nss, rx.bw, rx.short_gi);
        return;
    }
    if (rx.len < 16) return;
    const uint8_t fc = rx.data[0], flags = rx.data[1];
    if ((fc & 0x0cu) == 0x04u) {
        ++(fc == 0x84 ? d.bar : d.control);
        return;
    }
    if ((fc & 0x0cu) != 0 || rx.len < 24) return;
    ++d.mgmt[fc >> 4];
    if (flags & 0x40u) ++d.hidden;
    if (flags & 0x80u) ++d.htc;
    if (fc != 0xd0 || (flags & 0x40u)) return;
    for (uint32_t i = 0; i < 6; ++i)
        if (rx.data[10 + i] != bssid[i]) return;
    const uint32_t at = 24u + (flags & 0x80u ? 4u : 0u);
    if (rx.len >= at + 2) count_action(d, rx.data[at], rx.data[at + 1]);
}

bool tx_status_sn(const uint8_t *buf, uint32_t len, uint8_t pid, uint16_t &sn) noexcept {
    if (len < 4) return false;
    const uint32_t d0 = word_at(buf), type = d0 >> 27, bytes = d0 & 0xffffu;
    bool found = false;
    const auto take = [&](const uint8_t *t) {
        if (!about(t, pid)) return false;
        sn = static_cast<uint16_t>(word_at(t + 4) >> 20); /* MT_TXS1_SEQNO */
        found = true;
        return true;
    };
    RxFrame rx;
    if (parse_rx(buf, len, rx)) return false;
    if (type == 7 && len > kEventEid && buf[kEventEid] == kEventTxDone)
        records_in_event(buf, len, take);
    else if (type == 0 && bytes >= 48u && bytes <= len)
        (void)records_in_packet(buf, bytes, take);
    return found;
}

void diag_error(RxDiag &d, const RxFrame &rx) noexcept {
    d.bad_fcs += rx.fcs_error;
    d.bad_icv += rx.icv_error;
    d.bad_mic += rx.mic_error;
    d.bad_cipher += rx.cipher_mismatch;
    d.bad_fc = rx.header_translated || rx.len < 2
                   ? rx.fc
                   : static_cast<uint16_t>(rx.data[0] | uint16_t(rx.data[1]) << 8);
}

} // namespace malum::mt7925
