/* See mt7925_link.hpp. */
#include "mt7925_link.hpp"

namespace malum::mt7925 {

namespace {

constexpr uint16_t kReasonLeaving = 3, kStatusDeclined = 37;

static_assert(kEthBytes == wlan::kEthMax);

void copy(uint8_t *to, const uint8_t *from, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        to[i] = from[i];
}
bool same(const uint8_t *a, const uint8_t *b, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return false;
    return true;
}
uint64_t pn_of(const uint8_t pn[6]) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 6; ++i)
        v = v << 8 | pn[i];
    return v;
}

void forget(Link &l) noexcept {
    l.pairwise_in = false;
    for (int i = 0; i < 4; ++i)
        l.group_in[i] = false;
    for (int i = 0; i < 16; ++i) {
        l.pairwise_key[i] = 0;
        for (int k = 0; k < 4; ++k)
            l.group_key[k][i] = 0;
    }
}

void down(Link &l, LinkFail why) noexcept {
    l.ht = false;
    for (auto &a : l.ask)
        a.pending = false;
    l.rx_ended = false;
    l.tx_ba.state = TxBa::kIdle;
    l.tx_ba.tries = 0;
    l.tx_ba.wait_ms = l.tx_ba.frames = 0;
    l.tx_ba.answer.pending = l.tx_ba.stop = false;
    l.tx.probe = false;
    if (l.reorder) reorder_stop(*l.reorder, nullptr, nullptr);
    if (l.state == LinkState::kDown) return;
    l.state = LinkState::kDown;
    l.fail = why;
    forget(l);
    (void)sta_remove(*l.dev);
    (void)bss_update(*l.dev, l.bss, l.own, false);
}

bool protects(const Link &l) noexcept {
    return l.proof != wlan::Proof::kPsk && l.pairwise_in;
}

/* A management frame of an associated station, protected if the link asks for it. */
Err send_robust(Link &l, uint8_t *frame, uint32_t len) noexcept {
    if (protects(l)) frame[1] |= 0x40;
    return send_mgmt(*l.dev, l.tx, frame, len, l.bss.band == wlan::kBand2g ? kRateCck1 : kRateOfdm6);
}

/* Whether a deauthentication, disassociation or action may be believed. Frames to all are never: their BIP check
 * is not done here, so they count as unprotected. */
bool authentic(Link &l, const RxFrame &rx) noexcept {
    if (!protects(l)) return !(rx.data[1] & 0x40);
    const bool sealed = (rx.data[1] & 0x40) && !(rx.data[4] & 1u) && !rx.cipher_mismatch &&
                        rx.sec_mode == kCipherCcmpMcu && l.pairwise_in && rx.key_id == 0 &&
                        rx.wlan_idx == kWlanPeer && rx.has_pn && pn_of(rx.pn) > l.mgmt_pn;
    if (sealed) {
        l.mgmt_pn = pn_of(rx.pn);
        return true;
    }
    ++l.forged;
    return false;
}

/* Whether a data frame may go up, and its packet number taken note of. */
bool fresh(Link &l, const RxFrame &rx, bool group, bool eapol) noexcept {
    if (rx.sec_mode == 0) {
        if (eapol && !group) return true; /* the handshake starts in the clear; the helper checks its MIC */
        ++l.unprotected;
        return false;
    }
    if (rx.sec_mode != kCipherCcmpMcu || rx.key_id > 3 ||
        (group ? !l.group_in[rx.key_id] : !l.pairwise_in || rx.key_id)) { /* the pairwise key's number is 0 */
        ++l.bad;
        if (l.diag) ++l.diag->bad_key, l.diag->bad_sec = rx.sec_mode;
        return false;
    }
    if (!rx.has_pn) {
        ++l.no_pn;
        return !kRequirePn;
    }
    uint64_t &last = group ? l.group_pn[rx.key_id] : l.pairwise_pn[rx.has_sn ? rx.tid & 7u : 0];
    const uint64_t pn = pn_of(rx.pn);
    uint16_t *const sn = l.diag && rx.has_sn && !group ? &l.diag->last_sn[rx.tid & 15u] : nullptr;
    if (pn <= last) {
        ++l.replayed;
        if (rx.retry) ++l.repeats; /* the access point missed our acknowledgement: expected, not an attack */
        if (sn && rx.retry && *sn == rx.sn + 1u) ++l.diag->duplicates;
        return false;
    }
    last = pn;
    if (sn) *sn = static_cast<uint16_t>(rx.sn + 1u);
    return true;
}

void deliver(Link &l, const RxFrame &rx, const uint8_t *eth, uint32_t len) noexcept {
    const bool eapol = (uint32_t(eth[12]) << 8 | eth[13]) == wlan::kEtherEapol, group = eth[0] & 1u;
    if (!fresh(l, rx, group, eapol)) return; /* first: a packet addressed elsewhere uses up its number too */
    if (!group && !same(eth, l.own, 6)) return;
    if (eapol) {
        if (l.host.eapol) l.host.eapol(l.host.ctx, eth, len);
    } else if (l.state == LinkState::kUp && l.host.data) {
        ++l.delivered;
        l.host.data(l.host.ctx, eth, len);
    }
}

void reordered(void *context, const RxFrame &rx) noexcept {
    deliver(*static_cast<Link *>(context), rx, rx.data, rx.len);
}

/* Whether a frame may move the reorder window: only one that would be delivered in its turn. The sequence number
 * is not authenticated, so a forged, clear or repeated frame must not get there. */
bool may_reorder(const Link &l, const RxFrame &rx) noexcept {
    return l.ht && l.reorder->active && !(rx.data[0] & 1u) && rx.has_sn && rx.tid == 0 &&
           rx.sec_mode == kCipherCcmpMcu && rx.key_id == 0 && l.pairwise_in && rx.has_pn &&
           pn_of(rx.pn) > l.pairwise_pn[0];
}

/* The access point wants to aggregate: TID 0 is accepted, others are declined and arrive one by one. */
void answer_addba(Link &l, uint8_t tid) noexcept {
    const auto a = l.ask[tid];
    l.ask[tid].pending = false;
    const uint32_t ours = l.dev->rx_data.entries == kRxLargeEntries ? kBaSlots : kBaWindow;
    const bool take_it = tid == 0;
    const uint16_t window = static_cast<uint16_t>(a.size && a.size < ours ? a.size : ours);
    if (take_it) {
        reorder_stop(*l.reorder, reordered, &l);
        if (sta_rx_ba(*l.dev, 0, a.ssn, window) != Err::kOk) { /* unanswered: asked again */
            ++l.addba_failed;
            return;
        }
        reorder_start(*l.reorder, a.ssn, window);
    }
    ++(take_it ? l.addba_taken : l.addba_declined);
    uint8_t frame[wlan::kMgmtMax];
    const uint32_t n = wlan::build_addba_response(frame, l.own, l.bss.bssid, a.dialog, tid,
                                                  take_it ? 0 : kStatusDeclined, take_it ? window : 0);
    (void)send_robust(l, frame, n);
}

/* The attempt is over: a pause before the next. */
void tx_ba_pause(Link &l) noexcept {
    l.tx_ba.state = TxBa::kIdle;
    l.tx_ba.wait_ms = kTxBaPauseMs;
    l.tx_ba.frames = 0;
    l.tx.probe = false;
}

/* Our own block-ack session: what arrived for it, then the clock. The card's commands are sent from here, never
 * from inside the loop that empties its rings. */
void run_tx_ba(Link &l, uint32_t elapsed_ms) noexcept {
    auto &t = l.tx_ba;
    if (!l.ht || l.state != LinkState::kUp) return;
    if (t.stop) {
        t.stop = false;
        ++t.stopped;
        (void)sta_tx_ba(*l.dev, 0, t.ssn, t.window, false);
        tx_ba_pause(l);
    }
    const uint32_t passed = elapsed_ms < t.wait_ms ? elapsed_ms : t.wait_ms;
    switch (t.state) {
    case TxBa::kIdle:
        t.wait_ms -= passed;
        if (t.wait_ms || t.frames < kTxBaAfter || t.tries >= kTxBaTries) return;
        t.state = TxBa::kProbe;
        t.have_sn = false;
        t.wait_ms = kTxBaWaitMs;
        l.tx.probe = true;
        return;
    case TxBa::kProbe: {
        if (l.tx.probe) return; /* no frame to ask about yet */
        if (!t.have_sn) {
            t.wait_ms -= passed;
            if (t.wait_ms) return;
            ++t.tries, ++t.timeouts;
            tx_ba_pause(l);
            return;
        }
        /* the number after the last frame the card has from us */
        t.ssn = static_cast<uint16_t>((t.sn + 1u + l.tx.since_probe) & 0xfffu);
        if (!++l.dialogs) ++l.dialogs;
        t.dialog = l.dialogs;
        uint8_t frame[wlan::kMgmtMax];
        const uint32_t n = wlan::build_addba_request(frame, l.own, l.bss.bssid, t.dialog, 0, kBaSlots, t.ssn);
        if (send_robust(l, frame, n) != Err::kOk) return; /* no buffer: the next pass */
        ++t.tries, ++t.asked;
        t.state = TxBa::kAsked;
        t.answer.pending = false;
        t.wait_ms = kTxBaWaitMs;
        return;
    }
    case TxBa::kAsked:
        if (t.answer.pending) {
            t.answer.pending = false;
            t.window = static_cast<uint16_t>(t.answer.size < kBaSlots ? t.answer.size : kBaSlots);
            if (!t.answer.status && t.window && sta_tx_ba(*l.dev, 0, t.ssn, t.window, true) == Err::kOk) {
                t.state = TxBa::kOn;
                t.wait_ms = 0;
                ++t.taken;
            } else {
                ++t.refused;
                tx_ba_pause(l);
            }
            return;
        }
        t.wait_ms -= passed;
        if (t.wait_ms) return;
        ++t.timeouts;
        tx_ba_pause(l);
        return;
    case TxBa::kOn:
        return;
    }
}

/* One received 802.11 or translated frame. `mgmt` receives what the join waits for. */
void take(Link &l, const uint8_t *buf, uint32_t len, wlan::MgmtInfo *mgmt) noexcept {
    if (tx_done(l.tx, buf, len)) return;
    RxFrame rx;
    if (!parse_rx(buf, len, rx)) {
        if (l.diag) ++l.diag->unparsed;
        return;
    }
    if (l.state == LinkState::kDown) return;
    /* A mismatch only says that the card did not decrypt it: with keys in, it says so of every beacon. */
    const bool management = !rx.header_translated && !(rx.data[0] & 0x0cu);
    if (rx.fcs_error || rx.icv_error || rx.mic_error || (rx.cipher_mismatch && !management)) {
        for (uint32_t i = 0; !l.bad && i < 16; ++i)
            l.first_bad[i / 4] = l.first_bad[i / 4] >> 8 | uint32_t(buf[i]) << 24;
        ++l.bad;
        if (rx.len >= 6 && same(rx.header_translated ? rx.data : rx.data + 4, l.own, 6)) ++l.bad_to_us;
        if (l.diag) diag_error(*l.diag, rx);
        return;
    }
    if (rx.amsdu) {
        /* Not supported and never agreed to. Its A-MSDU bit is not authenticated, and the card splits the payload
         * accordingly: a sender on the network could make frames of its own choosing (CVE-2020-24588). */
        ++l.amsdu;
        return;
    }
    if (rx.header_translated) {
        /* assumption: a translated unicast frame carries the access point's station index */
        const bool sized = rx.len >= wlan::kEthHeader && rx.len <= wlan::kEthMax;
        if (!sized || (!(rx.data[0] & 1u) && rx.wlan_idx != kWlanPeer)) {
            if (l.diag) ++(sized ? l.diag->station : l.diag->length);
            return;
        }
        l.quiet_ms = 0;
        if (!(rx.data[0] & 1u)) ++(rx.has_sn ? l.numbered : l.unnumbered);
        if (may_reorder(l, rx))
            reorder_push(*l.reorder, rx.sn, rx, reordered, &l);
        else
            deliver(l, rx, rx.data, rx.len);
        return;
    }
    if (rx.len >= wlan::kMacHeader && same(rx.data + 10, l.bss.bssid, 6)) {
        l.quiet_ms = 0;
        if (management && rx.has_signal) l.signal = rx.signal;
        if (rx.data[0] == 0x80) {
            ++l.heard;
            if (wlan::beacon_holds(rx.data, rx.len, l.aid)) l.held = true;
        }
    }
    bool believed = true;
    if (management && wlan::robust(rx.data, rx.len) && same(rx.data + 10, l.bss.bssid, 6))
        believed = authentic(l, rx);
    const wlan::MgmtInfo m = wlan::parse_mgmt(rx.data, rx.len, l.own, l.bss.bssid, believed);
    const bool goodbye = m.kind == wlan::Mgmt::kDeauth || m.kind == wlan::Mgmt::kDisassoc;
    if (!believed) {
        if (goodbye && protects(l) && !l.query.asking) {
            l.query.asking = true;
            l.query.tries = 0;
            l.query.left_ms = 0;
            l.reason = m.reason;
        }
        return;
    }
    if (m.kind == wlan::Mgmt::kSaQuery) {
        l.query.answer = protects(l);
        l.query.answer_id = m.query;
        return;
    }
    if (m.kind == wlan::Mgmt::kSaAnswer) {
        if (protects(l) && l.query.asking && l.query.tries && m.query == l.query.id) l.query.asking = false;
        return;
    }
    if (m.kind == wlan::Mgmt::kAuth && l.proof != wlan::Proof::kPsk) {
        const uint32_t head = wlan::kMacHeader + (rx.data[1] & 0x80 ? 4u : 0u), n = rx.len - head;
        if (l.state == LinkState::kJoining && l.auth_count < 2 && n <= kAuthBodyMax) {
            auto &slot = l.auth[l.auth_count++];
            slot.len = static_cast<uint16_t>(n);
            copy(slot.body, rx.data + head, n);
        }
        return;
    }
    if (goodbye) {
        l.reason = m.reason;
        down(l, LinkFail::kDeauthenticated);
        return;
    }
    if (m.kind == wlan::Mgmt::kAddbaAnswer) {
        auto &t = l.tx_ba;
        if (t.state == TxBa::kAsked && m.dialog == t.dialog && m.tid == 0 && !t.answer.pending)
            t.answer = {true, static_cast<uint16_t>(m.status || m.immediate ? m.status : 1), m.size};
        else
            ++t.ignored;
        return;
    }
    if (m.kind == wlan::Mgmt::kAddba || m.kind == wlan::Mgmt::kDelba) {
        /* the access point may ask right behind its association answer, before the join knows it is 802.11n */
        const bool joining = m.kind == wlan::Mgmt::kAddba && l.reorder && l.state == LinkState::kJoining;
        if (!l.ht && !joining) return;
        if (m.kind == wlan::Mgmt::kAddba)
            l.ask[m.tid & 15u] = {true, m.dialog, m.ssn,
                                  m.size}; /* commands wait until the ring is drained */
        else if (m.tid == 0 && m.initiator)
            reorder_stop(*l.reorder, reordered, &l);
        else if (m.tid == 0 && l.tx_ba.state == TxBa::kOn)
            l.tx_ba.stop = true; /* the receiver of our aggregates gives the session up */
        return;
    }
    if (m.kind != wlan::Mgmt::kNone) {
        if (mgmt) *mgmt = m;
        return;
    }
    if (const uint32_t n = wlan::to_ethernet(rx.data, rx.len, l.bss.bssid, l.dev->work->eth, kEthBytes))
        deliver(l, rx, l.dev->work->eth, n);
    else if (l.diag && (rx.data[0] & 0x4cu) == 0x08u) /* data with a body */
        ++l.diag->convert;
}

/* The firmware heard block-ack frames of the access point, which it does not hand on. Requests are queued and
 * answered by poll(); nothing is sent and nothing goes up from here. */
void ba_news(Link &l, const uint8_t *body, uint32_t len) noexcept {
    /* the access point may ask right behind its association answer, before the join knows it is 802.11n */
    if (l.state == LinkState::kDown || !(l.ht || (l.reorder && l.state == LinkState::kJoining))) return;
    if (protects(l)) { /* the firmware does not say whether the frame was a protected one */
        ++l.forged;
        return;
    }
    uint32_t at = 0;
    for (BaEvent e{}; next_ba_event(body, len, at, e);) {
        if (e.wlan != kWlanPeer || e.tid >= 16) continue;
        switch (e.news) {
        case BaNews::kRxAdd:
            ++l.fw_rx_add;
            l.ask[e.tid] = {true, e.dialog, e.ssn, e.window};
            break;
        case BaNews::kRxDelete:
            ++l.fw_rx_delete;
            l.ask[e.tid].pending = false;
            if (!e.tid) l.rx_ended = true;
            break;
        case BaNews::kTxAdd:
            ++l.fw_tx_add;
            l.fw_tx_window = e.window;
            break;
        }
    }
}

/* False if the buffer is a frame or a notice, not an event. */
bool firmware_event(Link &l, const uint8_t *buf, uint32_t len, bool *roc_granted) noexcept {
    /* events carry packet type 7 without the frame flag, which parse_rx refuses */
    RxFrame probe;
    if (len < kEventHeader || parse_rx(buf, len, probe) || buf[3] >> 3 == 6) return false;
    if (buf[37] != 0) return true; /* a late answer to a command */
    /* Not the end of the link: Linux heeds this only with the firmware's beacon filter on, which we do not use.
     * On the board it came while traffic flowed. Silence decides (kLostMs). */
    if (buf[kEventEid] == kEventBeaconLoss) ++l.beacon_loss;
    /* the grant: a tag, a length, BSS, token, status 0 */
    if (buf[kEventEid] == kEventRoc && roc_granted && len >= kEventHeader + 11 &&
        buf[kEventHeader + 9] == kRocToken && buf[kEventHeader + 10] == 0)
        *roc_granted = true;
    if (buf[kEventEid] == kEventBa) ba_news(l, buf + kEventHeader, len - kEventHeader);
    return true;
}

/* What a command overtook on the event ring (Dev::stray). */
void stray(void *context, const uint8_t *buf, uint32_t len) noexcept {
    Link &l = *static_cast<Link *>(context);
    if (!tx_done(l.tx, buf, len)) (void)firmware_event(l, buf, len, nullptr);
}

/* Dev::spill. Only data of a link that is up: a management frame may end it, which takes a command of its own, and a
 * handshake frame may change the keys the command is about. While a key is renewed data is dropped: which of the two
 * decrypted it, and so which packet numbers it belongs to, is not known. */
bool spill(void *context) noexcept {
    Link &l = *static_cast<Link *>(context);
    uint8_t *const buf = l.dev->work->frame;
    uint32_t len = 0;
    if (l.state != LinkState::kUp || !ring_peek(*l.dev, l.dev->rx_data, buf, kRxBufBytes, len)) return false;
    if (len > kRxBufBytes) len = kRxBufBytes;
    RxFrame rx;
    if (!parse_rx(buf, len, rx) || !rx.header_translated || rx.len < wlan::kEthHeader ||
        (uint32_t(rx.data[12]) << 8 | rx.data[13]) == wlan::kEtherEapol)
        return false;
    ring_release(*l.dev, l.dev->rx_data);
    ++l.spilled;
    if (l.keying) return true;
    take(l, buf, len, nullptr);
    return true;
}

bool drain(Link &l, wlan::MgmtInfo *mgmt, bool *roc_granted) noexcept {
    bool any = false;
    uint8_t *const buf = l.dev->work->frame;
    Ring *const rings[] = {&l.dev->rx_mcu, &l.dev->rx_data};
    for (Ring *ring : rings)
        for (uint32_t i = 0; i < ring->entries; ++i) {
            uint32_t len = 0;
            if (ring_receive(*l.dev, *ring, buf, kRxBufBytes, len, 0) != Err::kOk) break;
            any = true;
            if (l.diag)
                diag_buffer(*l.diag, ring == &l.dev->rx_data, buf, len < kRxBufBytes ? len : kRxBufBytes,
                            l.bss.bssid);
            if (ring == &l.dev->rx_data) {
                if (i + 1 > l.burst) l.burst = i + 1;
                if (i + 1 == ring->entries - 1) ++l.ring_full; /* the card had no buffer left */
            }
            if (len > kRxBufBytes) len = kRxBufBytes;
            if (l.tx_ba.state == TxBa::kProbe && !l.tx.probe && !l.tx_ba.have_sn)
                l.tx_ba.have_sn = tx_status_sn(buf, len, kTxsBaPid, l.tx_ba.sn);
            if (ring == &l.dev->rx_mcu && firmware_event(l, buf, len, roc_granted)) continue;
            take(l, buf, len, mgmt);
        }
    return any;
}

/* Takes what the card has decrypted so far off the data ring and drops the unicast frames, held ones included. */
void discard_unicast(Link &l) noexcept {
    uint8_t *const buf = l.dev->work->frame;
    for (uint32_t i = 0; i < l.dev->rx_data.entries; ++i) {
        uint32_t len = 0;
        if (ring_receive(*l.dev, l.dev->rx_data, buf, kRxBufBytes, len, 0) != Err::kOk) break;
        if (len > kRxBufBytes) len = kRxBufBytes;
        RxFrame rx;
        if (parse_rx(buf, len, rx) &&
            (rx.header_translated
                 ? !(rx.data[0] & 1u)
                 : rx.len >= wlan::kMacHeader && (rx.data[0] & 0x0cu) == 0x08u && !(rx.data[4] & 1u)))
            continue;
        take(l, buf, len, nullptr);
    }
    if (l.reorder) reorder_drop(*l.reorder);
}

/* Sends `frame` and waits for the answer of kind `want`, a few times. */
bool exchange(Link &l, const uint8_t *frame, uint32_t len, wlan::Mgmt want, wlan::MgmtInfo &got) noexcept {
    const uint8_t rate = l.bss.band == wlan::kBand2g ? kRateCck1 : kRateOfdm6;
    for (uint32_t t = 0; t < kJoinTries && l.state != LinkState::kDown; ++t) {
        if (send_mgmt(*l.dev, l.tx, frame, len, rate) != Err::kOk) return false;
        for (uint32_t ms = 0; ms < kJoinWaitMs && l.state != LinkState::kDown; ++ms) {
            got = {};
            (void)drain(l, &got, nullptr);
            if (got.kind == want) return true;
            l.dev->io.sleep_us(l.dev->io.ctx, 1000);
        }
    }
    return false;
}

LinkFail authenticate_sae(Link &l) noexcept {
    uint8_t frame[wlan::kMacHeader + kAuthBodyMax];
    const uint8_t rate = l.bss.band == wlan::kBand2g ? kRateCck1 : kRateOfdm6;
    bool again = false;
    l.auth_count = 0;
    for (uint32_t tries = 0; tries < kSaeTries && l.state != LinkState::kDown;) {
        const uint8_t *body = nullptr;
        const uint32_t n = l.sae.frame(l.sae.ctx, again, body);
        if (!n || n > kAuthBodyMax) return LinkFail::kAuthRefused;
        if (send_mgmt(*l.dev, l.tx, frame, wlan::build_auth_body(frame, l.own, l.bss.bssid, body, n), rate) !=
            Err::kOk)
            return LinkFail::kCard;
        bool send = false;
        for (uint32_t ms = 0; !send && ms < kSaeWaitMs && l.state != LinkState::kDown; ++ms) {
            (void)drain(l, nullptr, nullptr);
            uint32_t used = 0;
            while (!send && used < l.auth_count) {
                const auto &a = l.auth[used++];
                const SaeStep step = l.sae.input(l.sae.ctx, a.body, a.len);
                if (step == SaeStep::kAccepted) return LinkFail::kNone;
                if (step == SaeStep::kFailed) {
                    l.status =
                        static_cast<uint16_t>(a.body[4] | a.body[5] << 8); /* at least 6 bytes: parse_mgmt */
                    return !l.status && a.body[2] == 2 ? LinkFail::kPassword : LinkFail::kAuthRefused;
                }
                send = step == SaeStep::kSend;
            }
            if (used == 1 && l.auth_count == 2) l.auth[0] = l.auth[1];
            l.auth_count -= used;
            if (!send) l.dev->io.sleep_us(l.dev->io.ctx, 1000);
        }
        again = !send; /* an answer: the count starts over. The exchange itself has an end. */
        tries = send ? 0 : tries + 1;
    }
    return l.state == LinkState::kDown ? l.fail : LinkFail::kNoAuth;
}

LinkFail associate(Link &l) noexcept {
    Dev &dev = *l.dev;
    bool granted = false;
    if (set_fixed_rates(dev.io) != Err::kOk || bss_update(dev, l.bss, l.own, false) != Err::kOk ||
        sta_update(dev, l.bss, false, 0) != Err::kOk || roc_acquire(dev, l.bss, kRocMs) != Err::kOk)
        return LinkFail::kCard;
    for (uint32_t ms = 0; !granted && ms < 1000; ++ms) {
        (void)drain(l, nullptr, &granted);
        if (!granted) dev.io.sleep_us(dev.io.ctx, 1000);
    }
    if (!granted) return LinkFail::kNoGrant;

    uint8_t frame[wlan::kMgmtMax];
    wlan::MgmtInfo got{};
    uint32_t n = 0;
    if (l.proof == wlan::Proof::kPsk) {
        n = wlan::build_auth(frame, l.own, l.bss.bssid);
        if (!exchange(l, frame, n, wlan::Mgmt::kAuth, got)) return LinkFail::kNoAuth;
        l.status = got.status;
        if (got.status || got.algorithm != 0 || got.sequence != 2) return LinkFail::kAuthRefused;
    } else if (const LinkFail why = authenticate_sae(l); why != LinkFail::kNone) {
        return why;
    }
    const bool offer = l.reorder && ((l.bss.ht && l.bss.wmm) || (l.bss.six && l.bss.he));
    n = wlan::build_assoc(frame, l.own, l.bss, offer, dev.rx_data.entries == kRxLargeEntries, l.proof);
    if (!exchange(l, frame, n, wlan::Mgmt::kAssoc, got)) return LinkFail::kNoAssoc;
    l.status = got.status;
    if (got.status || !got.aid || got.aid > 2007) return LinkFail::kAssocRefused;
    l.aid = got.aid;
    l.ht = offer && (l.bss.six ? got.he : got.ht);
    l.bss.he = l.bss.he && got.he;
    l.bss.eht = l.bss.he && l.bss.eht && got.eht;
    if (l.bss.vht && !got.vht) {
        l.bss.vht = false;
        if (l.bss.width > wlan::Width::k40) wlan::narrow(l.bss);
    }
    /* in Linux's order (mt7925_mac_link_sta_assoc): the BSS, the station's admission counts, the station */
    if (bss_update(dev, l.bss, l.own, true, l.ht) != Err::kOk || wtbl_clear(dev.io, kWlanPeer) != Err::kOk ||
        sta_update(dev, l.bss, true, got.aid, l.ht) != Err::kOk)
        return LinkFail::kCard;
    /* the link works without these two: a refusal is reported, not fatal */
    l.edca_sent = l.ht && got.has_edca && set_edca(dev, got.edca) == Err::kOk;
    l.ps_off = set_power_save_off(dev) == Err::kOk;
    return LinkFail::kNone;
}

} // namespace

const char *fail_name(LinkFail f) noexcept {
    switch (f) {
    case LinkFail::kNone: return "ok";
    case LinkFail::kNotFound: return "no joinable access point with that name";
    case LinkFail::kNoGrant: return "the card gave no channel";
    case LinkFail::kNoAuth: return "no authentication answer";
    case LinkFail::kAuthRefused: return "authentication refused";
    case LinkFail::kPassword:
        return "the password does not match";
    case LinkFail::kNoAssoc: return "no association answer";
    case LinkFail::kAssocRefused: return "association refused";
    case LinkFail::kDeauthenticated: return "deauthenticated";
    case LinkFail::kLost: return "access point lost";
    case LinkFail::kCard: return "the card refused a command";
    }
    return "unknown";
}

void join(Link &l, const uint8_t *ssid, uint32_t ssid_len, wlan::ScanTable &table) noexcept {
    leave(l);
    l.fail = LinkFail::kNone;
    l.reason = l.status = 0;
    static ScanTarget target;
    target = {};
    if (!ssid_len || ssid_len > sizeof(target.ssid)) {
        l.fail = LinkFail::kNotFound;
        return;
    }
    copy(target.ssid, ssid, ssid_len);
    target.ssid_len = static_cast<uint8_t>(ssid_len);
    table.count = table.dropped = 0;
    for (uint8_t band = wlan::kBand2g; band <= wlan::kBand5g; ++band) {
        ScanStats st{};
        if (l.bands & (1u << band)) (void)scan(*l.dev, band, table, st, &target);
    }
    if (!target.found) {
        l.fail = LinkFail::kNotFound;
        return;
    }
    join_bss(l, target.best);
}

void join_bss(Link &l, const wlan::Bss &bss) noexcept {
    leave(l);
    l.fail = LinkFail::kNone;
    l.reason = l.status = 0;
    l.signal = 0;
    l.bss = bss;
    if (!l.wide) wlan::narrow(l.bss);
    if (!l.use_he) l.bss.he = false;
    if (!l.use_eht || !l.bss.he) l.bss.eht = false;
    l.state = LinkState::kJoining;
    l.dev->stray = stray;
    l.dev->stray_context = &l;
    l.dev->spill = spill;
    l.quiet_ms = 0;
    l.aid = 0;
    l.held = false;
    for (uint64_t &pn : l.pairwise_pn)
        pn = 0;
    l.mgmt_pn = 0;
    l.query = {};
    const LinkFail why = associate(l);
    (void)roc_abort(*l.dev);
    if (why == LinkFail::kNone) (void)bss_channel(*l.dev, l.bss, l.ht);
    if (why != LinkFail::kNone) {
        down(l, why);
        l.fail = why;
    } else if (l.state != LinkState::kDown) {
        l.state = LinkState::kAssociated;
    }
}

void receive(Link &l, const uint8_t *buf, uint32_t len) noexcept {
    take(l, buf, len, nullptr);
}

namespace {

void run_sa_query(Link &l, uint32_t elapsed_ms) noexcept {
    uint8_t frame[wlan::kMgmtMax];
    auto &q = l.query;
    if (q.answer &&
        send_robust(l, frame, wlan::build_sa_query(frame, l.own, l.bss.bssid, true, q.answer_id)) == Err::kOk)
        q.answer = false;
    if (!q.asking) return;
    if (elapsed_ms < q.left_ms) {
        q.left_ms -= elapsed_ms;
        return;
    }
    if (q.tries == kSaQueryTries) {
        down(l, LinkFail::kDeauthenticated);
        return;
    }
    if (!q.tries) ++q.id; /* one number per question: a late answer to a repeat counts */
    if (send_robust(l, frame, wlan::build_sa_query(frame, l.own, l.bss.bssid, false, q.id)) != Err::kOk)
        return;
    ++q.tries;
    q.left_ms = kSaQueryMs;
}

} // namespace

bool poll(Link &l, uint32_t elapsed_ms) noexcept {
    const bool any = drain(l, nullptr, nullptr);
    if (l.ht && l.state != LinkState::kDown) {
        if (l.rx_ended) {
            l.rx_ended = false;
            reorder_stop(*l.reorder, reordered, &l);
        }
        for (uint8_t tid = 0; tid < 16; ++tid)
            if (l.ask[tid].pending) answer_addba(l, tid);
        reorder_age(*l.reorder, elapsed_ms, reordered, &l);
        if (l.own_tx_ba) run_tx_ba(l, elapsed_ms);
    }
    if (l.held && l.state != LinkState::kDown) {
        uint8_t frame[wlan::kMgmtMax];
        const uint8_t rate = l.bss.band == wlan::kBand2g ? kRateCck1 : kRateOfdm6;
        if (send_mgmt(*l.dev, l.tx, frame, wlan::build_null(frame, l.own, l.bss.bssid), rate) == Err::kOk) {
            l.held = false;
            ++l.woken;
        }
    }
    if (protects(l) && l.state != LinkState::kDown) run_sa_query(l, elapsed_ms);
    for (uint32_t i = 0; i < elapsed_ms && i < kTxLimitMs; ++i)
        tx_age(l.tx, kTxLimitMs);
    if (l.state == LinkState::kAssociated || l.state == LinkState::kUp) {
        l.quiet_ms += elapsed_ms;
        if (l.quiet_ms >= kLostMs) down(l, LinkFail::kLost);
    }
    return any;
}

Err send(Link &l, const uint8_t *frame, uint32_t len) noexcept {
    if (len < wlan::kEthHeader) return Err::kTooLong;
    const bool eapol = (uint32_t(frame[12]) << 8 | frame[13]) == wlan::kEtherEapol;
    if (l.state != LinkState::kUp && !(eapol && l.state == LinkState::kAssociated)) return Err::kNotReady;
    const Err e = send_data(*l.dev, l.tx, frame, len, l.pairwise_in, l.ht);
    if (e == Err::kOk && l.ht && l.state == LinkState::kUp) ++l.tx_ba.frames;
    return e;
}

Err install_key(Link &l, bool pairwise, uint8_t index, const uint8_t key[16], const uint8_t rsc[6]) noexcept {
    if (l.state != LinkState::kAssociated && l.state != LinkState::kUp) return Err::kNotReady;
    if (pairwise ? index != 0 : (index < 1 || index > 3)) return Err::kTooLong;
    uint8_t *have = pairwise ? l.pairwise_key : l.group_key[index];
    bool &in = pairwise ? l.pairwise_in : l.group_in[index];
    if (in && same(have, key, 16)) return Err::kOk;
    const bool renewed = pairwise && in;
    l.keying = true;
    const Err e = set_key(*l.dev, l.bss.bssid, pairwise, index, key, rsc);
    l.keying = false;
    if (e != Err::kOk) return e;
    if (renewed) { /* before the numbers start over: nothing the old key decrypted may meet them */
        discard_unicast(l);
        if (l.state != LinkState::kAssociated && l.state != LinkState::kUp) return Err::kNotReady;
    }
    copy(have, key, 16);
    in = true;
    if (pairwise) {
        for (uint64_t &pn : l.pairwise_pn)
            pn = 0;
        l.mgmt_pn = 0;
    } else
        l.group_pn[index] = 0;
    if (!pairwise && rsc) /* the access point's next group number; least significant byte first on the air */
        for (int i = 5; i >= 0; --i)
            l.group_pn[index] = l.group_pn[index] << 8 | rsc[i];
    return Err::kOk;
}

bool authorize(Link &l) noexcept {
    const bool group = l.group_in[1] || l.group_in[2] || l.group_in[3];
    if (l.state != LinkState::kAssociated || !l.pairwise_in || !group) return false;
    l.state = LinkState::kUp;
    return true;
}

void leave(Link &l) noexcept {
    if (l.state == LinkState::kDown) return;
    uint8_t frame[wlan::kMgmtMax];
    const uint32_t n = wlan::build_deauth(frame, l.own, l.bss.bssid, kReasonLeaving);
    /* Removing the station drops what the card still holds. An access point that missed the goodbye keeps the old
     * association and refuses the next one for a while (status 30, or no answer with WPA3). */
    if (send_robust(l, frame, n) == Err::kOk)
        for (uint32_t ms = 0; l.tx.in_card && ms < kGoodbyeMs && l.state != LinkState::kDown; ++ms) {
            (void)drain(l, nullptr, nullptr);
            if (l.tx.in_card) l.dev->io.sleep_us(l.dev->io.ctx, 1000);
        }
    down(l, LinkFail::kNone);
}

} // namespace malum::mt7925
