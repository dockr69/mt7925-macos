/* Scenarios for the join, the data path and the loss of the access point (mt7925_link.cpp), against the fake card
 * with a fake access point behind it. */
#include "mt7925_fake.hpp"

#include "../core/mt7925_control.hpp"
#include "wlan_frames_build.hpp"

namespace {

using malum::wlan::ScanTable;

const uint8_t kOwn[6] = {0x02, 0, 0, 0, 0, 0x55}, kAp[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 1};

Bytes mgmt(uint8_t fc, const Bytes &body, const uint8_t *to = kOwn) {
    Bytes v = {fc, 0, 0, 0};
    v.insert(v.end(), to, to + 6);
    v.insert(v.end(), kAp, kAp + 6);
    v.insert(v.end(), kAp, kAp + 6);
    v.insert(v.end(), {0, 0});
    v.insert(v.end(), body.begin(), body.end());
    return v;
}
/* a translated (Ethernet) frame */
Bytes eth(uint16_t type, const uint8_t *to = kOwn, uint8_t fill = 7) {
    Bytes v(to, to + 6);
    v.insert(v.end(), {2, 9, 9, 9, 9, 9, static_cast<uint8_t>(type >> 8), static_cast<uint8_t>(type)});
    v.insert(v.end(), 50, fill);
    return v;
}

struct World {
    Fake f;
    std::vector<std::pair<uint16_t, Bytes>> uni;
    std::vector<Bytes> sent; /* the frames the access point got, as the host queued them */
    std::vector<Bytes> txwi;
    std::vector<Bytes> eapol, data;
    uint16_t auth_status = 0, assoc_status = 0;
    bool silent = false, no_grant = false, no_tx_done = false;
    uint32_t token = 0;       /* of the last frame sent */
    std::vector<Bytes> ahead; /* what the card puts before the answer to the next command */
    std::vector<Bytes> line;  /* see command() */
    Bytes air, assoc_extra;   /* elements the association answer ends with */

    World() {
        f.on_uni = [this](const Bytes &m) { command(m); };
        f.on_tx = [this](uint32_t q, const Bytes &d) { frame(q, d); };
        air = rx_buffer(beacon(1, "net", 36, true, element(48, rsn_body({2}))), 36, -50);
    }
    void command(const Bytes &m) {
        const uint16_t cid = static_cast<uint16_t>(m[34] | m[35] << 8);
        const Bytes p(m.begin() + kUniHeader, m.end());
        uni.push_back({cid, p});
        for (const Bytes &b : ahead)
            CHECK(f.receive(kRxqMcu, b));
        ahead.clear();
        const Bytes answer = {static_cast<uint8_t>(cid), 0, 0, 0, 0, 0, 0, 0};
        if (!line.empty()) { /* frames for a full data ring stand in the way of the answer */
            f.on_freed = [this, seq = m[39], answer] {
                if (line.empty()) return;
                CHECK(f.receive(kRxqData, line.front()));
                line.erase(line.begin());
                if (line.empty()) f.event(seq, answer);
            };
            return;
        }
        f.event(m[39], answer);
        if (cid == kUniScan) {
            bool five = false;
            for (size_t at = 4; at + 4 <= p.size(); at += p[at + 2] | p[at + 3] << 8)
                if (p[at] == 12) five = p[at + 8] == 2;
            if (five) f.receive(kRxqData, air);
            Bytes done(kEventHeader + 4, 0);
            done[kEventEid] = kEventScanDone;
            f.receive(kRxqMcu, done);
        }
        if (cid == kUniRoc && p[4] == 0 && !no_grant) {
            Bytes e(kEventHeader + 28, 0);
            e[kEventEid] = kEventRoc;
            e[kEventHeader + 9] = kRocToken;
            f.receive(kRxqMcu, e);
        }
    }
    void frame(uint32_t q, const Bytes &d) {
        CHECK(q == kTxqBand0);
        const uint32_t pa = Fake::le32(&d[40]), len = (d[44] | d[45] << 8) & 0xfff;
        CHECK((d[45] & 0x80) && (d[33] & 0x80));
        const uint8_t *p = f.at(pa, len);
        sent.emplace_back(p, p + len);
        txwi.emplace_back(d.begin(), d.begin() + 32);
        CHECK((Fake::le32(&d[0]) & 0xffff) == len + 32);
        token = static_cast<uint32_t>(d[32] | (d[33] & 0x7f) << 8);
        if (!no_tx_done) { /* "that one is done" */
            Bytes n;
            word(n, 12 | 1u << 16 | 6u << 27), word(n, 4u << 16);
            word(n, static_cast<uint32_t>(d[32] | (d[33] & 0x7f) << 8) | 0x7fffu << 15);
            CHECK(f.receive(kRxqMcu, n));
        }
        if (silent || len < 24) return;
        const Bytes &s = sent.back();
        if (s[0] == 0xb0) f.receive(kRxqData, rx_buffer(mgmt(0xb0, {0, 0, 2, 0, static_cast<uint8_t>(auth_status), 0}), 36, -50));
        if (s[0] == 0x00) {
            Bytes answer = {0x11, 0, static_cast<uint8_t>(assoc_status), 0, 3, 0xc0};
            answer.insert(answer.end(), assoc_extra.begin(), assoc_extra.end());
            f.receive(kRxqData, rx_buffer(mgmt(0x10, answer), 36, -50));
        }
    }
    static void on_eapol(void *ctx, const uint8_t *p, uint32_t n) { static_cast<World *>(ctx)->eapol.emplace_back(p, p + n); }
    static void on_data(void *ctx, const uint8_t *p, uint32_t n) { static_cast<World *>(ctx)->data.emplace_back(p, p + n); }

    /* a translated data frame from the access point, decrypted with key `key_id` and packet number `pn` */
    void from_ap(const Bytes &e, bool encrypted, uint64_t pn = 0, uint32_t key_id = 0, uint32_t groups = 0x5) {
        Bytes v = rx_buffer(e, 36, -50, groups, 2, kWlanPeer, encrypted ? 4 : 0, true, pn);
        v[6] |= static_cast<uint8_t>(key_id << 5);
        CHECK(f.receive(kRxqData, v));
    }
    /* A QoS data frame of TID 0 as the card translates it: group 4 carries the sequence and QoS control. */
    void qos(const Bytes &e, uint16_t sn, uint64_t pn, uint8_t qos_control = 0, uint8_t payload_format = 0,
             bool encrypted = true, bool retry = false) {
        Bytes v = rx_buffer(e, 36, -50, 0x5 | 1u << 3, 2, kWlanPeer, encrypted ? 4 : 0, true, pn);
        v[16] = payload_format; /* the fifth descriptor word */
        v[32] = 0x88, v[33] = retry ? 0x0a : 0x02;
        v[40] = static_cast<uint8_t>(sn << 4), v[41] = static_cast<uint8_t>(sn >> 4);
        v[42] = qos_control;
        CHECK(f.receive(kRxqData, v));
    }
    /* what came up, by the fill byte of each frame */
    std::vector<uint8_t> fills() const {
        std::vector<uint8_t> v;
        for (const Bytes &d : data)
            v.push_back(d.back());
        return v;
    }
};

const uint8_t kTk[16] = {1, 2, 3}, kGtk[16] = {4, 5, 6}, kRsc[6] = {10, 0, 0, 0, 0, 0};
Reorder g_reorder{};

/* Both keys in, the link up, and a block-ack session from sequence number 1. */
void up(Link &l, bool session) {
    CHECK(install_key(l, true, 0, kTk, nullptr) == Err::kOk &&
          install_key(l, false, 1, kGtk, kRsc) == Err::kOk);
    CHECK(authorize(l));
    if (!session) return;
    l.reorder = &g_reorder;
    l.ht = true;
    reorder_start(g_reorder, 1);
}

ScanTable g_table{};

void bring(World &w, Dev &d, Link &l) {
    CHECK(wfsys_reset(d.io) == Err::kOk && dma_start(d) == Err::kOk);
    l.dev = &d;
    l.host = {&w, World::on_eapol, World::on_data};
    memcpy(l.own, kOwn, 6);
    l.bands = 1u << 1 | 1u << 2 | 1u << 3;
}
void join_net(Link &l) {
    join(l, reinterpret_cast<const uint8_t *>("net"), 3, g_table);
}

} // namespace

int main(int argc, char **argv) {
    const std::string s = argc > 1 ? argv[1] : "";
    static World w;
    static Link l{};
    Dev d = make(w.f);
    bring(w, d, l);

    if (s == "join") {
        join_net(l);
        CHECK(l.state == LinkState::kAssociated && l.fail == LinkFail::kNone && l.bss.channel == 36);
        CHECK(w.sent.size() == 2 && w.sent[0][0] == 0xb0 && w.sent[1][0] == 0x00);
        /* management frames: 802.11 header, a fixed basic rate, the management queue */
        CHECK((w.txwi[0][3] >> 1) == 0x10 && (w.txwi[0][7] & 0x80) && w.txwi[0][26] == kRateOfdm6);
        std::vector<uint16_t> ids;
        for (const auto &u : w.uni)
            if (u.first != kUniScan) ids.push_back(u.first);
        CHECK((ids == std::vector<uint16_t>{kUniBssInfo, kUniStaRec, kUniRoc, kUniBssInfo, kUniStaRec,
                                            kUniBssInfo, kUniRoc, kUniBssInfo}));
        for (const auto &u : w.uni)
            if (u.first == kUniBssInfo || u.first == kUniStaRec) {
                const Bytes &p = u.second;
                size_t at = u.first == kUniBssInfo ? 4 : 8, n = 0;
                for (; at + 4 <= p.size(); at += p[at + 2] | p[at + 3] << 8, ++n)
                    CHECK((p[at + 2] | p[at + 3] << 8) >= 4);
                CHECK(at == p.size());
                /* the count, except in the power saving command, which Linux sends without */
                CHECK(p[2] == n || (u.first == kUniBssInfo && p[4] == 21 && !p[2]));
                /* the record of the BSS says what we are, the station's what the other side is: the access point */
                const size_t head = u.first == kUniBssInfo ? 4 : 8, type = head + (head == 4 ? 8 : 4);
                if (!p[head] && !p[head + 1])
                    CHECK(Fake::le32(&p[type]) == (head == 4 ? 0x10001u : 0x10002u));
            }
    } else if (s == "failures") {
        join(l, reinterpret_cast<const uint8_t *>("other"), 5, g_table);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kNotFound && w.sent.empty());
        w.auth_status = 13;
        join_net(l);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kAuthRefused && l.status == 13);
        w.auth_status = 0, w.assoc_status = 17;
        join_net(l);
        CHECK(l.fail == LinkFail::kAssocRefused && l.status == 17);
        w.assoc_status = 0, w.silent = true;
        const size_t before = w.sent.size();
        join_net(l);
        CHECK(l.fail == LinkFail::kNoAuth && w.sent.size() == before + kJoinTries);
        w.silent = false, w.no_grant = true;
        join_net(l);
        CHECK(l.fail == LinkFail::kNoGrant && l.state == LinkState::kDown);
    } else if (s == "keys_and_data") {
        join_net(l);
        const Bytes eapol = eth(0x888e), ip = eth(0x0800);
        CHECK(send(l, ip.data(), ip.size()) == Err::kNotReady);
        CHECK(send(l, eapol.data(), eapol.size()) == Err::kOk && !(w.txwi.back()[12] & 2));
        w.from_ap(eapol, false), w.from_ap(ip, false);
        poll(l, 1);
        CHECK(w.eapol.size() == 1 && w.data.empty() && l.unprotected == 1);
        CHECK(!authorize(l));
        CHECK(install_key(l, true, 0, kTk, nullptr) == Err::kOk && !authorize(l));
        CHECK(install_key(l, false, 2, kGtk, kRsc) == Err::kOk && authorize(l) && l.state == LinkState::kUp);
        CHECK(send(l, ip.data(), ip.size()) == Err::kOk && (w.txwi.back()[12] & 2) && w.sent.back() == ip);
        w.from_ap(ip, true, 5), w.from_ap(ip, true, 5), w.from_ap(ip, true, 4), w.from_ap(ip, true, 6);
        poll(l, 1);
        CHECK(w.data.size() == 2 && l.replayed == 2);
        const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        const Bytes cast = eth(0x0806, all);
        w.from_ap(cast, true, 10, 2), w.from_ap(cast, true, 11, 2), w.from_ap(cast, true, 12, 1);
        poll(l, 1);
        CHECK(w.data.size() == 3 && l.replayed == 3 && l.bad == 1);
        /* the same key again must not start the numbers over */
        const size_t cmds = w.uni.size();
        CHECK(install_key(l, true, 0, kTk, nullptr) == Err::kOk && w.uni.size() == cmds);
        w.from_ap(ip, true, 6), w.from_ap(ip, true, 7, 0, 0x4); /* replayed, then without a number */
        poll(l, 1);
        CHECK(w.data.size() == 3 && l.no_pn == 1);
        /* to us alone, but with the group key, which every station of the network has */
        w.from_ap(ip, true, 100, 2);
        poll(l, 1);
        CHECK(w.data.size() == 3 && l.bad == 2);
        CHECK(install_key(l, false, 0, kGtk, kRsc) != Err::kOk && install_key(l, true, 1, kTk, nullptr) != Err::kOk);
        leave(l);
        CHECK(l.state == LinkState::kDown && w.sent.back()[0] == 0xc0 && !l.pairwise_in && !l.pairwise_key[0]);
    } else if (s == "amsdu") {
        /* we do not take A-MSDUs, and the card splits one into frames of the sender's choosing: all dropped */
        join_net(l);
        up(l, false);
        w.qos(eth(0x0800, kOwn, 1), 1, 1, 0x80);
        for (uint8_t format = 1; format <= 3; ++format)
            w.qos(eth(0x0800, kOwn, 1), 1, 1, 0, format);
        Bytes plain =
            rx_buffer(eth(0x0800, kOwn, 1), 36, -50, 0x5, 2, kWlanPeer, 4, true, 1); /* no group 4 */
        plain[16] = 3;
        CHECK(w.f.receive(kRxqData, plain));
        poll(l, 1);
        CHECK(w.data.empty() && l.amsdu == 5);
        w.qos(eth(0x0800, kOwn, 2), 2, 1); /* their packet number was not used up */
        poll(l, 1);
        CHECK(w.fills() == std::vector<uint8_t>({2}));
    } else if (s == "counters") {
        join_net(l);
        up(l, true);
        l.ask[0] = {true, 1, 1, 16};
        poll(l, 1);
        l.ask[5] = {true, 2, 0, 0};
        poll(l, 1);
        CHECK(l.addba_taken == 1 && l.addba_declined == 1 && !l.addba_failed);
        w.qos(eth(0x0800, kOwn, 1), 1, 1), w.qos(eth(0x0800, kOwn, 3), 3, 3),
            w.qos(eth(0x0800, kOwn, 2), 2, 2);
        w.from_ap(eth(0x0800, kOwn, 4), true, 4); /* the card gave no sequence number for this one */
        poll(l, 1);
        CHECK(l.numbered == 3 && l.unnumbered == 1 && l.burst == 4 && !l.ring_full);
        for (uint16_t i = 0; i < kRxEntries - 1; ++i) /* every buffer the card has */
            w.qos(eth(0x0800, kOwn, 5), static_cast<uint16_t>(4 + i), 10u + i);
        poll(l, 1);
        CHECK(l.burst == kRxEntries - 1 && l.ring_full == 1);
    } else if (s == "diag") {
        join_net(l);
        up(l, true);
        static RxDiag d{};
        l.diag = &d;
        const auto air = [&](const Bytes &frame) { CHECK(w.f.receive(kRxqData, rx_buffer(frame, 36, -50))); };
        air(mgmt(0xd0, {3, 0, 1, 2, 0x10, 0, 0, 0x10, 0})); /* ADDBA request */
        air(mgmt(0xd0, {5, 5, 0})), air(mgmt(0xd0, {5, 5, 0}));
        Bytes htc = mgmt(0xd0, {0, 0, 0, 0, 7, 1, 0});
        htc[1] |= 0x80;
        air(htc);
        Bytes hidden = mgmt(0xd0, {1, 2, 3});
        hidden[1] |= 0x40;
        air(hidden);
        air(mgmt(0x84, {0, 0, 0, 0})); /* a block-ack request */
        air(mgmt(0x80, Bytes(12, 0), kOwn));
        poll(l, 1);
        CHECK(d.mgmt[13] == 5 && d.mgmt[8] == 1 && d.bar == 1 && d.hidden == 1 && d.htc == 1);
        const auto actions = [&](uint8_t category, uint8_t code) {
            for (const auto &a : d.action)
                if (a.count && a.category == category && a.code == code) return a.count;
            return 0u;
        };
        CHECK(actions(3, 0) == 1 && actions(5, 5) == 2 && actions(7, 1) == 1 && !d.action_more);
        CHECK(d.types[1][0] == 7 && d.types[0][0] == 0);

        Bytes broken = rx_buffer(mgmt(0xd0, {3, 0, 1}), 36, -50);
        broken[15] |= 1; /* FCS error */
        CHECK(w.f.receive(kRxqData, broken));
        CHECK(w.f.receive(kRxqData, /* another station's */
                          rx_buffer(eth(0x0800), 36, -50, 0x5, 2, 5, 4, true, 50)));
        poll(l, 1);
        CHECK(d.bad_fcs == 1 && !d.bad_icv && d.bad_fc == 0xd0 && d.station == 1 && l.bad == 1);

        w.qos(eth(0x0800, kOwn, 1), 1, 1);
        poll(l, 1);
        w.qos(eth(0x0800, kOwn, 1), 1, 1, 0, 0, true, true); /* sent again: our ACK was lost */
        w.qos(eth(0x0800, kOwn, 1), 2, 1);                   /* not marked as a repetition */
        uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        w.from_ap(eth(0x0800, all), true, 100, 3); /* a group key that is not there */
        poll(l, 1);
        CHECK(l.replayed == 2 && d.duplicates == 1 && d.bad_key == 1 && d.bad_sec == 4);
    } else if (s == "early_addba") {
        /* an access point may ask right behind its association answer, before the join has settled */
        join_net(l);
        up(l, true);
        const Bytes ask = rx_buffer(mgmt(0xd0, {3, 0, 1, 2, 0x10, 0, 0, 0x10, 0}), 36, -50);
        l.ht = false, l.state = LinkState::kJoining;
        receive(l, ask.data(), ask.size());
        CHECK(l.ask[0].pending);
        l.ask[0].pending = false, l.state = LinkState::kUp;
        receive(l, ask.data(), ask.size()); /* a legacy station keeps no such request */
        CHECK(!l.ask[0].pending);
    } else if (s == "qos_data") {
        join_net(l);
        up(l, false);
        const Bytes ip = eth(0x0800);
        CHECK(send(l, ip.data(), ip.size()) == Err::kOk && w.txwi.back()[8] == 0x20); /* legacy: as before */
        l.ht = true;
        CHECK(send(l, ip.data(), ip.size()) == Err::kOk && w.txwi.back()[8] == 0x28); /* QoS data */
        l.ht = false;
    } else if (s == "assoc_commands") {
        /* what Linux tells the card around an association, in its order */
        Bytes ies = element(48, rsn_body({2})), caps(26, 0);
        caps[0] = 0x2c, caps[3] = 0xff, caps[4] = 0xff;
        const Bytes ht = element(45, caps),
                    wmm = element(
                        221, {0x00, 0x50, 0xf2, 2,    1,    1,    0,    0, /* parameters: BE, BK, VI, VO */
                              0x03, 0xa4, 0x00, 0x00, 0x27, 0xa4, 0x00, 0x00,
                              0x42, 0x43, 0x5e, 0x00, 0x62, 0x32, 0x2f, 0x00});
        ies.insert(ies.end(), ht.begin(), ht.end());
        ies.insert(ies.end(), wmm.begin(), wmm.end());
        w.air = rx_buffer(beacon(1, "net", 36, true, ies), 36, -50);
        w.assoc_extra = ht;
        w.assoc_extra.insert(w.assoc_extra.end(), wmm.begin(), wmm.end());
        l.reorder = &g_reorder;
        join_net(l);
        CHECK(l.state == LinkState::kAssociated && l.ht && l.edca_sent && l.ps_off);
        int bss = -1, sta = -1, edca = -1, ps = -1;
        const auto tag_at = [](const Bytes &p, size_t head, unsigned tag) -> int {
            for (size_t at = head; at + 4 <= p.size();) {
                const unsigned t = p[at] | p[at + 1] << 8, n = p[at + 2] | p[at + 3] << 8;
                if (n < 4) break;
                if (t == tag) return static_cast<int>(at + 4);
                at += n;
            }
            return -1;
        };
        for (int i = 0; i < static_cast<int>(w.uni.size()); ++i) {
            const auto &[cid, p] = w.uni[i];
            if (cid == kUniBssInfo && tag_at(p, 4, 0) >= 0 && !p[tag_at(p, 4, 0) + 8]) bss = i;
            if (cid == kUniStaRec && tag_at(p, 8, 0x20) >= 0) sta = i;
            if (cid == kUniEdca) edca = i;
            if (cid == kUniBssInfo && tag_at(p, 4, 21) >= 0) {
                ps = i;
                CHECK(p.size() == 12 && p[6] == 8 && !p[8]); /* off */
            }
        }
        CHECK(bss >= 0 && sta > bss && edca > sta && ps > sta);
        const Bytes &rec = w.uni[sta].second;
        const int phy = tag_at(rec, 8, 0x15);
        CHECK(phy > 0 && rec[phy] == 0x15 && !rec[phy + 1]); /* 6, 12 and 24 Mbit/s of the band's table */
        CHECK(tag_at(rec, 8, 9) < tag_at(rec, 8, 1));        /* HT before the rate control */
        Bytes want = {0, 0, 0, 0};
        /* by access category index, as mt7925_conf_tx files them: BE, BK, VI, VO */
        const uint8_t ac[4][5] = {{4, 10, 0, 0, 3}, {4, 10, 0, 0, 7}, {3, 4, 0x5e, 0, 2}, {2, 3, 0x2f, 0, 2}};
        for (uint8_t q = 0; q < 4; ++q)
            want.insert(want.end(),
                        {0, 0, 12, 0, q, 0x0f, ac[q][0], ac[q][1], ac[q][2], ac[q][3], ac[q][4], 0});
        CHECK(w.uni[edca].second == want);
        /* every basic rate is in the fixed rate table: the last one is OFDM 54 Mbit/s */
        bool last = false;
        for (const auto &[off, v] : w.f.reg)
            last = last || v == (1u << 31 | 1u << 16 | 25u);
        CHECK(last);
    } else if (s == "wide") {
        /* an 802.11ac network at 80 MHz on channel 36: what the card is told, and what it is told when the answer
         * has no VHT or the driver may not use it */
        Bytes caps(26, 0), op(22, 0), ies = element(48, rsn_body({2}));
        caps[0] = 0x6f, caps[2] = 0x17, caps[3] = caps[4] = 0xff;
        op[0] = 36, op[1] = 1 | 4;
        const Bytes ht = element(45, caps),
                    vht = element(191, {0x32, 0, 0x80, 0x03, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0});
        for (const Bytes &e : {ht, element(61, op), vht, element(192, {1, 42, 0, 0xfc, 0xff}),
                               element(221, {0x00, 0x50, 0xf2, 2, 1, 1, 0})})
            ies.insert(ies.end(), e.begin(), e.end());
        w.air = rx_buffer(beacon(1, "net", 36, true, ies), 36, -50);
        l.reorder = &g_reorder;
        const auto tlv = [&](uint16_t cid, size_t head, unsigned tag) {
            Bytes found; /* the last one of that kind */
            for (const auto &[c, p] : w.uni)
                for (size_t at = head; c == cid && at + 4 <= p.size(); at += p[at + 2] | p[at + 3] << 8)
                    if ((p[at] | p[at + 1] << 8) == static_cast<int>(tag))
                        found.assign(p.begin() + at + 4, p.begin() + at + (p[at + 2] | p[at + 3] << 8));
            return found;
        };
        const auto run = [&](bool wide, const Bytes &answer) {
            leave(l);
            w.uni.clear();
            l.wide = wide, w.assoc_extra = answer;
            join_net(l);
            CHECK(l.state == LinkState::kAssociated && l.ht);
        };
        Bytes both = ht;
        both.insert(both.end(), vht.begin(), vht.end());
        run(true, both);
        Bytes rlm = tlv(kUniBssInfo, 4, 2);
        /* once the granted time is over, the channel alone, with its width: the radio may still be at 20 MHz */
        const auto &last = w.uni.back();
        CHECK(last.first == kUniBssInfo && last.second.size() == 20 && last.second[2] == 1 &&
              last.second[4] == 2);
        CHECK(w.uni[w.uni.size() - 2].first == kUniRoc);
        CHECK(rlm[0] == 36 && rlm[1] == 42 && rlm[3] == 2 && rlm[6] == 4 && rlm[7] == 1 && rlm[8] == 2);
        CHECK(tlv(kUniBssInfo, 4, 0)[21] == (1 | 16 | 32));
        Bytes phy = tlv(kUniStaRec, 8, 0x15);
        CHECK(phy[2] == (8 | 16 | 32) && phy[6] == 7 && phy[3] == (0x14 | 3));
        CHECK((tlv(kUniStaRec, 8, 10) == Bytes{0x32, 0, 0x80, 0x03, 0xfa, 0xff, 0xfa, 0xff, 0, 0, 0, 0}));
        CHECK(tlv(kUniStaRec, 8, 7)[8] == (2 | 2 << 4));
        /* the same network with 802.11ax: used only if asked for, and if the answer has it */
        const Bytes he_cap = element(255, {35, 1,  2,  3,  4,  5,  6,  4,    8,    9,    10,
                                           11, 12, 13, 14, 15, 16, 17, 0xfa, 0xff, 0xfa, 0xff}),
                    he_op = element(255, {36, 0xf4, 0x3f, 0, 0x2a, 0xfc, 0xff});
        const Bytes plain = w.air;
        for (const Bytes &e : {he_cap, he_op})
            ies.insert(ies.end(), e.begin(), e.end());
        w.air = rx_buffer(beacon(1, "net", 36, true, ies), 36, -50);
        Bytes three = both;
        three.insert(three.end(), he_cap.begin(), he_cap.end());
        run(true, three);
        CHECK(!l.bss.he && tlv(kUniStaRec, 8, 0x19).empty() && tlv(kUniBssInfo, 4, 5).empty());
        l.use_he = true;
        run(true, three);
        CHECK(l.bss.he && tlv(kUniBssInfo, 4, 0)[21] == (1 | 16 | 32 | 128));
        CHECK((tlv(kUniBssInfo, 4, 5) == Bytes{0xff, 3, 4, 0, 0xfa, 0xff, 0xfa, 0xff, 0xff, 0xff, 0, 0}));
        CHECK((tlv(kUniBssInfo, 4, 4) == Bytes{1, 0x2a, 0, 0}));
        CHECK(tlv(kUniStaRec, 8, 0x15)[2] == (8 | 16 | 32 | 64));
        CHECK((tlv(kUniStaRec, 8, 0x19) ==
               Bytes{1, 2, 3, 4, 5, 6, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 2, 0xfa, 0xff, 0, 0, 0, 0}));
        run(true, both); /* no HE in the answer: 802.11ac */
        CHECK(!l.bss.he && l.bss.vht && tlv(kUniStaRec, 8, 0x15)[2] == (8 | 16 | 32));
        l.use_he = false;
        w.air = plain;
        run(true, ht); /* no VHT in the answer: 802.11n, and not wider than that allows */
        rlm = tlv(kUniBssInfo, 4, 2);
        CHECK(rlm[1] == 36 && rlm[3] == 0 && tlv(kUniStaRec, 8, 10).empty());
        run(false, both);
        rlm = tlv(kUniBssInfo, 4, 2);
        CHECK(rlm[1] == 36 && rlm[3] == 0 && !rlm[6] && !rlm[7] && tlv(kUniStaRec, 8, 10).empty());
        CHECK(tlv(kUniStaRec, 8, 0x15)[2] == (8 | 16));
    } else if (s == "six") {
        /* a network at 6 GHz: what the card is told about it (mt76: mt7925/mcu.c) */
        Bytes ies = six_elements(37, 39, 47);
        for (const Bytes &e : {eht_capability(), eht_operation()})
            ies.insert(ies.end(), e.begin(), e.end());
        const Bytes air = beacon(1, "net", 0, true, ies);
        malum::wlan::Bss bss{};
        CHECK(malum::wlan::parse_beacon(air.data(), static_cast<uint32_t>(air.size()), bss));
        bss.band = malum::wlan::kBand6g;
        l.reorder = &g_reorder;
        l.wide = l.use_he = true;
        w.assoc_extra = element(255, {35, 1,  2,  3,  4,  5,    6,    0x0c, 8,    9,    10,   11,   12,
                                      13, 14, 15, 16, 17, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff});
        join_bss(l, bss);
        CHECK(l.state == LinkState::kAssociated && l.ht && l.bss.he);
        const auto tlv = [&](uint16_t cid, size_t head, unsigned tag) {
            Bytes found = {0xee}; /* the last one of that kind; this: none */
            for (const auto &[c, p] : w.uni)
                for (size_t at = head; c == cid && at + 4 <= p.size(); at += p[at + 2] | p[at + 3] << 8)
                    if ((p[at] | p[at + 1] << 8) == static_cast<int>(tag))
                        found.assign(p.begin() + at + 4, p.begin() + at + (p[at + 2] | p[at + 3] << 8));
            return found;
        };
        const Bytes basic = tlv(kUniBssInfo, 4, 0), rlm = tlv(kUniBssInfo, 4, 2),
                    phy = tlv(kUniStaRec, 8, 0x15);
        CHECK(basic[21] == (1 | 16 | 32 | 128) && basic[26] == 1 && basic[24] == 3);
        CHECK(rlm[0] == 37 && rlm[1] == 47 && rlm[3] == 3 && rlm[7] == 1 && rlm[8] == 3);
        CHECK(phy[2] == (8 | 64) && phy[6] == 7 && phy[3] == (5 << 2 | 3));
        CHECK(tlv(kUniStaRec, 8, 9) == Bytes{0xee} && tlv(kUniStaRec, 8, 10) == Bytes(12, 0));
        CHECK((tlv(kUniStaRec, 8, 0x17) == Bytes{0x3d, 0x06, 0, 0}));
        CHECK(tlv(kUniRoc, 4, 0)[4] == 3 && tlv(kUniStaRec, 8, 0x19)[20] == 0xfa);
        CHECK(!l.bss.eht && tlv(kUniStaRec, 8, 0x22) == Bytes{0xee});
        /* with 802.11be: only if the answer has it too */
        l.use_eht = true;
        join_bss(l, bss);
        CHECK(l.bss.he && !l.bss.eht);
        const Bytes more = eht_capability();
        w.assoc_extra.insert(w.assoc_extra.end(), more.begin(), more.end());
        join_bss(l, bss);
        CHECK(l.bss.eht && tlv(kUniBssInfo, 4, 0)[26] == (1 | 8) &&
              tlv(kUniStaRec, 8, 0x15)[2] == (8 | 64 | 128));
        const Bytes be = tlv(kUniStaRec, 8, 0x22);
        CHECK(be.size() == 36 && be[0] == 0xff && be[2] == 2 && be[4] == 1 && be[12] == 9);
        CHECK(be[24] == 0x22 && be[27] == 0x22 && be[28] == 0x21 && be[29] == 0x12 && !be[20] && !be[30]);
    } else if (s == "held") {
        /* the beacon says frames wait for us (AID 3): the access point is told that we are awake, once per beacon */
        join_net(l);
        const auto tim = [](uint8_t offset, Bytes map) {
            map.insert(map.begin(), {0, 1, offset});
            return rx_buffer(beacon(1, "net", 36, true, element(5, map)), 36, -50);
        };
        const size_t before = w.sent.size();
        for (const Bytes &b : {tim(0, {0x04}), tim(2, {0x08}), tim(0, {}), tim(1, {0x01, 0x00})})
            CHECK(w.f.receive(kRxqData, b));
        poll(l, 1);
        CHECK(w.sent.size() == before && !l.woken);
        CHECK(w.f.receive(kRxqData, tim(1, {0x08})));
        poll(l, 1), poll(l, 1);
        CHECK(w.sent.size() == before + 1 && l.woken == 1);
        const Bytes &null = w.sent.back();
        CHECK(null.size() == 24 && null[0] == 0x48 && null[1] == 1 && !memcmp(&null[4], &null[16], 6));
        CHECK((Fake::le32(&w.txwi.back()[8]) & 0x3f) == (2 << 4 | 4));
    } else if (s == "clogged") {
        /* the data ring is full and the answer to a command stands behind more frames */
        join_net(l);
        up(l, false);
        uint64_t pn = 0;
        const auto fill = [&] {
            while (w.f.get(kRxRingBase + kRxqData * kRingStride + 12) !=
                   w.f.get(kRxRingBase + kRxqData * kRingStride + 8))
                w.from_ap(eth(0x0800), true, ++pn);
            for (int i = 0; i < 5; ++i) {
                Bytes v = rx_buffer(eth(0x0800), 36, -50, 0x5, 2, kWlanPeer, 4, true, ++pn);
                w.line.push_back(v);
            }
        };
        fill();
        CHECK(set_power_save_off(d) == Err::kOk && l.spilled >= 5);
        poll(l, 1);
        CHECK(w.data.size() == pn && l.replayed == 0);
        /* a new key: what arrives meanwhile may belong to either, and is dropped */
        fill();
        const size_t up_to = w.data.size();
        const uint8_t next[16] = {9, 9, 9};
        CHECK(install_key(l, true, 0, next, nullptr) == Err::kOk);
        poll(l, 1);
        CHECK(w.data.size() == up_to && l.replayed == 0);
        w.from_ap(eth(0x0800), true, 1);
        poll(l, 1);
        CHECK(w.data.size() == up_to + 1);
        /* a handshake frame is left to poll() */
        w.f.on_freed = nullptr;
        w.from_ap(eth(0x888e), true, 2);
        const uint32_t held = l.spilled;
        CHECK(set_power_save_off(d) == Err::kOk && l.spilled == held && w.eapol.empty());
        poll(l, 1);
        CHECK(w.eapol.size() == 1);
        /* a management frame is left to poll(): it may need commands itself */
        const uint32_t before = l.spilled;
        w.line.clear();
        w.f.on_freed = nullptr;
        CHECK(w.f.receive(kRxqData, rx_buffer(mgmt(0xc0, {7, 0}), 36, -50)));
        w.f.mute = true;
        CHECK(set_power_save_off(d) != Err::kOk && l.spilled == before && l.state == LinkState::kUp);
        w.f.mute = false;
        poll(l, 1);
        CHECK(l.state == LinkState::kDown && l.reason == 7);
    } else if (s == "protected") {
        /* a link with protected management frames; the exchange is a script here */
        struct Script {
            int asked = 0, again = 0, heard = 0;
            Bytes body = {3, 0, 1, 0, 0, 0, 19, 0};
        } script;
        const SaeHost host = {&script,
                              [](void *c, bool again, const uint8_t *&body) {
                                  auto &x = *static_cast<Script *>(c);
                                  ++x.asked, x.again += again;
                                  body = x.body.data();
                                  return static_cast<uint32_t>(x.body.size());
                              },
                              [](void *c, const uint8_t *, uint32_t len) {
                                  CHECK(len == 6);
                                  return ++static_cast<Script *>(c)->heard == 1 ? SaeStep::kSend
                                                                                : SaeStep::kAccepted;
                              }};
        w.air = rx_buffer(beacon(1, "net", 36, true, element(48, rsn_body({2, 8}, 0x80))), 36, -50);
        const auto start = [&] {
            l.proof = malum::wlan::Proof::kSae, l.sae = host;
            join_net(l);
        };
        w.silent = true;
        start();
        CHECK(l.fail == LinkFail::kNoAuth && script.asked == int(kSaeTries) &&
              script.again == int(kSaeTries) - 1);
        w.silent = false, script = {};
        w.sent.clear();
        start();
        CHECK(l.state == LinkState::kAssociated && script.asked == 2 && !script.again && script.heard == 2);
        CHECK(w.sent[0].size() == 24 + 8 &&
              w.sent[0][24] == 3); /* the caller's body in an authentication frame */
        uint32_t n = 0;
        const uint8_t *rsn = malum::wlan::find_element(w.sent[2].data() + 28, w.sent[2].size() - 28, 48, n);
        CHECK(rsn && n == 26 && rsn[17] == 8 && rsn[18] == 0xc0 && rsn[25] == 6);
        up(l, false);
        const auto from = [&](uint8_t fc, Bytes body, uint64_t pn, const uint8_t *to = kOwn) {
            Bytes f = mgmt(fc, body, to);
            if (pn) f[1] = 0x40;
            CHECK(w.f.receive(kRxqData, rx_buffer(f, 36, -50, 0x5, 2, kWlanPeer, pn ? 4 : 0, false, pn)));
        };
        /* a query gets its answer, protected; an unprotected or repeated one does not */
        const size_t before = w.sent.size();
        from(0xd0, {8, 0, 0x34, 0x12}, 0), poll(l, 1);
        CHECK(w.sent.size() == before && l.forged == 1);
        from(0xd0, {8, 0, 0x34, 0x12}, 5), poll(l, 1);
        CHECK(w.sent.size() == before + 1 && w.sent.back()[1] == 0x40 && (w.txwi.back()[12] & 2));
        CHECK((Bytes(w.sent.back().begin() + 24, w.sent.back().end()) == Bytes{8, 1, 0x34, 0x12}));
        from(0xd0, {8, 0, 0x34, 0x12}, 5), poll(l, 1);
        CHECK(w.sent.size() == before + 1 && l.forged == 2);
        /* an unprotected goodbye: we ask, the access point says the keys are good */
        const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        from(0xc0, {7, 0}, 0, all), poll(l, 1);
        CHECK(l.state == LinkState::kUp && w.sent.back()[24] == 8 && w.sent.back()[25] == 0);
        from(0xd0, {8, 1, w.sent.back()[26], w.sent.back()[27]}, 6);
        for (int i = 0; i < 20; ++i)
            poll(l, 100);
        CHECK(l.state == LinkState::kUp && w.sent.size() == before + 2);
        /* the access point has forgotten us: nothing comes back */
        from(0xc0, {7, 0}, 0);
        for (int i = 0; i < 20; ++i)
            poll(l, 100);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kDeauthenticated && l.reason == 7);
        CHECK(w.sent.size() == before + 2 + kSaQueryTries);
        /* a protected goodbye counts at once */
        script = {};
        start();
        up(l, false);
        from(0xc0, {3, 0}, 1), poll(l, 1);
        CHECK(l.state == LinkState::kDown && l.reason == 3);
    } else if (s == "tx_status") {
        join_net(l);
        up(l, false);
        const Bytes ip = eth(0x0800);
        const auto txd = [&](size_t frame, int i) {
            return Fake::le32(&w.txwi[w.txwi.size() - 4 + frame][4 * i]);
        };
        l.tx.status_every = 2;
        for (int i = 0; i < 4; ++i)
            CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
        for (size_t i = 0; i < 4; ++i) {
            CHECK(txd(i, 5) == (i % 2 ? 0x400u | kTxsPid : 0u));
            CHECK((txd(i, 3) >> 28 & 1u) == (i % 2));
        }
        /* how long the card keeps frames, and how many it has at once */
        Tx t{};
        t.busy[0] = 7, t.in_card = 3, t.age[0] = 0, t.age[1] = 5, t.age[2] = 200;
        Bytes done;
        word(done, 16 | 3u << 16 | 6u << 27), word(done, 4u << 16);
        word(done, 0u | 1u << 15), word(done, 2u | 0x7fffu << 15);
        CHECK(tx_done(t, done.data(), done.size()));
        CHECK(!t.busy[0] && !t.in_card && t.done_ms[0] == 1 && t.done_ms[2] == 1 && t.done_ms[4] == 1);
        CHECK(l.tx.most_busy >= 1);
    } else if (s == "measure") {
        static RxDiag d{};
        const uint8_t ap[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 1};
        const auto buffer = [&](const Bytes &b) { diag_buffer(d, true, b.data(), b.size(), ap); };
        const auto rate = [&](uint32_t v0, uint32_t v2) {
            Bytes b = rx_buffer(eth(0x0800), 36, -50, 0x5, 2, kWlanPeer, 4, true, 1);
            for (int i = 0; i < 4; ++i) /* group 3 follows group 1 */
                b[48 + i] = static_cast<uint8_t>(v0 >> (8 * i)),
                       b[56 + i] = static_cast<uint8_t>(v2 >> (8 * i));
            buffer(b);
        };
        rate(12 | 1u << 7, 2u << 11 | 1u << 3); /* HT, MCS 12, two streams, short guard interval */
        rate(11, 1u << 11);                     /* OFDM 6 Mbit/s */
        rate(9 | 1u << 7, 4u << 11 | 2u);       /* VHT MCS 9, two streams, 80 MHz */
        const RateCount &r = d.rx_rate;
        CHECK(r.mode[kRateHt] == 1 && r.mode[kRateOfdm] == 1 && r.mode[kRateVht] == 1);
        CHECK(r.mcs[12] == 1 && r.mcs[9] == 1 && r.ofdm[0] == 1 && r.nss2 == 2 && r.bw80 == 1 && r.sgi == 1);

        const auto status = [](Bytes &b, uint32_t t0, uint32_t wcid, uint32_t tries) {
            const uint32_t t[8] = {t0, 17, wcid << 16, uint32_t{kTxsPid} << 24, 0, tries << 25, 0, 0};
            for (uint32_t v : t)
                word(b, v);
        };
        /* as a packet of its own: the records start at the fifth word, twelve words each */
        Bytes own;
        word(own, (16 + 48 + 48)), word(own, 0), word(own, 0), word(own, 0);
        status(own, 7 | 2u << 6 | 1u << 10, kWlanPeer, 3);
        own.resize(16 + 48, 0);
        status(own, 11 | 1u << 6 | 1u << 16, kWlanPeer, 15);
        own.resize(16 + 96, 0);
        buffer(own);
        CHECK(d.tx_status == 2 && !d.tx_unmatched && d.tx_failed == 1 && d.tx_tries == 18 && d.tx_dbm == 17);
        CHECK(d.tx_rate.mode[kRateHt] == 1 && d.tx_rate.mcs[7] == 1 && d.tx_rate.nss2 == 1);
        CHECK(d.tx_rate.mode[kRateOfdm] == 1 && d.tx_rate.ofdm[0] == 1);
        /* inside an event: a tag, a length, a version word, the record */
        Bytes event(kEventHeader + 4, 0);
        event[3] = 7u << 3, event[kEventEid] = kEventTxDone;
        event.insert(event.end(), {1, 0, 40, 0, 0, 0, 0, 0});
        status(event, 5 | 2u << 6, kWlanPeer, 1);
        buffer(event);
        CHECK(d.tx_status == 3 && d.tx_rate.mcs[5] == 1);
        Bytes other;
        word(other, 48), word(other, 0), word(other, 0), word(other, 0);
        status(other, 5, 9, 1); /* not the access point's */
        buffer(other);
        CHECK(d.tx_status == 3 && d.tx_unmatched == 1 && d.raw[6] == 9u << 16);
        CHECK(d.event[0].eid == kEventTxDone && d.event[0].count == 1 && !d.event_more);
        for (size_t n = 0; n < own.size(); ++n) /* cut short: no reading past the end */
            buffer(Bytes(own.begin(), own.begin() + n));
    } else if (s == "tx_ba") {
        join_net(l);
        up(l, true);
        l.own_tx_ba = true;
        const Bytes ip = eth(0x0800);
        const auto txd = [&](size_t back, int i) {
            return Fake::le32(&w.txwi[w.txwi.size() - 1 - back][4 * i]);
        };
        const auto pump = [&](uint32_t ms) { l.quiet_ms = 0, poll(l, ms); };
        const auto data = [&](int n) {
            for (int i = 0; i < n; ++i) {
                CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
                pump(1);
            }
        };
        const auto requests = [&] {
            size_t n = 0;
            for (const Bytes &f : w.sent)
                n += f.size() == 33 && f[0] == 0xd0 && f[24] == 3 && f[25] == 0;
            return n;
        };
        const auto records = [&] {
            std::vector<Bytes> v;
            for (const auto &u : w.uni)
                if (u.first == kUniStaRec && u.second.size() == 24 && u.second[8] == 6) v.push_back(u.second);
            return v;
        };
        /* a transmit status of the frame asked about, as a packet of its own */
        const auto status = [&](uint16_t sn, uint8_t pid = kTxsBaPid) {
            Bytes b;
            word(b, 48), word(b, 0), word(b, 0), word(b, 0);
            const uint32_t t[8] = {0, uint32_t{sn} << 20, uint32_t{kWlanPeer} << 16, uint32_t{pid} << 24};
            for (uint32_t v : t)
                word(b, v);
            CHECK(w.f.receive(kRxqMcu, b));
            pump(1);
        };
        const auto answer = [&](uint8_t dialog, uint8_t code, uint8_t tid, uint16_t buffers) {
            const uint16_t params = static_cast<uint16_t>(2 | tid << 2 | buffers << 6);
            CHECK(w.f.receive(kRxqData,
                              rx_buffer(mgmt(0xd0, {3, 1, dialog, code, 0, static_cast<uint8_t>(params),
                                                    static_cast<uint8_t>(params >> 8), 0, 0}),
                                        36, -50)));
            pump(1);
        };
        data(static_cast<int>(kTxBaAfter) - 1);
        CHECK(l.tx_ba.state == TxBa::kIdle && !txd(0, 5));
        data(1);
        CHECK(l.tx_ba.state == TxBa::kProbe);
        data(1); /* this one asks for its status */
        CHECK(txd(0, 5) == (0x400u | kTxsBaPid) && (txd(0, 3) >> 28 & 1u));
        data(2);
        CHECK(!txd(0, 5) && !requests());
        status(500, kTxsPid); /* the report's, not ours */
        CHECK(!requests());
        status(100);
        CHECK(requests() == 1 && l.tx_ba.state == TxBa::kAsked && records().empty());
        const Bytes ask = w.sent.back();
        const uint8_t dialog = ask[26];
        CHECK(dialog && (ask[31] | ask[32] << 8) >> 4 == 103); /* two frames went after number 100 */
        CHECK((ask[27] | ask[28] << 8) == (2 | 64 << 6));
        CHECK((txd(0, 1) >> 21 & 0xfu) == 2); /* MT_TX_ADDBA */
        /* only our own dialog counts */
        answer(static_cast<uint8_t>(dialog + 1), 0, 0, 64);
        answer(dialog, 0, 5, 64);
        CHECK(l.tx_ba.state == TxBa::kAsked && records().empty() && l.tx_ba.ignored == 2);
        answer(dialog, 0, 0, 32); /* the access point allows 32 */
        CHECK(l.tx_ba.state == TxBa::kOn && l.tx_ba.taken == 1 && records().size() == 1);
        const Bytes on = records()[0];
        /* tid, originator, no A-MSDU, enabled for TID 0, start, window */
        CHECK((Bytes(on.begin() + 12, on.begin() + 20) == Bytes{0, 1, 0, 1, 103, 0, 32, 0}));
        answer(dialog, 0, 0, 64); /* a repetition changes nothing */
        CHECK(records().size() == 1);
        data(40);
        CHECK(requests() == 1);
        const auto delba = [&](uint16_t params) {
            CHECK(w.f.receive(kRxqData, rx_buffer(mgmt(0xd0, {3, 2, static_cast<uint8_t>(params),
                                                              static_cast<uint8_t>(params >> 8), 39, 0}),
                                                  36, -50)));
            pump(1);
        };
        delba(1u << 11); /* the end of the access point's own session: ours stays */
        CHECK(l.tx_ba.state == TxBa::kOn && records().size() == 1);
        CHECK(l.reorder && !l.reorder->active);
        delba(0);
        CHECK(l.tx_ba.state == TxBa::kIdle && l.tx_ba.stopped == 1 && records().size() == 2);
        CHECK(!records()[1][15]); /* off */
        data(40);
        CHECK(requests() == 1); /* a pause first */
        pump(kTxBaPauseMs);
        data(static_cast<int>(kTxBaAfter) + 1);
        status(200);
        CHECK(requests() == 2 && w.sent.back()[26] != dialog);
        leave(l);
        CHECK(l.tx_ba.state == TxBa::kIdle && !l.tx.probe && !l.tx_ba.tries);
    } else if (s == "tx_ba_refused") {
        join_net(l);
        up(l, true);
        l.own_tx_ba = true;
        const Bytes ip = eth(0x0800);
        const auto pump = [&](uint32_t ms) { l.quiet_ms = 0, poll(l, ms); };
        uint32_t requests = 0, refusals = 0;
        size_t seen = w.sent.size();
        /* one refusal, then silence: a bounded number of requests, a pause between them */
        for (int round = 0; round < 40; ++round) {
            for (int i = 0; i < static_cast<int>(kTxBaAfter) + 1; ++i) {
                CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
                pump(1);
            }
            Bytes b;
            word(b, 48), word(b, 0), word(b, 0), word(b, 0);
            const uint32_t t[8] = {0, 7u << 20, uint32_t{kWlanPeer} << 16, uint32_t{kTxsBaPid} << 24};
            for (uint32_t v : t)
                word(b, v);
            CHECK(w.f.receive(kRxqMcu, b));
            pump(1);
            for (; seen < w.sent.size(); ++seen) {
                const Bytes &f = w.sent[seen];
                if (f.size() != 33 || f[0] != 0xd0) continue;
                if (++requests == 1) {
                    CHECK(w.f.receive(
                        kRxqData, rx_buffer(mgmt(0xd0, {3, 1, f[26], 37, 0, 0x02, 0x10, 0, 0}), 36, -50)));
                    pump(1);
                    ++refusals;
                    CHECK(l.tx_ba.state == TxBa::kIdle && l.tx_ba.wait_ms);
                }
            }
            pump(kTxBaWaitMs);
            pump(kTxBaPauseMs);
        }
        CHECK(requests == kTxBaTries && l.tx_ba.refused == refusals && l.tx_ba.timeouts == kTxBaTries - 1);
        for (const auto &u : w.uni)
            CHECK(!(u.first == kUniStaRec && u.second.size() == 24 && u.second[8] == 6));
        /* without the switch nothing is asked for */
        leave(l);
        w.sent.clear();
        join_net(l);
        up(l, true);
        l.own_tx_ba = false;
        for (int i = 0; i < 100; ++i) {
            CHECK(send(l, ip.data(), ip.size()) == Err::kOk && !w.txwi.back()[20]);
            pump(1);
        }
        CHECK(l.tx_ba.state == TxBa::kIdle);
        l.own_tx_ba = true;
        /* a legacy station never asks */
        leave(l);
        w.sent.clear();
        join_net(l);
        up(l, false);
        l.ht = false;
        for (int i = 0; i < 100; ++i) {
            CHECK(send(l, ip.data(), ip.size()) == Err::kOk && !w.txwi.back()[20]);
            pump(1);
        }
        CHECK(l.tx_ba.state == TxBa::kIdle);
    } else if (s == "large_ring") {
        /* the newer loader's memory: more frames in the card, a window of 64 */
        w.f.mem.assign(kPoolLargeBytes / 4, 0xdeadbeefu);
        d.pool = {w.f.mem.data(), kPa, kPoolLargeBytes};
        CHECK(dma_start(d) == Err::kOk);
        join_net(l);
        up(l, true);
        l.ask[0] = {true, 1, 1, 64};
        poll(l, 1);
        CHECK(l.reorder->window == kBaSlots);
        for (uint16_t i = 0; i < 64; ++i) /* all behind a gap: held, none given up */
            w.qos(eth(0x0800, kOwn, static_cast<uint8_t>(i)), static_cast<uint16_t>(2 + i % 63), 10u + i);
        poll(l, 1);
        CHECK(l.reorder->held == 63 && !l.reorder->missed && l.burst == 64 && !l.ring_full);
        w.no_tx_done = true;
        const Bytes ip = eth(0x0800);
        l.ht = false;
        for (uint32_t i = 0; i < kTxFramesMax; ++i)
            CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
        CHECK(send(l, ip.data(), ip.size()) == Err::kNoBuffer && l.tx.most_busy == kTxFramesMax);
    } else if (s == "fw_ba") {
        /* the firmware keeps the block-ack frames to itself and reports them by event */
        join_net(l);
        up(l, true);
        reorder_stop(*l.reorder, nullptr, nullptr);
        const auto event = [](std::initializer_list<Bytes> tags) {
            Bytes b(kEventHeader, 0);
            b[3] = 7u << 3, b[kEventEid] = 0x2c;
            b.insert(b.end(), 4, 0);
            for (const Bytes &t : tags)
                b.insert(b.end(), t.begin(), t.end());
            return b;
        };
        const auto add = [](uint8_t tid, uint8_t dialog, uint16_t ssn, uint8_t wlan = kWlanPeer) {
            return Bytes{0,
                         0,
                         16,
                         0,
                         wlan,
                         0,
                         64,
                         0,
                         0,
                         0,
                         static_cast<uint8_t>(ssn << 4),
                         static_cast<uint8_t>(ssn >> 4),
                         dialog,
                         tid,
                         0,
                         0};
        };
        const auto del = [](uint8_t tid) { return Bytes{1, 0, 8, 0, kWlanPeer, 0, tid, 0}; };
        const auto answers = [&] { /* dialog, status, tid of each ADDBA response */
                                   std::vector<std::array<int, 3>> v;
                                   for (const Bytes &m : w.sent)
                                       if (m.size() == 33 && m[0] == 0xd0 && m[24] == 3 && m[25] == 1)
                                           v.push_back({m[26], m[27] | m[28] << 8, (m[29] >> 2) & 0xf});
                                   return v;
        };
        /* several in one event, one of them another station's */
        CHECK(w.f.receive(kRxqMcu, event({add(0, 1, 7), add(6, 2, 0), add(5, 9, 0, 3)})));
        /* and more while the card is being told about the first */
        w.ahead = {event({add(7, 3, 0)})};
        poll(l, 1);
        poll(l, 1);
        CHECK(l.addba_taken == 1 && l.addba_declined == 2 && l.fw_rx_add == 3);
        CHECK((answers() == std::vector<std::array<int, 3>>{{1, 0, 0}, {2, 37, 6}, {3, 37, 7}}));
        CHECK(l.reorder->active && l.reorder->head == 7 && l.reorder->window == kBaWindow);
        /* a notice of frames done that a command overtakes is not lost */
        const Bytes ip = eth(0x0800);
        w.no_tx_done = true;
        CHECK(send(l, ip.data(), ip.size()) == Err::kOk && l.tx.in_card == 1);
        Bytes done;
        word(done, 12 | 1u << 16 | 6u << 27), word(done, 4u << 16);
        word(done, w.token | 0x7fffu << 15);
        w.ahead = {done};
        w.no_tx_done = false;
        CHECK(w.f.receive(kRxqMcu, event({add(0, 4, 100)})));
        poll(l, 1);
        poll(l, 1); /* the answer we sent is done by now, too */
        CHECK(!l.tx.in_card && l.reorder->head == 100);
        /* the end of a session */
        CHECK(w.f.receive(kRxqMcu, event({del(6)})));
        poll(l, 1);
        CHECK(l.reorder->active && l.fw_rx_delete == 1);
        CHECK(w.f.receive(kRxqMcu, event({del(0)})));
        poll(l, 1);
        CHECK(!l.reorder->active && l.fw_rx_delete == 2);
        /* what the firmware agreed for our own frames is counted */
        CHECK(w.f.receive(kRxqMcu, event({{2, 0, 12, 0, kWlanPeer, 0, 32, 0, 5, 0, 0, 0}})));
        poll(l, 1);
        CHECK(l.fw_tx_add == 1 && l.fw_tx_window == 32);
        /* not as a legacy station, and not after the link */
        const uint32_t heard = l.fw_rx_add;
        l.ht = false;
        CHECK(w.f.receive(kRxqMcu, event({add(0, 5, 1)})));
        poll(l, 1);
        CHECK(l.fw_rx_add == heard && !l.ask[0].pending);
        l.ht = true;
        leave(l);
        CHECK(w.f.receive(kRxqMcu, event({add(0, 6, 1)})));
        poll(l, 1);
        CHECK(l.fw_rx_add == heard && !l.ask[0].pending);
    } else if (s == "repeats") {
        /* a frame the access point sends again after we had it: refused by its number, and counted as such */
        join_net(l);
        up(l, true);
        for (uint16_t sn = 1; sn <= 3; ++sn)
            w.qos(eth(0x0800, kOwn, static_cast<uint8_t>(sn)), sn, sn);
        poll(l, 1);
        w.qos(eth(0x0800, kOwn, 2), 2, 2, 0, 0, true, true);
        w.qos(eth(0x0800, kOwn, 2), 2, 2);
        poll(l, 1);
        CHECK(w.data.size() == 3 && l.replayed == 2 && l.repeats == 1 && !l.reorder->stale);
    } else if (s == "number_before_address") {
        join_net(l);
        up(l, false);
        const uint8_t other[6] = {2, 7, 7, 7, 7, 7};
        w.from_ap(eth(0x0800, other, 1), true, 9);
        w.from_ap(eth(0x0800, kOwn, 2), true, 9); /* the same packet, readdressed */
        poll(l, 1);
        CHECK(w.data.empty() && l.replayed == 1);
    } else if (s == "rekey") {
        join_net(l);
        up(l, true);
        static const uint8_t kNewTk[16] = {42};
        w.qos(eth(0x0800, kOwn, 2), 2, 100), w.qos(eth(0x0800, kOwn, 3), 3, 101); /* held: 1 is missing */
        poll(l, 1);
        CHECK(w.data.empty());
        w.qos(eth(0x0800, kOwn, 9), 5, 500); /* old key, still in the ring when the new one goes in */
        CHECK(install_key(l, true, 0, kNewTk, nullptr) == Err::kOk);
        CHECK(l.reorder->active && l.reorder->head == 1 && !l.reorder->held);
        w.qos(eth(0x0800, kOwn, 11), 1, 1), w.qos(eth(0x0800, kOwn, 12), 2, 2),
            w.qos(eth(0x0800, kOwn, 13), 3, 3);
        poll(l, 1);
        CHECK(w.fills() == std::vector<uint8_t>({11, 12, 13}) && !l.replayed);
    } else if (s == "window") {
        /* what would not be delivered must not move the window */
        join_net(l);
        up(l, true);
        w.qos(eth(0x0800, kOwn, 1), 1, 5);
        w.qos(eth(0x0800, kOwn, 66), 1000, 6, 0, 0, false); /* in the clear */
        w.qos(eth(0x0800, kOwn, 66), 1000, 5);              /* a replay */
        w.qos(eth(0x0800, kOwn, 66), 1000, 0);
        poll(l, 1);
        CHECK(l.reorder->head == 2 && !l.reorder->held && l.unprotected == 1 && l.replayed == 2);
        w.qos(eth(0x888e), 1000, 0, 0, 0, false); /* EAPOL in the clear goes up at once, window or not */
        w.qos(eth(0x0800, kOwn, 2), 2, 6);
        poll(l, 1);
        CHECK(w.eapol.size() == 1 && w.fills() == std::vector<uint8_t>({1, 2}) && l.reorder->head == 3);
    } else if (s == "buffers") {
        join_net(l);
        CHECK(install_key(l, true, 0, kTk, nullptr) == Err::kOk && install_key(l, false, 1, kGtk, kRsc) == Err::kOk);
        CHECK(authorize(l));
        const Bytes ip = eth(0x0800);
        for (int i = 0; i < 200; ++i) { /* buffers come back with the card's notices */
            CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
            poll(l, 1);
        }
        w.no_tx_done = true;
        for (uint32_t i = 0; i < kTxFrames; ++i) CHECK(send(l, ip.data(), ip.size()) == Err::kOk);
        CHECK(send(l, ip.data(), ip.size()) == Err::kNoBuffer && l.tx.full == 1);
        l.quiet_ms = 0;
        poll(l, kTxLimitMs);
        CHECK(l.tx.reclaimed == kTxFrames && send(l, ip.data(), ip.size()) == Err::kOk);
        Bytes big(1515, 0);
        CHECK(send(l, big.data(), big.size()) == Err::kTooLong);
    } else if (s == "loss") {
        join_net(l);
        for (int i = 0; i < 20; ++i) { /* the beacons keep it */
            CHECK(w.f.receive(kRxqData, w.air));
            CHECK(w.f.receive(kRxqData, rx_buffer(mgmt(0x80, Bytes(14, 0)), 36, -50)));
            poll(l, 1000);
        }
        CHECK(l.state == LinkState::kAssociated);
        /* with keys in, the card marks what is not encrypted as "not of this cipher": beacons still count */
        CHECK(install_key(l, true, 0, kTk, nullptr) == Err::kOk);
        Bytes marked = rx_buffer(mgmt(0x80, Bytes(14, 0)), 36, -50);
        marked[6] |= 0x80; /* bit 23 of the second word */
        for (int i = 0; i < 20; ++i) {
            CHECK(w.f.receive(kRxqMcu, marked));
            poll(l, 1000);
        }
        CHECK(l.state == LinkState::kAssociated && l.bad == 0);
        Bytes data = rx_buffer(mgmt(0x08, Bytes(40, 0)), 36, -50); /* data so marked never goes up */
        data[6] |= 0x80;
        CHECK(w.f.receive(kRxqData, data));
        poll(l, 1);
        CHECK(l.bad == 1 && l.first_bad[1] >> 23 == 1 && w.data.empty());
        poll(l, kLostMs);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kLost);
        join_net(l);
        CHECK(w.f.receive(kRxqData, rx_buffer(mgmt(0xc0, {15, 0}), 36, -50)));
        poll(l, 1);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kDeauthenticated && l.reason == 15);
        join_net(l);
        Bytes e(kEventHeader + 4, 0);
        e[kEventEid] = kEventBeaconLoss;
        /* the firmware's word counts for nothing without its beacon filter: silence decides */
        CHECK(w.f.receive(kRxqMcu, e));
        poll(l, 1);
        CHECK(l.state == LinkState::kAssociated);
        poll(l, kLostMs);
        CHECK(l.state == LinkState::kDown && l.fail == LinkFail::kLost);
    } else if (s == "control") {
        static Control c{};
        c.link = &l, c.table = &g_table;
        l.host = {&c, [](void *ctx, const uint8_t *p, uint32_t n) { control_eapol(*static_cast<Control *>(ctx), p, n); },
                  nullptr};
        mwq_state st{};
        mwq_join j{3, "net"};
        mwq_frame fr{};
        mwq_key k{1, 0, {1}, {0}, {0}};
        const auto call = [&](uint32_t sel, const void *in, uint32_t n, void *out, uint32_t m) {
            return control(c, sel, in, n, out, m);
        };
        CHECK(call(MWQ_SET_KEY, &k, sizeof(k), nullptr, 0) == ControlResult::kNotReady);
        CHECK(call(MWQ_JOIN, &j, sizeof(j) - 1, nullptr, 0) == ControlResult::kBadArgument);
        j.ssid_len = 33;
        CHECK(call(MWQ_JOIN, &j, sizeof(j), nullptr, 0) == ControlResult::kBadArgument && c.generation == 0);
        j.ssid_len = 3;
        CHECK(call(MWQ_JOIN, &j, sizeof(j), nullptr, 0) == ControlResult::kOk);
        CHECK(call(MWQ_STATE, nullptr, 0, &st, sizeof(st)) == ControlResult::kOk);
        CHECK(st.state == MWQ_ASSOCIATED && st.generation == 1 && !memcmp(st.bssid, kAp, 5) && st.rsn_len == 22 &&
              st.rsn[0] == 48 && !memcmp(st.own, kOwn, 6));
        CHECK(call(MWQ_STATE, nullptr, 0, &st, 4) == ControlResult::kBadArgument);
        for (int i = 0; i < 6; ++i) w.from_ap(eth(0x888e, kOwn, static_cast<uint8_t>(i)), false);
        poll(l, 1);
        for (int i = 2; i < 6; ++i) {
            CHECK(call(MWQ_READ_EAPOL, nullptr, 0, &fr, sizeof(fr)) == ControlResult::kOk);
            CHECK(fr.len == 64 && fr.data[14] == i);
        }
        CHECK(call(MWQ_READ_EAPOL, nullptr, 0, &fr, sizeof(fr)) == ControlResult::kOk && fr.len == 0);
        fr.len = 30, fr.data[12] = 8, fr.data[13] = 0;
        CHECK(call(MWQ_SEND_EAPOL, &fr, sizeof(fr), nullptr, 0) == ControlResult::kBadArgument);
        fr.data[12] = 0x88, fr.data[13] = 0x8e;
        CHECK(call(MWQ_SEND_EAPOL, &fr, sizeof(fr), nullptr, 0) == ControlResult::kOk);
        fr.len = 4000;
        CHECK(call(MWQ_SEND_EAPOL, &fr, sizeof(fr), nullptr, 0) == ControlResult::kBadArgument);
        CHECK(call(MWQ_AUTHORIZE, nullptr, 0, nullptr, 0) == ControlResult::kNotReady);
        CHECK(call(MWQ_SET_KEY, &k, sizeof(k), nullptr, 0) == ControlResult::kOk);
        k.pairwise = 0, k.index = 7;
        CHECK(call(MWQ_SET_KEY, &k, sizeof(k), nullptr, 0) == ControlResult::kBadArgument);
        k.index = 1;
        CHECK(call(MWQ_SET_KEY, &k, sizeof(k), nullptr, 0) == ControlResult::kOk);
        CHECK(call(MWQ_AUTHORIZE, nullptr, 0, nullptr, 0) == ControlResult::kOk && l.state == LinkState::kUp);
        CHECK(call(MWQ_LEAVE, nullptr, 0, nullptr, 0) == ControlResult::kOk && l.state == LinkState::kDown);
        CHECK(call(MWQ_SELECTORS, nullptr, 0, nullptr, 0) == ControlResult::kBadArgument);
    } else {
        return 2;
    }
    puts("OK");
    return 0;
}
