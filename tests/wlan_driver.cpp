/* Scenarios and a fuzzer for the parsers of what comes from the air (wlan_frames.cpp, mt7925_rx.cpp). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../core/mt7925_rx.hpp"
#include "../core/wlan_frames.hpp"
#include "wlan_frames_build.hpp"

using namespace malum;

#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #x);                                             \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

namespace {

wlan::Bss parse(const Bytes &f) {
    wlan::Bss b{};
    CHECK(wlan::parse_beacon(f.data(), static_cast<uint32_t>(f.size()), b));
    return b;
}
wlan::Security security(const Bytes &extra, bool privacy = true) {
    return parse(beacon(1, "x", 6, privacy, extra)).security;
}

void beacons() {
    using wlan::Security;
    const wlan::Bss b = parse(beacon(7, "home", 36, true, element(48, rsn_body({2}, wlan::kMfpCapable))));
    CHECK(b.bssid[5] == 7 && b.ssid_len == 4 && !memcmp(b.ssid, "home", 4) && b.channel == 36 && b.interval == 100);
    CHECK(b.security == Security::kWpa2Psk && b.rsn.group == 4 && b.rsn.pairwise == 1u << 4 &&
          b.rsn.akm == wlan::kAkmPsk && b.rsn.capabilities == wlan::kMfpCapable);
    CHECK(security({}, false) == Security::kOpen && security({}) == Security::kWep);
    CHECK(security(element(48, rsn_body({8}))) == Security::kWpa3Sae);
    CHECK(security(element(48, rsn_body({2, 8}))) == Security::kWpa2Wpa3);
    CHECK(security(element(48, rsn_body({1}))) == Security::k8021x);
    CHECK(security(element(48, rsn_body({18}))) == Security::kOwe);
    CHECK(security(element(48, rsn_body({99}))) == Security::kOther);
    CHECK(security(element(221, {0x00, 0x50, 0xf2, 1, 1, 0})) == Security::kWpa);
    CHECK(security(element(48, {1, 0})) == Security::k8021x); /* a version alone: the standard's defaults */
    CHECK(security(element(48, {1})) == Security::kOther);
    /* the channel: HT operation beats nothing, DS beats it; 6 GHz's HE operation */
    CHECK(parse(beacon(1, "x", 0, false, element(61, Bytes(22, 44)))).channel == 44);
    CHECK(parse(beacon(1, "x", 6, false, element(61, Bytes(22, 44)))).channel == 6);
    CHECK(parse(beacon(1, "x", 0, false, element(255, {36, 0, 0, 0x02, 0, 0, 0, 37, 0, 0, 0, 0}))).channel == 37);
    CHECK(parse(beacon(1, std::string(32, 'a'), 1, false)).ssid_len == 32);
    CHECK(parse(beacon(1, std::string(33, 'a'), 1, false)).ssid_len == 0); /* too long: no name */
    wlan::Bss none{};
    Bytes f = beacon(1, "x", 1, false);
    CHECK(!wlan::parse_beacon(f.data(), 35, none));
    f[0] = 0x08;
    CHECK(!wlan::parse_beacon(f.data(), static_cast<uint32_t>(f.size()), none));
    f[0] = 0x50;
    CHECK(wlan::parse_beacon(f.data(), static_cast<uint32_t>(f.size()), none));
    wlan::Rsn r{};
    Bytes body = rsn_body({2});
    body[6] = 200; /* a count beyond the element */
    CHECK(!wlan::parse_rsn(body.data(), static_cast<uint32_t>(body.size()), r));
}

/* How wide the network's channel is: HT operation, VHT operation, and what a wrong element must not do. */
void widths() {
    const auto net = [](uint8_t ch, uint8_t offset, const Bytes &vht_op, bool vht = true) {
        Bytes op(22, 0);
        op[0] = ch, op[1] = offset;
        Bytes cap(26, 0);
        cap[0] = 0x6f; /* with 40 MHz */
        Bytes x = element(45, cap);
        const auto add = [&x](const Bytes &e) { x.insert(x.end(), e.begin(), e.end()); };
        add(element(61, op));
        if (vht) add(element(191, {0x32, 0x00, 0x80, 0x03, 0xfa, 0xff, 0, 0, 0xf5, 0xff, 0, 0}));
        if (!vht_op.empty()) add(element(192, vht_op));
        wlan::Bss b = parse(beacon(1, "x", ch, false, x));
        return b;
    };
    const auto is = [](const wlan::Bss &b, wlan::Width w, uint8_t centre) {
        return b.width == w && b.centre == centre;
    };
    using wlan::Width;
    CHECK(is(parse(beacon(1, "x", 36, false)), Width::k20, 36));
    CHECK(is(net(48, 0, {}), Width::k20, 48));
    CHECK(is(net(48, 3 | 4, {}), Width::k40, 46) && is(net(44, 1 | 4, {}), Width::k40, 46));
    CHECK(is(net(48, 3, {}), Width::k20, 48));     /* the network runs at 20 MHz */
    CHECK(is(net(44, 3 | 4, {}), Width::k20, 44)); /* 44 has its partner above it */
    CHECK(is(net(1, 1 | 4, {}), Width::k20, 1));   /* 2.4 GHz: not used */
    CHECK(is(net(48, 7, {0, 0, 0, 0xfc, 0xff}), Width::k40, 46));
    CHECK(is(net(48, 7, {1, 42, 0, 0xfc, 0xff}), Width::k80, 42));
    CHECK(is(net(48, 7, {1, 42, 50, 0xfc, 0xff}), Width::k160, 50));
    CHECK(is(net(48, 7, {2, 50, 0, 0xfc, 0xff}), Width::k160, 50));  /* the older way to say it */
    CHECK(is(net(48, 7, {1, 42, 155, 0xfc, 0xff}), Width::k80, 42)); /* 80+80: the first half */
    CHECK(is(net(161, 7, {1, 155, 0, 0xfc, 0xff}), Width::k80, 155));
    CHECK(is(net(48, 7, {1, 58, 0, 0xfc, 0xff}), Width::k40, 46));        /* not around our channel */
    CHECK(is(net(48, 7, {1, 42}), Width::k40, 46));                       /* cut short */
    CHECK(is(net(48, 7, {1, 42, 0, 0xfc, 0xff}, false), Width::k40, 46)); /* no VHT capabilities */
    const wlan::Bss b = net(48, 7, {1, 42, 0, 0xfc, 0xff});
    CHECK(b.vht && b.vht_capability == 0x03800032u && b.vht_rx_map == 0xfffa && b.vht_tx_map == 0xfff5);
    CHECK(wlan::link_mbps(Width::k20, false) == 144 && wlan::link_mbps(Width::k40, false) == 300);
    CHECK(wlan::link_mbps(Width::k20, true) == 173 && wlan::link_mbps(Width::k40, true) == 400 &&
          wlan::link_mbps(Width::k80, true) == 866 && wlan::link_mbps(Width::k160, true) == 1733);
    CHECK(wlan::link_mbps(Width::k40, true, true) == 573 && wlan::link_mbps(Width::k160, true, true) == 2401);
}

/* Two RSN elements: what is judged and what is kept are both the first, and one too long to keep is not joined. */
void two_rsn() {
    const auto net = [](Bytes first) {
        Bytes x = element(48, first);
        const Bytes second = element(48, rsn_body({2, 8}, 0x80));
        x.insert(x.end(), second.begin(), second.end());
        return parse(beacon(1, "x", 36, true, x));
    };
    const Bytes psk = rsn_body({2});
    wlan::Bss b = net(psk);
    CHECK(b.rsn.akm == wlan::kAkmPsk && b.rsn_len == psk.size() + 2 && wlan::joinable(b));
    Bytes lengthy = psk;
    lengthy.resize(100, 0);
    b = net(lengthy);
    CHECK(!b.rsn_len && !wlan::joinable(b) && !wlan::joinable_sae(b));
}

/* 802.11ax: capabilities and operation, both or nothing, and nothing from an element that is cut short. */
void he() {
    Bytes cap = {35, 1, 2, 3, 4, 5, 6, 0x04, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0xfa, 0xff, 0xf5, 0xff};
    const Bytes op = {36, 0xf4, 0x3f, 0, 0x2a, 0xfc, 0xff};
    const auto net = [](const Bytes &a, const Bytes &b, bool ht = true) {
        Bytes x = ht ? element(45, Bytes(26, 0)) : Bytes{};
        for (const Bytes &e : {element(255, {}), element(255, {59, 1}), element(255, a), element(255, b)})
            x.insert(x.end(), e.begin(), e.end());
        return parse(beacon(1, "x", 36, false, x));
    };
    wlan::Bss b = net(cap, op);
    CHECK(b.he && b.he_mac[0] == 1 && b.he_mac[5] == 6 && b.he_phy[0] == 4 && b.he_phy[10] == 20);
    CHECK(b.he_rx_80 == 0xfffa && b.he_rx_160 == 0xffff);
    CHECK(b.he_color == 0x2a && b.he_packet_extension == 4 && b.he_rts_threshold == 1023);
    CHECK(!net(cap, op, false).he && !net(cap, {36, 0, 0, 0, 0, 0}).he && !net({35, 0}, op).he);
    Bytes off = op;
    off[4] |= 0x80;
    CHECK(net(cap, off).he && net(cap, off).he_color == 0);
    cap[7] = 0x0c; /* 160 MHz: four more bytes of rates have to follow */
    CHECK(!net(cap, op).he);
    cap.insert(cap.end(), {0xf5, 0xff, 0xf0, 0xff});
    b = net(cap, op);
    CHECK(b.he && b.he_rx_160 == 0xfff5);
    wlan::narrow(b);
    CHECK(!b.he);
}

/* 6 GHz: no HT or VHT elements; its own say the channel and its width. */
void six() {
    const auto net = [](const Bytes &x) {
        wlan::Bss b = parse(beacon(1, "x", 0, true, x));
        b.band = wlan::kBand6g;
        return b;
    };
    const Bytes good = six_elements(37, 39, 47);
    wlan::Bss b = net(good);
    CHECK(b.six && b.he && !b.ht && !b.vht && b.channel == 37 && b.width == wlan::Width::k160 &&
          b.centre == 47);
    CHECK(b.six_capability == 0x063d && b.he_color == 0x2a && wlan::joinable_sae(b) && !wlan::joinable(b));
    /* the same elements at 5 GHz are no reason to join there differently, and WPA2 is none at 6 GHz */
    Bytes psk = good;
    psk[2 + 17] = 2;
    CHECK(!wlan::joinable(net(psk)) && !wlan::joinable_sae(net(psk)));
    Bytes no_h2e = good;
    no_h2e[2 + good[1] + 2] = 0;
    CHECK(net(no_h2e).six && !wlan::joinable_sae(net(no_h2e)));
    CHECK(!wlan::joinable_sae(net(six_elements(101, 103, 111)))); /* above the channels we use */
    /* centres that do not hold the primary channel: narrower */
    b = net(six_elements(37, 39, 79));
    CHECK(b.six && b.width == wlan::Width::k80 && b.centre == 39);
    b = net(six_elements(37, 87, 47));
    CHECK(b.six && b.width == wlan::Width::k20 && b.centre == 37);
    CHECK(!net(six_elements(38, 39, 47)).six); /* no channel of 6 GHz */
    for (size_t n = 0; n < good.size(); ++n) { /* cut anywhere: no read past the end (sanitizers) */
        const wlan::Bss c = net(Bytes(good.begin(), good.begin() + static_cast<long>(n)));
        CHECK(!c.six);
    }
    /* what we ask for: HE and its 6 GHz element, no HT and no VHT */
    uint8_t out[wlan::kMgmtMax];
    b = net(good);
    const uint32_t n = wlan::build_assoc(out, b.bssid, b, true, true, wlan::Proof::kSaeH2e);
    bool he = false, own = false;
    for (uint32_t at = wlan::kMacHeader + 4; at + 2 <= n; at += 2 + out[at + 1]) {
        CHECK(at + 2 + out[at + 1] <= n && out[at] != 45 && out[at] != 191);
        he |= out[at] == 255 && out[at + 2] == 35 && out[at + 1] == 26;
        own |= out[at] == 255 && out[at + 2] == 59 && out[at + 3] == 0x18 && out[at + 4] == 0x06;
    }
    CHECK(he && own);
}

/* 802.11be on one link. */
void eht() {
    const auto net = [](std::initializer_list<Bytes> more, bool he = true) {
        Bytes x = he ? six_elements(37, 39, 47) : element(48, rsn_body({8}, 0xc0));
        for (const Bytes &e : more)
            x.insert(x.end(), e.begin(), e.end());
        wlan::Bss b = parse(beacon(1, "x", he ? 0 : 36, true, x));
        b.band = he ? wlan::kBand6g : wlan::kBand5g;
        return b;
    };
    wlan::Bss b = net({eht_capability(), eht_operation()});
    CHECK(b.eht && b.eht_mac[0] == 2 && b.eht_phy[0] == 1 && b.eht_phy[8] == 9 && b.eht_80[2] == 0x22 &&
          b.eht_160[1] == 0x21);
    CHECK(!net({eht_capability()}).eht && !net({eht_operation()}).eht);
    CHECK(!net({eht_capability(false), eht_operation()}).eht); /* 160 MHz without its rates */
    CHECK(!net({eht_capability(), eht_operation(0x10)}).eht);  /* a part of the channel left out */
    CHECK(!net({eht_capability(), eht_operation()}, false).eht);
    CHECK(wlan::link_mbps(b.width, false, true, true) == 2882);
    const auto asked = [](const wlan::Bss &x) {
        uint8_t out[wlan::kMgmtMax];
        const uint32_t n = wlan::build_assoc(out, x.bssid, x, true, true, wlan::Proof::kSaeH2e);
        CHECK(n <= sizeof(out));
        for (uint32_t at = wlan::kMacHeader + 4; at + 2 <= n; at += 2 + out[at + 1])
            if (out[at] == 255 && out[at + 2] == 108) return Bytes(out + at + 3, out + at + 2 + out[at + 1]);
        return Bytes{};
    };
    CHECK(asked(b).size() == 11 + 6 && asked(b)[11] == 0x22 && asked(b)[8] == (4 | 7 << 3));
    b.width = wlan::Width::k80;
    CHECK(asked(b).size() == 11 + 3);
    b.band = wlan::kBand2g;
    CHECK(asked(b).size() == 11 + 4);
    wlan::narrow(b);
    CHECK(!b.eht && asked(b).empty());
}

void table() {
    static wlan::ScanTable t{};
    wlan::Bss b = parse(beacon(1, "a", 1, false));
    b.band = 1, b.signal = -70;
    wlan::scan_add(t, b);
    b.signal = -40, b.channel = 6;
    wlan::scan_add(t, b);
    b.signal = -90, b.channel = 11;
    wlan::scan_add(t, b);
    CHECK(t.count == 1 && t.entry[0].signal == -40 && t.entry[0].channel == 6);
    for (uint32_t i = 0; i < wlan::kScanEntries + 3; ++i) {
        b.bssid[4] = static_cast<uint8_t>(i), b.bssid[3] = 0x55;
        wlan::scan_add(t, b);
    }
    CHECK(t.count == wlan::kScanEntries && t.dropped == 4);
}

void descriptor() {
    const Bytes frame = beacon(1, "x", 1, false);
    mt7925::RxFrame r{};
    for (uint32_t groups : {0u, 1u << 2, 0x1fu, 0x7u, 0xbu}) {
        const Bytes v = rx_buffer(frame, 6, -50, groups, 2, 3, 0, false, 0x010203040506ull, 1);
        CHECK(mt7925::parse_rx(v.data(), static_cast<uint32_t>(v.size()), r));
        CHECK(r.len == frame.size() && !memcmp(r.data, frame.data(), r.len) && r.wlan_idx == 3);
        CHECK(r.band == 1 && r.channel == 6 && r.has_signal == ((groups & 4) != 0));
        CHECK(!r.has_signal || r.signal == -50);
        CHECK(r.has_pn == ((groups & 1) != 0) && (!r.has_pn || (r.pn[0] == 1 && r.pn[5] == 6)));
    }
    Bytes v = rx_buffer(frame, 149, -50);
    CHECK(mt7925::parse_rx(v.data(), static_cast<uint32_t>(v.size()), r) && r.band == 2 && r.channel == 149);
    v = rx_buffer(frame, 181 + 9, -50);
    CHECK(mt7925::parse_rx(v.data(), static_cast<uint32_t>(v.size()), r) && r.band == 3 && r.channel == 37);
    v = rx_buffer(frame, 1, -50, 4, 7); /* an event is not a frame */
    CHECK(!mt7925::parse_rx(v.data(), static_cast<uint32_t>(v.size()), r));
    v = rx_buffer(frame, 1, -50);
    CHECK(!mt7925::parse_rx(v.data(), 31, r));
    CHECK(!mt7925::parse_rx(v.data(), static_cast<uint32_t>(v.size()) - 1, r)); /* shorter than its own length */
}

void join_frames() {
    const uint8_t own[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0x11, 0x22, 0x33, 0x44, 1};
    wlan::Bss b = parse(beacon(1, "net", 6, true, element(48, rsn_body({2, 8}, wlan::kMfpCapable))));
    b.band = 1;
    CHECK(wlan::joinable(b));
    CHECK(!wlan::joinable(parse(beacon(1, "net", 6, true, element(48, rsn_body({8}))))));
    CHECK(!wlan::joinable(parse(beacon(1, "net", 6, true, element(48, rsn_body({2}, wlan::kMfpRequired))))));
    CHECK(!wlan::joinable(parse(beacon(1, "net", 6, true, element(48, rsn_body({2}, 0, 2))))));
    for (const uint8_t htc :
         {0, 4}) { /* with the order bit an HT control field comes first: here it reads "public" */
        Bytes a(24 + htc, 4);
        a[0] = 0xd0, a[1] = htc ? 0x80 : 0;
        CHECK(wlan::robust(a.data(), 24 + htc)); /* no body: not known to be open */
        for (const uint8_t category : {3, 8, 4, 7}) {
            a.resize(24 + htc), a.insert(a.end(), {category, 0, 1, 0});
            CHECK(wlan::robust(a.data(), static_cast<uint32_t>(a.size())) ==
                  (category == 3 || category == 8));
        }
    }
    CHECK(wlan::joinable_sae(b)); /* a mixed network, by its WPA3 half */
    CHECK(wlan::joinable_sae(parse(beacon(1, "net", 6, true, element(48, rsn_body({8}, 0xc0))))));
    CHECK(!wlan::joinable_sae(
        parse(beacon(1, "net", 6, true, element(48, rsn_body({8})))))); /* no protection */
    CHECK(!wlan::joinable_sae(parse(beacon(1, "net", 6, true, element(48, rsn_body({2}, 0x80))))));
    CHECK(parse(beacon(1, "net", 6, true, element(244, {0x20}))).sae_h2e && !b.sae_h2e);
    uint8_t own_rsn[wlan::kOwnRsnMax];
    CHECK(wlan::build_rsn(own_rsn) == 22 && wlan::build_rsn(own_rsn, wlan::Proof::kSae) == 28);
    CHECK(wlan::build_rsn(own_rsn, wlan::Proof::kSaeH2e) == 31 && own_rsn[28] == 244 && own_rsn[30] == 0x20);
    uint8_t f[wlan::kMgmtMax];
    uint32_t n = wlan::build_auth(f, own, ap);
    CHECK(n == 30 && f[0] == 0xb0 && !memcmp(f + 4, ap, 6) && !memcmp(f + 10, own, 6) && f[26] == 1);
    n = wlan::build_assoc(f, own, b);
    uint32_t len = 0;
    const uint8_t *rsn = wlan::find_element(f + 28, n - 28, 48, len);
    CHECK(n <= wlan::kMgmtMax && f[0] == 0 && rsn && len == 20);
    wlan::Rsn r{};
    CHECK(wlan::parse_rsn(rsn, len, r) && r.akm == wlan::kAkmPsk && r.group == 4 && r.pairwise == 16);
    b.ssid_len = 32;
    CHECK(wlan::build_assoc(f, own, b) <= wlan::kMgmtMax);
    /* what is offered grows with the network's channel */
    b.ht = b.vht = true, b.band = wlan::kBand5g, b.width = wlan::Width::k160;
    n = wlan::build_assoc(f, own, b, true);
    CHECK(n < 200);
    const uint8_t *ht = wlan::find_element(f + 28, n - 28, 45, len);
    CHECK(ht && len == 26 && ht[0] == 0x6f && !ht[1]);
    const uint8_t *vht = wlan::find_element(f + 28, n - 28, 191, len);
    CHECK(vht && len == 12 && vht[0] == 0x74 && vht[3] == 0x01 && vht[4] == 0xfa && vht[8] == 0xfa);
    b.width = wlan::Width::k80;
    n = wlan::build_assoc(f, own, b, true);
    CHECK((vht = wlan::find_element(f + 28, n - 28, 191, len)) && vht[0] == 0x30);
    b.he = true;
    n = wlan::build_assoc(f, own, b, true);
    const uint8_t *he = wlan::find_extension(f + 28, n - 28, 35, len);
    CHECK(he && len == 21 && he[0] == 1 && !he[4] && he[6] == 0x04 && !(he[12] & 0x80) && he[17] == 0xfa);
    b.width = wlan::Width::k160;
    n = wlan::build_assoc(f, own, b, true, true, wlan::Proof::kSaeH2e);
    CHECK((he = wlan::find_extension(f + 28, n - 28, 35, len)) && len == 25 && he[6] == 0x0c &&
          he[23] == 0xfa);
    CHECK(n <= wlan::kMgmtMax);
    wlan::narrow(b);
    n = wlan::build_assoc(f, own, b, true);
    CHECK(!wlan::find_extension(f + 28, n - 28, 35, len));
    CHECK((ht = wlan::find_element(f + 28, n - 28, 45, len)) && ht[0] == 0x2c);
    CHECK(!wlan::find_element(f + 28, n - 28, 191, len));

    Bytes m = {0xb0, 0, 0, 0};
    m.insert(m.end(), own, own + 6), m.insert(m.end(), ap, ap + 6), m.insert(m.end(), ap, ap + 6);
    m.insert(m.end(), {0, 0, 0, 0, 2, 0, 0, 0});
    wlan::MgmtInfo i = wlan::parse_mgmt(m.data(), static_cast<uint32_t>(m.size()), own, ap);
    CHECK(i.kind == wlan::Mgmt::kAuth && i.sequence == 2 && i.status == 0);
    CHECK(wlan::parse_mgmt(m.data(), 29, own, ap).kind == wlan::Mgmt::kNone);
    CHECK(wlan::parse_mgmt(m.data(), 30, ap, own).kind == wlan::Mgmt::kNone); /* somebody else's */
    m[0] = 0x10;
    m.resize(24), m.insert(m.end(), {0x11, 0, 0, 0, 0x05, 0xc0});
    i = wlan::parse_mgmt(m.data(), 30, own, ap);
    CHECK(i.kind == wlan::Mgmt::kAssoc && i.aid == 5 && i.status == 0);
    n = wlan::build_deauth(f, ap, own, 7); /* from the access point: its own address first */
    memcpy(f + 4, own, 6), memcpy(f + 10, ap, 6);
    i = wlan::parse_mgmt(f, n, own, ap);
    CHECK(i.kind == wlan::Mgmt::kDeauth && i.reason == 7);
}

void ethernet() {
    const uint8_t ap[6] = {2, 0x11, 0x22, 0x33, 0x44, 1};
    for (const bool qos : {false, true}) {
        Bytes f = {static_cast<uint8_t>(qos ? 0x88 : 0x08), 0x02, 0, 0, 2, 0, 0, 0, 0, 1};
        f.insert(f.end(), ap, ap + 6);
        f.insert(f.end(), {2, 9, 9, 9, 9, 9, 0x10, 0});
        if (qos) f.insert(f.end(), {0, 0});
        f.insert(f.end(), {0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e, 1, 2, 3});
        uint8_t out[32];
        const uint32_t n = wlan::to_ethernet(f.data(), static_cast<uint32_t>(f.size()), ap, out, sizeof(out));
        CHECK(n == 17 && out[5] == 1 && out[6] == 2 && out[11] == 9 && out[12] == 0x88 && out[13] == 0x8e);
        CHECK(out[16] == 3 && !wlan::to_ethernet(f.data(), static_cast<uint32_t>(f.size()), ap, out, 16));
        CHECK(!wlan::to_ethernet(f.data(), 30, ap, out, sizeof(out)));
        f[1] = 0x01; /* towards the access point */
        CHECK(!wlan::to_ethernet(f.data(), static_cast<uint32_t>(f.size()), ap, out, sizeof(out)));
    }
}

/* Mutated and random input; ASan sees any read past the end of the exactly sized copy. */
void fuzz() {
    uint64_t x = 0x9e3779b97f4a7c15ull;
    const auto next = [&x](uint32_t n) {
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        return static_cast<uint32_t>(x % n);
    };
    const Bytes seeds[] = {beacon(1, "name", 6, true, element(48, rsn_body({2, 8}))),
                           rx_buffer(beacon(2, "n", 1, false), 6, -40, 0x1f, 2, 1, 4, false, 7, 3),
                           element(48, rsn_body({2}))};
    for (int i = 0; i < 300000; ++i) {
        Bytes v = seeds[next(3)];
        for (uint32_t k = next(8); k; --k) v[next(static_cast<uint32_t>(v.size()))] = static_cast<uint8_t>(next(256));
        if (next(3) == 0) v.resize(next(static_cast<uint32_t>(v.size()) + 1));
        if (next(20) == 0) {
            v.resize(next(300));
            for (auto &c : v) c = static_cast<uint8_t>(next(256));
        }
        uint8_t *p = static_cast<uint8_t *>(malloc(v.size() ? v.size() : 1));
        if (!v.empty()) memcpy(p, v.data(), v.size());
        const uint32_t n = static_cast<uint32_t>(v.size());
        wlan::Bss b{};
        wlan::Rsn r{};
        mt7925::RxFrame rx{};
        (void)wlan::parse_beacon(p, n, b);
        (void)wlan::parse_rsn(p, n, r);
        const uint8_t own[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, ap[6] = {2, 0x11, 0x22, 0x33, 0x44, 1};
        uint8_t eth[128];
        (void)wlan::parse_mgmt(p, n, own, ap);
        (void)wlan::to_ethernet(p, n, ap, eth, sizeof(eth));
        if (mt7925::parse_rx(p, n, rx)) {
            CHECK(rx.data >= p && rx.data + rx.len <= p + n);
            (void)wlan::parse_beacon(rx.data, rx.len, b);
        }
        free(p);
    }
}

} // namespace

int main(int argc, char **argv) {
    const std::string s = argc > 1 ? argv[1] : "";
    if (s == "beacons") beacons();
    else if (s == "six")
        six();
    else if (s == "eht")
        eht();
    else if (s == "widths")
        widths();
    else if (s == "he")
        he();
    else if (s == "two_rsn")
        two_rsn();
    else if (s == "table") table();
    else if (s == "join") join_frames();
    else if (s == "ethernet") ethernet();
    else if (s == "descriptor") descriptor();
    else if (s == "fuzz") fuzz();
    else return 2;
    puts("OK");
    return 0;
}
