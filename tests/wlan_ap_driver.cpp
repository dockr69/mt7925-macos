/* The access point's beacon, read back by the parser our own station uses, and the commands that start it. */
#include "mt7925_fake.hpp"

#include "../core/mt7925_sta.hpp"
#include "../core/wlan_ap.hpp"
#include "wlan_frames_build.hpp"

using namespace malum;

namespace {

const uint8_t kOwn[6] = {2, 0, 0, 0, 0, 0x55};

wlan::ApNetwork network(uint8_t band, uint8_t channel, const char *name = "malum") {
    wlan::ApNetwork n{};
    n.ssid_len = static_cast<uint8_t>(strlen(name));
    memcpy(n.ssid, name, n.ssid_len);
    n.band = band, n.channel = channel, n.interval = 100, n.dtim = 1;
    if (band == 2) n.country[0] = 'D', n.country[1] = 'E';
    return n;
}

void beacons() {
    for (const auto &[band, channel] : {std::pair<uint8_t, uint8_t>{1, 6}, {2, 36}}) {
        const auto n = network(band, channel, "a name that is 32 characters long");
        CHECK(!wlan::ap_valid(n)); /* 33 */
        for (const char *name : {"m", "a name that is 32 characters lon"}) {
            const auto net = network(band, channel, name);
            uint8_t body[wlan::kApBodyMax];
            uint32_t tim = 0;
            const uint32_t len = wlan::build_beacon_body(body, net, tim);
            CHECK(len && len <= sizeof(body) && body[tim] == 5 && body[tim + 1] == 4 && body[tim + 3] == 1);
            Bytes frame = {0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
            for (int i = 0; i < 2; ++i)
                frame.insert(frame.end(), kOwn, kOwn + 6);
            frame.insert(frame.end(), 2 + 8, 0); /* sequence, timestamp */
            frame.insert(frame.end(), {100, 0});
            frame.insert(frame.end(), body, body + len);
            wlan::Bss b{};
            CHECK(wlan::parse_beacon(frame.data(), static_cast<uint32_t>(frame.size()), b));
            b.band = band;
            CHECK(b.security == wlan::Security::kWpa2Psk && wlan::joinable(b) && b.wmm && !b.ht);
            CHECK(b.ssid_len == net.ssid_len && !memcmp(b.ssid, net.ssid, b.ssid_len));
            CHECK(b.channel == (band == 1 ? channel : 0)); /* without 802.11n a 5 GHz beacon does not say */
        }
    }
    uint8_t body[wlan::kApBodyMax];
    uint32_t tim = 0;
    for (const auto &n : {network(1, 0), network(1, 14), network(2, 52), network(2, 37), network(2, 149),
                          network(3, 37), network(1, 6, "")})
        CHECK(!wlan::build_beacon_body(body, n, tim));
}

const uint8_t kSta[6] = {2, 0, 0, 0, 0, 0x77};

/* 5 GHz with 802.11ac: our own station reads 80 MHz from the beacon, and we read its association */
void wide() {
    auto nowhere = network(2, 36);
    nowhere.country[0] = 0;
    CHECK(!wlan::ap_valid(nowhere));
    for (const uint8_t channel : {36, 40, 44, 48}) {
        auto net = network(2, channel, "a name that is 32 characters lon");
        net.ht = true;
        uint8_t out[wlan::kMacHeader + 12 + wlan::kApBodyMax], f[wlan::kMgmtMax];
        uint32_t n = wlan::build_probe_answer(out, net, kOwn, kSta);
        wlan::Bss b{};
        CHECK(n && n <= sizeof(out) && wlan::parse_beacon(out, n, b));
        b.band = 2;
        CHECK(b.channel == channel && b.ht && b.vht && b.width == wlan::Width::k80 && b.centre == 42);
        CHECK(b.vht_rx_map == 0xfffa && b.vht_tx_map == 0xfffa && (b.ht_capability & 2));
        n = wlan::build_assoc(f, kSta, b, true);
        auto r = wlan::parse_request(f, n, kOwn, net);
        CHECK(r.kind == wlan::Ask::kAssoc && r.ht && r.vht && r.vht_rx_map == 0xfffa &&
              r.vht_tx_map == 0xfffa && r.vht_capability == b.vht_capability);
        CHECK(wlan::judge_association(r, net) == wlan::kStatusOk);
        auto got = wlan::parse_mgmt(
            out, wlan::build_assoc_answer(out, net, kOwn, kSta, 0, 1, true, true, true), kSta, kOwn);
        CHECK(got.kind == wlan::Mgmt::kAssoc && got.ht && got.vht);
        for (uint32_t i = 0; i < n; ++i) { /* cut anywhere */
            const Bytes cut(f, f + i);
            (void)wlan::parse_request(cut.data(), i, kOwn, net);
        }
        wlan::narrow(b); /* an 802.11n station */
        r = wlan::parse_request(f, wlan::build_assoc(f, kSta, b, true), kOwn, net);
        CHECK(r.kind == wlan::Ask::kAssoc && r.ht && !r.vht);
    }
}

/* our own station's frames in, our answers through its parser */
void exchange() {
    const auto net = network(1, 6);
    wlan::Bss b{};
    b.band = 1, b.channel = 6, b.ssid_len = net.ssid_len;
    memcpy(b.ssid, net.ssid, b.ssid_len), memcpy(b.bssid, kOwn, 6);
    uint8_t f[wlan::kMgmtMax], out[wlan::kMacHeader + 12 + wlan::kApBodyMax];
    uint32_t n = wlan::build_auth(f, kSta, kOwn);
    auto r = wlan::parse_request(f, n, kOwn, net);
    CHECK(r.kind == wlan::Ask::kAuth && !r.algorithm && r.sequence == 1 && !memcmp(r.from, kSta, 6));
    auto got = wlan::parse_mgmt(out, wlan::build_auth_answer(out, kOwn, kSta, 0), kSta, kOwn);
    CHECK(got.kind == wlan::Mgmt::kAuth && !got.status && got.sequence == 2);
    n = wlan::build_assoc(f, kSta, b);
    r = wlan::parse_request(f, n, kOwn, net);
    CHECK(r.kind == wlan::Ask::kAssoc && r.rsn_len == wlan::kRsnElement && r.rsn[0] == 48 &&
          r.rates == 0x3fcf);
    CHECK(wlan::judge_association(r, net) == wlan::kStatusOk);
    got = wlan::parse_mgmt(out, wlan::build_assoc_answer(out, net, kOwn, kSta, 0, 3, true), kSta, kOwn);
    CHECK(got.kind == wlan::Mgmt::kAssoc && !got.status && (got.aid & 0x3fff) == 3 && got.has_edca);
    got = wlan::parse_mgmt(out, wlan::build_assoc_answer(out, net, kOwn, kSta, 43, 3, false), kSta, kOwn);
    CHECK(got.status == 43);
    /* cut anywhere: nothing, or an association that is refused */
    for (uint32_t i = 0; i < n; ++i) {
        const Bytes cut(f, f + i);
        const auto c = wlan::parse_request(cut.data(), i, kOwn, net);
        CHECK(c.kind == wlan::Ask::kNone || (c.kind == wlan::Ask::kAssoc && wlan::judge_association(c, net)));
    }
    auto other = r;
    other.rsn[19] = 8;
    CHECK(wlan::judge_association(other, net) == wlan::kStatusAkm);
    other = r, other.rsn[7] = 2;
    CHECK(wlan::judge_association(other, net) == wlan::kStatusGroupCipher);
    other = r, other.rsn_len = 0;
    CHECK(wlan::judge_association(other, net) == wlan::kStatusBadRsn);
    other = r, other.rates = 0x3fc0;
    CHECK(wlan::judge_association(other, net) == wlan::kStatusRates);
    CHECK(wlan::parse_request(f, n, kOwn, network(1, 6, "other")).kind == wlan::Ask::kNone);
    CHECK(wlan::parse_request(f, n, kSta, net).kind == wlan::Ask::kNone);
    f[1] = 0x40; /* protected */
    CHECK(wlan::parse_request(f, n, kOwn, net).kind == wlan::Ask::kNone);
    n = wlan::build_deauth(f, kSta, kOwn, 3);
    CHECK(wlan::parse_request(f, n, kOwn, net).kind == wlan::Ask::kLeave);
    /* a search for any network, for ours, for another one */
    Bytes probe = {0x40, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    probe.insert(probe.end(), kSta, kSta + 6);
    probe.insert(probe.end(), 6, 0xff);
    probe.insert(probe.end(), {0, 0});
    for (const auto &[name, want] :
         {std::pair<std::string, bool>{"", true}, {"malum", true}, {"mal", false}}) {
        Bytes p = probe;
        const Bytes e = element(0, Bytes(name.begin(), name.end()));
        p.insert(p.end(), e.begin(), e.end());
        CHECK((wlan::parse_request(p.data(), static_cast<uint32_t>(p.size()), kOwn, net).kind ==
               wlan::Ask::kProbe) == want);
    }
    n = wlan::build_probe_answer(out, net, kOwn, kSta);
    wlan::Bss seen{};
    CHECK(n && n <= sizeof(out) && wlan::parse_beacon(out, n, seen) && seen.channel == 6);
    seen.band = 1;
    CHECK(wlan::joinable(seen) && seen.interval == 100);
    srand(1);
    for (int i = 0; i < 200000; ++i) {
        Bytes z(static_cast<size_t>(rand() % 120));
        for (auto &c : z)
            c = static_cast<uint8_t>(rand());
        if (z.size() > 24) {
            static const uint8_t kKinds[] = {0x00, 0x20, 0x40, 0xb0, 0xc0};
            z[0] = kKinds[rand() % 5], z[1] = 0;
            memcpy(&z[4], kOwn, 6), memcpy(&z[16], kOwn, 6), z[10] = 2;
        }
        const auto q = wlan::parse_request(z.data(), static_cast<uint32_t>(z.size()), kOwn, net);
        if (q.kind == wlan::Ask::kAssoc) (void)wlan::judge_association(q, net);
    }
}

void commands() {
    static Fake f;
    std::vector<std::pair<uint16_t, Bytes>> seen;
    f.on_uni = [&seen](const Bytes &m) {
        const uint16_t cid = static_cast<uint16_t>(m[34] | m[35] << 8);
        seen.push_back({cid, Bytes(m.begin() + kUniHeader, m.end())});
        f.event(m[39], {static_cast<uint8_t>(cid), 0, 0, 0, 0, 0, 0, 0});
    };
    Dev d = make(f);
    CHECK(wfsys_reset(d.io) == Err::kOk && dma_start(d) == Err::kOk);
    CHECK(add_interface(d, kOwn, true) == Err::kOk && seen.size() == 2);
    CHECK(seen[1].first == kUniBssInfo && Fake::le32(&seen[1].second[12]) == 0x10002u);
    CHECK(seen[0].second[1] == 0xff && seen[1].second[11] == 0xff);
    seen.clear();
    wlan::Bss b{};
    b.band = 1, b.channel = b.centre = 6, b.interval = 100;
    memcpy(b.bssid, kOwn, 6);
    CHECK(ap_bss_update(d, b, kOwn, false) == Err::kOk);
    const Bytes &bss = seen[0].second;
    CHECK(seen[0].first == kUniBssInfo && bss[4] == 0 && Fake::le32(&bss[12]) == 0x10002u && !bss[16] &&
          bss[11] == 0xff);
    CHECK(!memcmp(&bss[18], kOwn, 6) && bss[24] == kWlanSelf && bss[30] == kWlanSelf);
    CHECK(ap_beacon_times(d, 100, 1) == Err::kOk);
    CHECK(seen[1].second[4] == 27 && seen[2].second[4] == 22 && seen[2].second[8] == 100 &&
          seen[2].second[10] == 1);
    CHECK(ap_group_update(d) == Err::kOk);
    const Bytes &sta = seen[3].second;
    CHECK(seen[3].first == kUniStaRec && sta[1] == kWlanSelf && sta[5] == 0xe &&
          Fake::le32(&sta[12]) == 0x10020u);
    CHECK(sta[20] == 0xff && sta[25] == 0xff);
    uint8_t body[wlan::kApBodyMax];
    uint32_t tim = 0;
    const uint32_t len = wlan::build_beacon_body(body, network(1, 6), tim);
    CHECK(ap_beacon(d, body, len, tim) == Err::kOk);
    const Bytes &bcn = seen[4].second;
    CHECK(bcn.size() == 528 && bcn[4] == 7 && (bcn[6] | bcn[7] << 8) == 524 && bcn[8] == tim &&
          bcn[14] == 1 && bcn[15] == 1 && bcn[16] == len && !memcmp(&bcn[18], body, len));
    CHECK(ap_beacon(d, body, kBeaconMax + 1, tim) == Err::kTooLong &&
          ap_beacon(d, body, len, len) == Err::kTooLong);
    CHECK(seen.size() == 5);
}

} // namespace

int main() {
    beacons();
    exchange();
    wide();
    commands();
    puts("ap: OK");
}
