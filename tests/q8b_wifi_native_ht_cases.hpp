#pragma once
/* The 802.11n cases of tests/q8b_wifi_native_driver.cpp (malum_q8b_wifi_ht=1 and 2), included after the connection
 * cases, whose helpers they use. */

/* HT capabilities: 20 and 40 MHz, 1 and 2 streams, A-MPDU parameters 0x17; and the WMM information element. */
Bytes ht_elements() {
    Bytes caps = {0xef, 0x11, 0x17, 0xff, 0xff};
    caps.resize(26, 0);
    Bytes v = kPsk, e = element(45, caps);
    v.insert(v.end(), e.begin(), e.end());
    e = element(221, {0x00, 0x50, 0xf2, 2, 1, 1, 0x80, 0});
    v.insert(v.end(), e.begin(), e.end());
    return v;
}

const uint8_t *element_of(const Bytes &assoc, uint8_t id, const Bytes &start = {}) {
    for (size_t at = 24 + 4; at + 2 <= assoc.size(); at += 2u + assoc[at + 1])
        if (assoc[at] == id && at + 2 + start.size() <= assoc.size() &&
            std::equal(start.begin(), start.end(), assoc.begin() + at + 2))
            return &assoc[at];
    return nullptr;
}

/* The payload of the element `tag` of a station record; null without one. */
const uint8_t *tlv_of(const Bytes &record, unsigned tag, size_t head = 8) {
    for (size_t at = head; at + 4 <= record.size();) {
        const unsigned t = record[at] | record[at + 1] << 8, n = record[at + 2] | record[at + 3] << 8;
        if (n < 4) break;
        if (t == tag) return &record[at + 4];
        at += n;
    }
    return nullptr;
}

StationEndpoint *join_on_the_air(int ht_arg, bool ht_ap) {
    g_ht_arg = ht_arg ? ht_arg : -1;
    g_ap.ht = ht_ap;
    card::g_air.push_back({beacon(1, "test", 36, true, ht_ap ? ht_elements() : kPsk), 36, -48});
    StationEndpoint *station = started();
    connected(*station);
    return station;
}

std::vector<unsigned> numbers() {
    std::lock_guard<std::mutex> guard(g_packets_mutex);
    std::vector<unsigned> v;
    for (const auto &f : g_delivered)
        v.push_back(f[14]);
    return v;
}

void case_ht() {
    StationEndpoint *station = join_on_the_air(true, true);
    CHECK(station->cached_rate_mbps == 144);
    CHECK(logged("link: band=5 GHz channel=36 ap_ht=1 ap_wmm=1 ht=1") == 1);
    CHECK(logged("edca=1 ps_off=1") == 1);
    on_worker([] {
        const Bytes &assoc = g_ap.assocs.back();
        const uint8_t *ht = element_of(assoc, 45), *wmm = element_of(assoc, 221, {0x00, 0x50, 0xf2, 2});
        CHECK(ht && ht[1] == 26 && wmm && wmm[1] == 7);
        CHECK(!(ht[2] & 0x02) && ht[5] == 0xff && ht[6] == 0xff && !ht[7]); /* 20 MHz, two streams */
        CHECK(!(ht[3] & 0x08));                     /* no A-MSDU beyond the mandatory size */
        const Bytes &sta = card::g_stations.back(); /* the last before the keys is the associated one */
        const Bytes *joined = nullptr;
        for (const Bytes &r : card::g_stations)
            if (tlv_of(r, 9)) joined = &r;
        CHECK(joined && !sta.empty());
        CHECK(tlv_of(*joined, 0)[5] == 1);                                     /* a QoS station */
        CHECK(tlv_of(*joined, 9)[0] == 0xef && tlv_of(*joined, 9)[1] == 0x11); /* its capabilities */
        CHECK(tlv_of(*joined, 0x15)[2] == (8 | 16) && tlv_of(*joined, 0x15)[3] == 0x17);
        CHECK(tlv_of(*joined, 1)[2] == 0xff && tlv_of(*joined, 1)[3] == 0xff);
        const Bytes *bss = nullptr; /* the last full record; the power saving command follows it */
        for (const Bytes &r : card::g_bsses)
            if (tlv_of(r, 15, 4)) bss = &r;
        CHECK(bss && tlv_of(*bss, 15, 4)[0] == 1); /* QoS */
        g_ap.addba(0, 100);
    });
    CHECK(wait_for([] {
        std::atomic<size_t> n{0};
        on_worker([&] { n = g_ap.actions.size(); });
        return n == 1;
    }));
    on_worker([] {
        const Bytes &a = g_ap.actions[0];
        CHECK(a.size() == 33 && a[24] == 3 && a[25] == 1 && a[26] == 9 && !a[27] && !a[28]);
        CHECK((a[29] | a[30] << 8) == (2 | 16 << 6)); /* immediate, TID 0, 16 buffers, no A-MSDU */
        const uint8_t *ba = tlv_of(card::g_stations.back(), 6);
        CHECK(ba && ba[0] == 0 && ba[1] == 2 && ba[2] == 0 && ba[3] == 1); /* recipient of TID 0, on */
        CHECK((ba[4] | ba[5] << 8) == 100 && (ba[6] | ba[7] << 8) == 16);
        g_ap.addba(5, 0); /* another TID stays unaggregated */
        g_ap.qos(100, 0x0800, Bytes(30, 1));
        g_ap.qos(102, 0x0800, Bytes(30, 3));
        g_ap.qos(103, 0x0800, Bytes(30, 4));
    });
    CHECK(wait_for([] { return delivered() == 1; }));
    usleep(20000);
    CHECK(delivered() == 1); /* 101 is missing */
    on_worker([] {
        CHECK(g_ap.actions.size() == 2 && (g_ap.actions[1][27] | g_ap.actions[1][28] << 8) == 37);
        g_ap.qos(101, 0x0800, Bytes(30, 2)); /* sent again, with an older packet number than 102 and 103 */
    });
    CHECK(wait_for([] { return delivered() == 4; }));
    CHECK(numbers() == std::vector<unsigned>({1, 2, 3, 4}));
    on_worker([] {
        g_ap.qos(101, 0x0800, Bytes(30, 9)); /* a repetition */
        g_ap.qos(105, 0x0800, Bytes(30, 6)); /* 104 never comes */
    });
    usleep(20000);
    CHECK(delivered() == 4);
    CHECK(wait_for([] { return delivered() == 5; })); /* the hole is given up in time */
    CHECK(numbers().back() == 6);
    CHECK(!logged("ht rx:"));
    g_clock_skip_us += 10000000;
    CHECK(wait_for([] { return logged("ht rx:") == 1; }));
    CHECK(logged("addba accepted=1 declined=1 failed=0"));
    CHECK(logged("reordered=3 missed=1"));
    CHECK(logged("ht drops: replayed=1 sent_again=0 old=0 unprotected=0 bad=0 no_pn=0 amsdu=0"));
    CHECK(logged("ht fw ba: rx_add=0 rx_delete=0 tx_add=0 tx_window=0"));
    CHECK(logged("ht loop: rounds="));
    CHECK(!logged("longest_gap_ms=0 ")); /* the clock's jump is in it */
    CHECK(logged("ht types: event ring") && logged("ht mgmt: assoc=1 probe="));
    CHECK(logged("ht action: 3/0=2 "));
    CHECK(logged("ht bad: fcs=0 icv=0 mic=0 cipher=0 key=0"));
    CHECK(logged("ht rx rate: cck=") && logged("ht tx rate: status=") && logged("ht rx mcs:"));
    CHECK(logged("ht tx queue: done_ms") && logged("ht events:"));
    g_clock_skip_us += 10000000;
    usleep(50000);
    CHECK(logged("ht rx:") == 1); /* no traffic, no lines */
}

/* Enough data frames for a block-ack session of our own, then ten seconds. */
void send_and_report(StationEndpoint &station) {
    static std::vector<::IOSkywalkPacket> out;
    out.assign(20, ::IOSkywalkPacket{ethernet_from_us(station, 0x0800)});
    for (size_t i = 0; i < out.size(); ++i) {
        send_from_macos(station, out[i]);
        if (i != 16 && i + 1 != out.size()) continue;
        CHECK(wait_for([&] { return completed() == i + 1; }));
        usleep(20000); /* the worker decides about a session before the rest is sent */
    }
    g_clock_skip_us += 2000000; /* longer than the card is waited for */
    usleep(50000);
    g_clock_skip_us += 10000000;
    CHECK(wait_for([] { return logged("ht tx ba:") == 1; }));
}

/* malum_q8b_wifi_ht=1 leaves what is sent to the firmware. */
void case_ht_no_own_tx() {
    send_and_report(*join_on_the_air(1, true));
    CHECK(logged("ht tx ba: state=0 asked=0 accepted=0 refused=0 timeout=0"));
}

/* 2 asks for our own session. The fake card gives no transmit status, so the attempt ends there. */
void case_ht_own_tx() {
    send_and_report(*join_on_the_air(2, true));
    CHECK(logged("ht tx ba: state=0 asked=0 accepted=0 refused=0 timeout=1"));
}

/* Without malum_q8b_wifi_ht the station is the legacy one, whatever the access point offers. */
void case_ht_off() {
    StationEndpoint *station = join_on_the_air(false, true);
    CHECK(station->cached_rate_mbps == 54);
    on_worker([] {
        CHECK(!element_of(g_ap.assocs.back(), 45) && !element_of(g_ap.assocs.back(), 221));
        for (const Bytes &r : card::g_stations)
            CHECK(!tlv_of(r, 9));
        g_ap.addba(0, 0);
        g_ap.qos(2, 0x0800, Bytes(30, 1));
    });
    CHECK(wait_for([] { return delivered() == 1; })); /* nothing is held back */
    on_worker([] { CHECK(g_ap.actions.empty()); });
    CHECK(logged("link: band=5 GHz channel=36 ap_ht=1 ap_wmm=1 ht=0"));
    g_clock_skip_us += 10000000;
    usleep(50000);
    CHECK(!logged("ht rx:"));
}

/* An access point without 802.11n gets the legacy association. */
void case_ht_old_ap() {
    StationEndpoint *station = join_on_the_air(true, false);
    CHECK(station->cached_rate_mbps == 54);
    on_worker([] { CHECK(!element_of(g_ap.assocs.back(), 45)); });
    CHECK(logged("link: band=5 GHz channel=36 ap_ht=0 ap_wmm=0 ht=0"));
}
