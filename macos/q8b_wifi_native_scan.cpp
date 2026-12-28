/* Scanning for macOS (see q8b_wifi_native_state.hpp). The card scans passively, one band at a time, so a hidden
 * network is not found. Beacons are foreign input: every length comes from the received buffer. No network name or
 * address goes to the log. */
#include "q8b_wifi_native_state.hpp"

#include "vma2_kpi.hpp"
#include "wifi_native_scan_worker.hpp"

namespace malum::q8b_wifi_native {

namespace {

namespace mt = malum::mt7925;
using namespace malum::wifi_native::native;
using malum::wifi_native::ByteView;
using malum::wifi_native::same_bytes;
using malum::wifi_native::ScanBss;

struct Delivery {
    Native &n;
    ScanEvents &events;
    const WclScanRequest &request;
    uint8_t band;
    const uint8_t *channels;
    uint32_t channel_count;
    unsigned reported;
    bool connected; /* when the scan began */
};

bool wanted(const Delivery &d, const wlan::Bss &bss) noexcept {
    bool listed = false;
    for (uint32_t i = 0; !listed && i < d.channel_count; ++i)
        listed = d.channels[i] == bss.channel;
    if (!listed || bss.band != d.band) return false;
    constexpr uint8_t broadcast[] = {255, 255, 255, 255, 255, 255};
    if (!malum::wifi_native::matches_bssid(
            same_bytes(d.request.bssid, broadcast, 6) ? malum::wifi_native::kAnyBssid : d.request.bssid,
            bss.bssid))
        return false;
    if (!d.request.ssid_count) return true;
    for (unsigned i = 0; i < d.request.ssid_count; ++i) {
        ByteView ssid{};
        if (d.request.ssid_at(i, ssid) &&
            (!ssid.count || (ssid.count == bss.ssid_len && same_bytes(ssid.bytes, bss.ssid, ssid.count))))
            return true;
    }
    return false;
}

/* Every beacon of the access point in use counts against its silence, also the ones a scan reads. */
void note_beacon(Native &n, const wlan::Bss &bss) noexcept {
    if (n.link.state == mt::LinkState::kDown || !same_bytes(bss.bssid, n.link.bss.bssid, 6)) return;
    n.link.quiet_ms = 0;
    n.link.signal = bss.signal;
    ++n.link.heard;
}

void on_beacon(void *context, const wlan::Bss &bss, const uint8_t *ies, uint32_t size) noexcept {
    auto &d = *static_cast<Delivery *>(context);
    note_beacon(d.n, bss);
    if (!wanted(d, bss)) return;
    ScanBss out{};
    for (unsigned i = 0; i < 6; ++i)
        out.bssid[i] = bss.bssid[i];
    out.chanspec = primary_scan_chanspec(bss.channel, band_flag(bss.band));
    out.control_channel = bss.channel;
    out.rssi = bss.signal; /* noise and SNR stay 0: the card reports none */
    out.beacon_interval = bss.interval;
    out.capability = bss.capability;
    out.ssid = {bss.ssid, bss.ssid_len};
    out.information_elements = whole_elements(ies, size);
    ++d.reported;
    d.events.report(out);
}

/* What the scan reads but does not report belongs to the connection. */
void pass_to_link(void *context, const uint8_t *buf, uint32_t len) noexcept {
    mt::receive(static_cast<Delivery *>(context)->n.link, buf, len);
}

bool scan_stop(void *context) noexcept {
    auto &d = *static_cast<Delivery *>(context);
    Native &n = d.n;
    deliver_received(n);
    if (stop_requested(n)) return true;
    /* the link ended during the scan: the command that removed it may have taken the card's "scan done" */
    if (d.connected && n.link.state == mt::LinkState::kDown) return true;
    kpi_IOLockLock(n.station.lock);
    const bool stop = n.station.scan_abort_pending || !n.station.radio_up || n.station.join_pending ||
                      n.station.leave_pending;
    kpi_IOLockUnlock(n.station.lock);
    return stop;
}

/* The channels of `band` the request names, all of them if it names none. */
uint32_t requested_channels(const WclScanRequest &request, uint8_t band,
                            uint8_t (&out)[mt::kMaxBandChannels]) noexcept {
    mt::Channel all[mt::kMaxBandChannels];
    const uint32_t n = mt::band_channels(band, all);
    uint32_t count = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (band == wlan::kBand6g && all[i].number > wlan::kLast6gChannel) break;
        /* Without a list 6 GHz means its preferred scanning channels, 5, 21, 37 and so on: networks have to use one
         * of them, or be named by a neighbour on another band, which is not read here. */
        bool selected = !request.channel_count && (band != wlan::kBand6g || all[i].number % 16u == 5u);
        for (unsigned item = 0; !selected && item < request.channel_count; ++item) {
            WclChannel asked{};
            selected =
                request.channel_at(item, asked) && primary_scan_chanspec(asked.number, asked.flags) ==
                                                       primary_scan_chanspec(all[i].number, band_flag(band));
        }
        if (selected) out[count++] = all[i].number;
    }
    return count;
}

} // namespace

malum::wifi_native::ByteView whole_elements(const uint8_t *ies, uint32_t size) noexcept {
    uint32_t at = 0;
    while (size - at >= 2) {
        const uint32_t next = at + 2u + ies[at + 1];
        if (next > size || next > kWclBeaconIeMax) break;
        at = next;
    }
    return {ies, at};
}

uint16_t band_flag(uint8_t band) noexcept {
    return band == wlan::kBand2g   ? kChannel2Ghz
           : band == wlan::kBand5g ? kChannel5Ghz
           : band == wlan::kBand6g ? kChannel6Ghz
                                   : 0;
}

bool has_band(const Native &n, uint8_t band) noexcept {
    return n.link.bands & (1u << band);
}

void fill_channels(FirmwareScanChannels &channels, uint32_t bands) noexcept {
    channels.count = 0;
    channels.country[0] = channels.country[1] = '0'; /* the world domain the card is in */
    for (const uint8_t band : kBands) {
        if (!(bands & (1u << band))) continue;
        mt::Channel all[mt::kMaxBandChannels];
        const uint32_t n = mt::band_channels(band, all);
        for (uint32_t i = 0; i < n; ++i) {
            if (band == wlan::kBand6g && all[i].number > wlan::kLast6gChannel) break;
            uint16_t flags = static_cast<uint16_t>(band_flag(band) | kChannel20Mhz);
            if (all[i].flags & mt::kRadar) flags |= kChannelDfs;
            if (!(all[i].flags & mt::kNoTransmit)) flags |= kChannelActive;
            channels.entries[channels.count++] = {primary_scan_chanspec(all[i].number, band_flag(band)),
                                                  flags};
        }
    }
}

namespace {

/* A connected station scans in parts and serves its network in between: the card hears nothing of it while it is
 * on another channel, and a scan of all channels takes five seconds. */
constexpr uint32_t kPartChannels = 2, kIdlePartChannels = 8, kHomeUs = 250000, kBusyPackets = 20;
void back_home(Native &n) noexcept {
    n.polled_us = now_usec(); /* the time away is no silence of the access point */
    const uint64_t until = n.polled_us + kHomeUs;
    while (now_usec() < until && !stop_requested(n) && n.link.state != mt::LinkState::kDown) {
        serve_link(n);
        nap(n);
    }
}

} // namespace

void service_scan(Native &n) noexcept {
    auto &station = n.station;
    kpi_IOLockLock(station.lock);
    const bool pending = station.scan_pending;
    if (pending) {
        station.scan_running = true;
        station.scan_abort_pending = false;
        station.scan_pending = false;
    }
    kpi_IOLockUnlock(station.lock);
    if (!pending) return;

    /* scan_request is not written while scan_running is set */
    ScanEvents events(post_stock_scan_event, &station.wcl, station.scan_event);
    WclScanRequest request{};
    const bool readable =
        read_wcl_scan_request({station.scan_request, sizeof(station.scan_request)}, request);
    Delivery delivery{n, events, request, 0, nullptr, 0, 0, n.link.state != mt::LinkState::kDown};
    IOReturn status = kIOReturnSuccess;
    bool any = false;
    for (const uint8_t band : kBands) {
        if (n.lent || !readable || status != kIOReturnSuccess || scan_stop(&delivery)) break;
        if (!has_band(n, band)) continue;
        uint8_t channels[mt::kMaxBandChannels];
        const uint32_t count = requested_channels(request, band, channels);
        if (!count) continue;
        any = true;
        delivery.band = band;
        delivery.channels = channels;
        delivery.channel_count = count;
        mt::ScanHooks hooks{&delivery, on_beacon, pass_to_link, scan_stop, channels, count};
        n.table.count = n.table.dropped = 0;
        mt::ScanStats stats{};
        mt::Err e = mt::Err::kOk;
        for (uint32_t at = 0, part = 0; at < count && e == mt::Err::kOk && !scan_stop(&delivery);
             at += part) {
            const uint64_t moved = station.rx_packets + station.tx_packets;
            if (at && delivery.connected) back_home(n);
            /* nothing moved while at home: no need to go back so often */
            const bool busy = station.rx_packets + station.tx_packets - moved >= kBusyPackets;
            part = !delivery.connected ? count : busy || !at ? kPartChannels : kIdlePartChannels;
            if (part > count - at) part = count - at;
            hooks.channels = channels + at;
            hooks.channel_count = part;
            e = mt::scan(n.dev, band, n.table, stats, nullptr, &hooks);
        }
        if (e != mt::Err::kOk) status = kIOReturnError;
        klog("[Q8B-WIFI-NATIVE] scan of %u channels in band %u: %s, %u beacons, %u reported so far\n", count,
             band, mt::err_name(e), stats.beacons, delivery.reported);
    }
    kpi_IOLockLock(station.lock);
    const bool off = !station.radio_up || stop_requested(n) || n.lent;
    const bool aborted = station.scan_abort_pending || station.join_pending || station.leave_pending ||
                         (delivery.connected && n.link.state == mt::LinkState::kDown);
    kpi_IOLockUnlock(station.lock);
    if (off)
        status = kIOReturnOffline;
    else if (aborted)
        status = kIOReturnAborted;
    else if (!any)
        status = kIOReturnBadArgument; /* unreadable, or no channel of ours in it */
    events.complete(static_cast<uint32_t>(status));
    kpi_IOLockLock(station.lock);
    station.scan_running = false;
    station.scan_abort_pending = false;
    kpi_IOLockUnlock(station.lock);
}

void complete_dropped_scans(Native &n) noexcept {
    kpi_IOLockLock(n.station.lock);
    unsigned dropped = n.station.scans_dropped;
    n.station.scans_dropped = 0;
    const bool off = !n.station.radio_up;
    kpi_IOLockUnlock(n.station.lock);
    for (; dropped; --dropped) {
        ScanEvents events(post_stock_scan_event, &n.station.wcl, n.station.scan_event);
        events.complete(static_cast<uint32_t>(off ? kIOReturnOffline : kIOReturnAborted));
    }
}

} // namespace malum::q8b_wifi_native
