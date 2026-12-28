/* See q8b_wifi_native.hpp. This file brings the card up, registers the interface and runs the worker; scans are in
 * q8b_wifi_native_scan.cpp, the connection in q8b_wifi_native_join.cpp. The card is polled.
 * No network name, BSSID or full MAC address goes to the log. */
#include "q8b_wifi_native.hpp"

#include "bt_wlan_gate.hpp"
#include "kheap.hpp"
#include "mt7925_bt_usb.hpp"
#include "q8b_pcie.hpp"
#include "q8b_wifi_hw.hpp"
#include "q8b_wifi_native_state.hpp"
#include "usb_mac.hpp"
#include "vma2_kpi.hpp"
#include "wifi_native_wcl_kernel.hpp"

namespace malum::q8b_wifi_native {

bool stop_requested(const Native &n) noexcept {
    return __atomic_load_n(&n.stop, __ATOMIC_ACQUIRE);
}

namespace {

constexpr uint32_t kNapUs = 100, kTrafficUs = 5000; /* see nap() */

namespace mt = malum::mt7925;
namespace hw = malum::q8b_wifi_hw;
using malum::wifi_native::native::start_mac80211_service;
using malum::wifi_native::native::StationEndpoint;

void release(void *o) noexcept {
    if (o) kpi_OSObject_release(static_cast<const malum::OSObject *>(o));
}

/* A stable locally administered unicast address from the board serial (the NVMe controller's, as for
 * USB and Ethernet). The "/wifi" tag keeps it apart from theirs, also when there is no serial. */
void station_mac(uint8_t out[6]) noexcept {
    malum::OSDictionary *match = kpi_IOService_serviceMatching("MalumQ8BNVMeController", nullptr);
    malum::IOService *nvme = match ? kpi_IOService_copyMatchingService(match) : nullptr;
    release(match);
    const malum::OSObject *property = nvme ? kpi_IORegistryEntry_getProperty(nvme, "Serial Number") : nullptr;
    const char *serial = property ? kpi_OSString_getCStringNoCopy(property) : nullptr;
    constexpr uint8_t tag[] = {'/', 'w', 'i', 'f', 'i'};
    uint8_t seed[64 + sizeof(tag)];
    size_t length = 0u;
    while (serial && length < 64u && serial[length] != '\0') {
        seed[length] = static_cast<uint8_t>(serial[length]);
        ++length;
    }
    for (uint8_t c : tag)
        seed[length++] = c;
    release(nvme);
    malum::usb_mac::derive(seed, length, out);
}

/* The MT7925 shares one chip between its PCIe WLAN and its USB Bluetooth, and a WLAN reset during the
 * Bluetooth firmware download breaks Bluetooth (bt_wlan_gate.hpp). */
void wait_for_bluetooth() noexcept {
    namespace gate = malum::bt_wlan_gate;
    const gate::Outcome o = gate::wait([] { return malum::bt_usb::gate_phase(); }, [] { return now_usec(); },
                                       [] { kpi_IOSleep(50u); });
    klog("[Q8B-WIFI-NATIVE] starting after %llu ms at the gate: %s\n",
         static_cast<unsigned long long>(o.waited_us / 1000u), gate::why(o.bt));
}

/* The card up to the point where it scans, with the interface's address as macOS will know it. */
bool open_radio(Native &n, bool ht) noexcept {
    mt::Io io{};
    if (!hw::open_card(io) || !hw::state_readable(io) ||
        !hw::bring_up(n.dev, io, n.cap, n.station.address, ht))
        return false;
    n.link.bands = 1u << wlan::kBand2g | (n.cap.has_5ghz ? 1u << wlan::kBand5g : 0u) |
                   (n.six && n.cap.has_6ghz ? 1u << wlan::kBand6g : 0u);
    return hw::stage("channel list", mt::set_domain(n.dev, n.link.bands));
}

void close_card(Native &n) noexcept {
    if (hw::mastering()) hw::master_off(n.dev.io);
}

/* airportd starts an interface it saw appear as "driver unavailable" and then joins nothing by itself until the
 * availability event says otherwise. The one at registration is posted before anything listens, so it is posted
 * again when macOS switches the radio on and at its first scan. airportd ignores a repetition. */
void announce_availability(Native &n) noexcept {
    kpi_IOLockLock(n.station.lock);
    bool announce = n.station.announce_pending && n.station.radio_up;
    n.station.announce_pending = false;
    kpi_IOLockUnlock(n.station.lock);
    if (announce) (void)malum::wifi_native::native::publish_mac80211_availability(true);
}

void step(Native &n) noexcept {
    lend_card(n);
    if (stop_requested(n)) return;
    announce_availability(n);
    take_keys(n);
    take_leave(n);
    take_address(n);
    kpi_IOLockLock(n.station.lock);
    n.station.country_pending = false; /* the card stays in the world domain */
    kpi_IOLockUnlock(n.station.lock);
    complete_dropped_scans(n);
    service_join(n);
    serve_link(n);
    if (n.phase != Phase::kHandshake) {
        kpi_IOLockLock(n.station.lock);
        const bool scanning = n.station.scan_pending;
        kpi_IOLockUnlock(n.station.lock);
        if (scanning && !n.scanner_announced) {
            n.scanner_announced = true;
            (void)malum::wifi_native::native::publish_mac80211_availability(true);
            /* Nothing else makes WCL load the channel table, and without it every 6 GHz scan is refused. */
            if (has_band(n, wlan::kBand6g))
                post_stock_scan_event(&n.station.wcl, malum::wifi_native::native::kWclCountryChanged,
                                      {reinterpret_cast<const uint8_t *>(n.station.channels.country),
                                       sizeof(n.station.channels.country)});
        }
        service_scan(n);
        if (scanning) {
            ++n.scans;
            n.polled_us = now_usec(); /* a scan's time is no silence of the access point */
        }
    }
    service_report(n);
}

void worker(void *context) noexcept {
    auto &n = *static_cast<Native *>(context);
    auto *station = &n.station;
    station_mac(station->address); /* the registry reads station.address when it starts the station */
    for (unsigned i = 0; i < 6u; ++i)
        station->radio_address[i] = n.link.own[i] = station->address[i];
    wait_for_bluetooth();
    /* malum_q8b_wifi_ht=1: 802.11n with block acks, and larger rings if the loader has room; 2: also ask for a
     * block-ack session of our own; 3: and use wider channels and 802.11ac; 4: and 802.11ax; 5: and 802.11be */
    int ht = 0;
    const bool want_ht = kpi_PE_parse_boot_argn("malum_q8b_wifi_ht", &ht, sizeof(ht)) && ht >= 1 && ht <= 5;
    n.link.own_tx_ba = want_ht && ht >= 2;
    n.link.wide = want_ht && ht >= 3;
    n.link.use_he = want_ht && ht >= 4;
    n.link.use_eht = want_ht && ht == 5;
    int wpa3 = 0, six = 0;
    station->wpa3 = kpi_PE_parse_boot_argn("malum_wifi_wpa3", &wpa3, sizeof(wpa3)) && wpa3 == 1;
    /* malum_q8b_wifi_6g=1: also 6 GHz, which has only 802.11ax and WPA3 */
    n.six = station->wpa3 && n.link.use_he &&
            kpi_PE_parse_boot_argn("malum_q8b_wifi_6g", &six, sizeof(six)) && six == 1;
    bool up = !stop_requested(n) && open_radio(n, want_ht);
    if (!up) {
        klog("[Q8B-WIFI-NATIVE] the card did not come up; nothing is published\n");
    } else {
        n.link.dev = &n.dev;
        wire_link(n);
        if (want_ht) {
            n.link.reorder = kheap::array<mt7925::Reorder>(1);                 /* no memory: legacy */
            if (n.link.reorder) n.link.diag = kheap::array<mt7925::RxDiag>(1); /* no memory: no counts */
            if (n.link.diag) n.link.tx.status_every = 64; /* what rate the card sends with */
        }
        fill_channels(station->channels, n.link.bands);
        station->modes = {n.link.use_he && n.cap.he, n.link.use_eht && n.cap.eht, has_band(n, wlan::kBand6g)};
        /* The station is still owned exclusively here: set the radio "on" before registering, so the menu
         * never sees a window in which the interface exists but reports the radio off. */
        station->radio_up = true;
        station->power_target = true;
        klog("[Q8B-WIFI-NATIVE] registering the Wi-Fi interface (scan, WPA2-PSK%s)\n",
             station->wpa3 ? ", WPA3-SAE" : "");
        up = start_mac80211_service(*station);
        if (!up) klog("[Q8B-WIFI-NATIVE] registration failed; nothing is published\n");
    }
    if (up) {
        offer_card(n);
        if (make_current_thread_realtime(2000, 1000)) /* or the naps are coalesced to milliseconds */
            klog("[Q8B-WIFI-NATIVE] the worker keeps its normal priority\n");
        n.polled_us = now_usec();
        while (!stop_requested(n)) {
            const uint64_t from = now_usec();
            const uint64_t moved = station->rx_packets + station->tx_packets;
            step(n);
            const uint64_t now = now_usec();
            n.busy_us += static_cast<uint32_t>(now - from);
            if (station->rx_packets + station->tx_packets != moved) n.traffic_us = now;
            if (n.phase == Phase::kConnected && now - n.traffic_us < kTrafficUs)
                nap(n);
            else
                kpi_IOSleep(n.phase == Phase::kIdle ? 10 : 1);
        }
        if (n.phase != Phase::kIdle) drop_connection(n);
    } else {
        kpi_IOLockFree(station->lock);
        station->lock = nullptr;
    }
    close_card(n);
    __atomic_store_n(&n.stopped, true, __ATOMIC_RELEASE);
    kpi_IOExitThread();
}

Native *g_native = nullptr;

} // namespace

void serve_link(Native &n) noexcept {
    const uint64_t now = now_usec();
    const uint32_t elapsed = static_cast<uint32_t>((now - n.polled_us) / 1000u);
    n.polled_us += uint64_t{elapsed} * 1000u;
    ++n.rounds;
    if (elapsed > n.longest_gap_ms) n.longest_gap_ms = elapsed;
    (void)mt::poll(n.link, elapsed);
    deliver_received(n);
    service_eapol(n);
    service_link(n);
    service_tx(n);
}

/* With traffic the rings are too small for a millisecond: 32 frames are 0.7 ms at 573 Mbit/s. */
void nap(Native &n) noexcept {
    uint64_t now = 0, delta = 0;
    kpi_IOLockLock(n.station.lock);
    kpi_clock_get_uptime(&now);
    kpi_nanoseconds_to_absolutetime(uint64_t{kNapUs} * 1000u, &delta);
    (void)kpi_IOLockSleepDeadline(n.station.lock, &n.traffic_us, now + delta, kThreadUnint);
    kpi_IOLockUnlock(n.station.lock);
}

void start_if_requested() noexcept {
    int on = 0;
    if (!kpi_PE_parse_boot_argn("malum_q8b_wifi", &on, sizeof(on)) || on != 2) return;
    if (!malum::q8b_pcie::on_board()) {
        klog("[Q8B-WIFI-NATIVE] not an SC8280XP: skipped\n");
        return;
    }
    if (g_native) return; /* one station per boot */
    auto *native = malum::kheap::array<Native>(1);
    if (!native) {
        klog("[Q8B-WIFI-NATIVE] no memory for the station\n");
        return;
    }
    auto *station = &native->station;
    station->lock = kpi_IOLockAlloc();
    if (!station->lock) {
        klog("[Q8B-WIFI-NATIVE] no lock for the station\n");
        return;
    }
    station->radio = nullptr; /* no ControlLink in this step */
    station->dat1 = nullptr;  /* no SDIO interrupt; the worker polls */
    if (!kpi_IOCreateThread(worker, native)) {
        klog("[Q8B-WIFI-NATIVE] no thread for the worker\n");
        kpi_IOLockFree(station->lock);
        station->lock = nullptr;
        return;
    }
    g_native = native; /* published only once every step above succeeded */
}

void quiesce() noexcept {
    Native *n = g_native;
    if (!n) return;
    __atomic_store_n(&n->stop, true, __ATOMIC_RELEASE);
    for (unsigned ms = 0; ms < 3000u && !__atomic_load_n(&n->stopped, __ATOMIC_ACQUIRE); ms += 10u)
        kpi_IOSleep(10);
    /* The worker stops the card itself; if it cannot, the DMA still has to end before the reset. */
    if (!__atomic_load_n(&n->stopped, __ATOMIC_ACQUIRE)) close_card(*n);
}

} // namespace malum::q8b_wifi_native
