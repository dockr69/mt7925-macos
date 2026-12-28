/* See q8b_wifi.hpp. Nothing here is proven on the board: it rests on what the probe levels 1 to 8 are there to
 * show. No network name, BSSID or full MAC address goes to the log. */
#include "q8b_wifi.hpp"

#include "bt_wlan_gate.hpp"
#include "kheap.hpp"
#include "mt7925_bt_usb.hpp"
#include "mt7925_radio.hpp"
#include "q8b_pcie.hpp"
#include "q8b_wifi_hw.hpp"
#include "q8b_wifi_net.hpp"
#include "vma2_kpi.hpp"

namespace malum::q8b_wifi {

namespace {

namespace mt = malum::mt7925;
namespace hw = malum::q8b_wifi_hw;
namespace wlan = malum::wlan;
namespace net = malum::q8b_wifi_net;

mt::Dev g_dev{};
mt::Capability g_cap{};
/* on the heap: the kext's static memory is small */
wlan::ScanTable *g_scan_table = nullptr;
mt::Link g_link{};
bool g_access_point = false;                 /* malum_q8b_wifi_ap=1 */
mt::Country g_country = mt::Country::kWorld; /* malum_q8b_wifi_country, for the access point */

uint32_t bands() noexcept {
    return 1u << wlan::kBand2g | (g_cap.has_5ghz ? 1u << wlan::kBand5g : 0u) |
           (g_cap.has_6ghz ? 1u << wlan::kBand6g : 0u);
}

/* Every band the card has, passively, then one line per network without anything that names it. */
void scan_all() noexcept {
    static const char *const kBandName[] = {"?", "2.4", "5", "6"};
    g_scan_table->count = g_scan_table->dropped = 0;
    for (uint8_t band = wlan::kBand2g; band <= wlan::kBand6g; ++band) {
        if (!(bands() & (1u << band))) continue;
        klog("[Q8B-WIFI] next: passive scan, %s GHz\n", kBandName[band]);
        mt::ScanStats st{};
        const mt::Err e = mt::scan(g_dev, band, *g_scan_table, st);
        klog("[Q8B-WIFI] scan %s GHz: %s; %u frames, %u beacons, %u by the firmware, strongest %d dBm, %u ms\n", kBandName[band],
             mt::err_name(e), st.frames, st.beacons, st.by_mcu, st.strongest, st.ms);
        for (uint32_t k = 0; k < mt::kKinds; ++k)
            if (st.kinds[k]) klog("[Q8B-WIFI] management frames of subtype %u: %u\n", k, st.kinds[k]);
        if (st.unreadable)
            klog("[Q8B-WIFI] %u buffers were no frame, the first began %08x %08x %08x %08x\n", st.unreadable,
                 st.first[0], st.first[1], st.first[2], st.first[3]);
    }
    if (!g_scan_table->count) hw::dump(g_dev);
    klog("[Q8B-WIFI] %u networks (%u more did not fit)\n", g_scan_table->count, g_scan_table->dropped);
    for (uint32_t i = 0; i < g_scan_table->count; ++i) {
        const wlan::ScanEntry &n = g_scan_table->entry[i];
        klog("[Q8B-WIFI] %u: %s GHz channel %u, %d dBm, %s\n", i + 1, kBandName[n.band < 4 ? n.band : 0], n.channel,
             n.signal, wlan::security_name(n.security));
        kpi_IOSleep(2);
    }
}

/* The MT7925 shares one chip between its PCIe WLAN and its USB Bluetooth, and a WLAN reset during the
 * Bluetooth firmware download breaks Bluetooth (bt_wlan_gate.hpp). */
void wait_for_bluetooth() noexcept {
    namespace gate = malum::bt_wlan_gate;
    const gate::Outcome o = gate::wait([] { return malum::bt_usb::gate_phase(); }, [] { return now_usec(); },
                                       [] { kpi_IOSleep(50u); });
    klog("[Q8B-WIFI] starting after %llu ms at the gate: %s\n",
         static_cast<unsigned long long>(o.waited_us / 1000u), gate::why(o.bt));
}

void run(void *) noexcept {
    wait_for_bluetooth();
    mt::Io io{};
    if (!(g_scan_table = kheap::array<wlan::ScanTable>(1))) return;
    if (!hw::open_card(io) || !hw::state_readable(io)) return;
    if (hw::bring_up(g_dev, io, g_cap, nullptr, false, g_country) &&
        hw::stage("channel list", mt::set_domain(g_dev, bands()))) {
        if (g_access_point) {
            /* on the heap: the kext's static memory is small */
            if (auto *ap = kheap::array<mt::Ap>(1)) {
                ap->dev = &g_dev;
                ap->reorder = kheap::array<mt::Reorder>(mt::kApClients); /* without it: no 802.11n */
                for (int i = 0; i < 6; ++i)
                    ap->own[i] = g_cap.mac[i];
                if (net::start(*ap)) {
                    net::run(); /* returns at restart or power off, with the card stopped */
                    return;
                }
            }
            hw::master_off(g_dev.io);
            klog("[Q8B-WIFI] driver stopped\n");
            return;
        }
        scan_all();
        g_link.dev = &g_dev;
        g_link.bands = bands();
        for (int i = 0; i < 6; ++i)
            g_link.own[i] = g_cap.mac[i];
        if (net::start(g_link, *g_scan_table)) {
            net::run(); /* returns at restart or power off, with the card stopped */
            return;
        }
    }
    if (g_dev.pool.va) {
        hw::dump(g_dev);
        hw::master_off(g_dev.io);
    }
    klog("[Q8B-WIFI] driver stopped\n");
}

} // namespace

void start_if_requested() noexcept {
    int on = 0;
    if (!kpi_PE_parse_boot_argn("malum_q8b_wifi", &on, sizeof(on)) || on != 1) return;
    int ap = 0;
    g_access_point = kpi_PE_parse_boot_argn("malum_q8b_wifi_ap", &ap, sizeof(ap)) && ap == 1;
    if (g_access_point) g_country = hw::country_argument();
    if (!malum::q8b_pcie::on_board()) {
        klog("[Q8B-WIFI] not an SC8280XP: driver skipped\n");
        return;
    }
    if (!kpi_IOCreateThread(run, nullptr)) klog("[Q8B-WIFI] no thread for the driver\n");
}

} // namespace malum::q8b_wifi
