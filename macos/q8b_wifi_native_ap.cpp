/* The station's worker lends its card to the access point (malum_q8b_wifi_ap=1 beside malum_q8b_wifi=2) and takes it
 * back. Each way the card starts from its reset, with the firmware loaded again: nothing of one use, its keys, rules
 * and records, is left for the other. Meanwhile macOS keeps its interface, and what it asks of it is refused. */
#include "kheap.hpp"
#include "q8b_wifi_hw.hpp"
#include "q8b_wifi_native_state.hpp"
#include "q8b_wifi_net.hpp"
#include "vma2_kpi.hpp"

namespace malum::q8b_wifi_native {

namespace {

namespace mt = malum::mt7925;
namespace hw = malum::q8b_wifi_hw;
namespace net = malum::q8b_wifi_net;

constexpr uint32_t kRetryMs = 5000;

bool restart_card(Native &n, const uint8_t address[6], mt::Country country) noexcept {
    if (hw::mastering()) hw::master_off(n.dev.io);
    /* the last user's handlers go before the first command */
    n.dev.stray = nullptr, n.dev.stray_context = nullptr, n.dev.spill = nullptr;
    mt::Io io = n.dev.io;
    return hw::bring_up(n.dev, io, n.cap, address, n.link.reorder != nullptr, country) &&
           hw::stage("channel list", mt::set_domain(n.dev, n.link.bands));
}

/* macOS's requests while it has no card. */
void refuse_requests(Native &n) noexcept {
    take_keys(n);
    take_leave(n);
    complete_dropped_scans(n);
    service_join(n);
    service_scan(n);
    service_tx(n);
}

void take_card_back(Native &n) noexcept {
    uint32_t waited = kRetryMs;
    while (!stop_requested(n)) {
        if (waited >= kRetryMs && net::asked() != net::Ask::kGone) {
            waited = 0;
            if (restart_card(n, n.link.own, mt::Country::kWorld)) break;
            klog("[Q8B-WIFI-NATIVE] the card did not come back; another try in %u s\n", kRetryMs / 1000u);
        }
        refuse_requests(n);
        kpi_IOSleep(10);
        waited += 10;
    }
    const uint32_t every = n.link.tx.status_every;
    n.link.tx = {};
    n.link.tx.status_every = every;
    n.polled_us = now_usec();
    n.lent = false;
}

} // namespace

void offer_card(Native &n) noexcept {
    int on = 0;
    if (!kpi_PE_parse_boot_argn("malum_q8b_wifi_ap", &on, sizeof(on)) || on != 1) return;
    auto *ap = kheap::array<mt::Ap>(1);
    if (!ap) return;
    ap->dev = &n.dev;
    ap->reorder = kheap::array<mt::Reorder>(mt::kApClients); /* without it: no 802.11n */
    mem_copy(ap->own, n.cap.mac,
             sizeof(ap->own)); /* the card's own address; macOS's interface has another one */
    if (net::offer(*ap, hw::country_argument())) n.ap = ap;
}

void lend_card(Native &n) noexcept {
    if (!n.ap || net::asked() != net::Ask::kStart) return;
    klog("[Q8B-WIFI-NATIVE] the card goes to the access point\n");
    end_connection(n);
    n.lent = true;
    (void)malum::wifi_native::native::publish_mac80211_availability(false);
    if (net::begin(restart_card(n, n.ap->own, hw::country_argument())))
        while (!stop_requested(n) && net::serve())
            refuse_requests(n);
    net::end();
    take_card_back(n);
    if (stop_requested(n)) return;
    klog("[Q8B-WIFI-NATIVE] the card is back\n");
    n.scanner_announced = false; /* the next scan tells airportd again */
    (void)malum::wifi_native::native::publish_mac80211_availability(true);
}

} // namespace malum::q8b_wifi_native
