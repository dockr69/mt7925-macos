/* The 802.11n report of the worker (malum_q8b_wifi_ht=1): what arrives, how it was sent, what the card did with
 * ours. Counts, rates and reasons only: no network name, address or key. */
#include "q8b_wifi_native_state.hpp"

#include "vma2_kpi.hpp"

namespace malum::q8b_wifi_native {

namespace {

namespace mt = malum::mt7925;

constexpr uint64_t kStatsUs = 10000000u;

/* How frames were sent: `way` is "rx" for the access point's, "tx" for those of ours we asked about. */
void report_rates(const char *way, const mt::RateCount &r) noexcept {
    klog("[Q8B-WIFI-NATIVE] ht %s rate: cck=%u ofdm=%u ht=%u vht=%u he=%u eht=%u other=%u, nss2=%u bw40=%u "
         "bw80=%u "
         "sgi=%u\n",
         way, r.mode[mt::kRateCck], r.mode[mt::kRateOfdm], r.mode[mt::kRateHt], r.mode[mt::kRateVht],
         r.mode[mt::kRateHe], r.mode[mt::kRateEht], r.mode[mt::kRateOtherMode], r.nss2, r.bw40, r.bw80,
         r.sgi);
    const uint32_t *const m = r.mcs, *const o = r.ofdm;
    klog("[Q8B-WIFI-NATIVE] ht %s mcs: 0..7 %u %u %u %u %u %u %u %u, 8..15 %u %u %u %u %u %u %u %u\n", way,
         m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], m[11], m[12], m[13], m[14],
         m[15]);
    klog("[Q8B-WIFI-NATIVE] ht %s ofdm: 6=%u 9=%u 12=%u 18=%u 24=%u 36=%u 48=%u 54=%u\n", way, o[0], o[1],
         o[2], o[3], o[4], o[5], o[6], o[7]);
}

/* What arrived, by kind, and why frames went no further: to tell what the access point sends (RxDiag). */
void report_kinds(const mt::RxDiag &d) noexcept {
    const auto &e = d.types[0], &r = d.types[1];
    klog("[Q8B-WIFI-NATIVE] ht types: event ring frame=%u tx=%u event=%u other=%u, data ring frame=%u tx=%u "
         "event=%u other=%u\n",
         e[mt::kDiagFrame], e[mt::kDiagTxNotice], e[mt::kDiagEvent], e[mt::kDiagOtherType], r[mt::kDiagFrame],
         r[mt::kDiagTxNotice], r[mt::kDiagEvent], r[mt::kDiagOtherType]);
    klog("[Q8B-WIFI-NATIVE] ht mgmt: assoc=%u probe=%u beacon=%u auth=%u deauth=%u disassoc=%u action=%u, "
         "protected=%u htc=%u bar=%u control=%u\n",
         d.mgmt[1], d.mgmt[5], d.mgmt[8], d.mgmt[11], d.mgmt[12], d.mgmt[10], d.mgmt[13], d.hidden, d.htc,
         d.bar, d.control);
    const auto *a = d.action;
    klog("[Q8B-WIFI-NATIVE] ht action: %u/%u=%u %u/%u=%u %u/%u=%u %u/%u=%u more=%u\n", a[0].category,
         a[0].code, a[0].count, a[1].category, a[1].code, a[1].count, a[2].category, a[2].code, a[2].count,
         a[3].category, a[3].code, a[3].count, d.action_more);
    klog("[Q8B-WIFI-NATIVE] ht bad: fcs=%u icv=%u mic=%u cipher=%u key=%u last_fc=0x%04x last_sec=%u, "
         "unparsed=%u length=%u station=%u convert=%u, repeated=%u\n",
         d.bad_fcs, d.bad_icv, d.bad_mic, d.bad_cipher, d.bad_key, d.bad_fc, d.bad_sec, d.unparsed, d.length,
         d.station, d.convert, d.duplicates);
    const auto *v = d.event;
    klog("[Q8B-WIFI-NATIVE] ht events: %02x=%u %02x=%u %02x=%u %02x=%u %02x=%u %02x=%u more=%u\n", v[0].eid,
         v[0].count, v[1].eid, v[1].count, v[2].eid, v[2].count, v[3].eid, v[3].count, v[4].eid, v[4].count,
         v[5].eid, v[5].count, d.event_more);
    report_rates("rx", d.rx_rate);
    klog("[Q8B-WIFI-NATIVE] ht tx rate: status=%u failed=%u tries=%u dbm=%u unmatched=%u\n", d.tx_status,
         d.tx_failed, d.tx_tries, d.tx_dbm, d.tx_unmatched);
    report_rates("tx", d.tx_rate);
    if (d.tx_unmatched)
        klog("[Q8B-WIFI-NATIVE] ht tx raw: %08x %08x %08x %08x %08x %08x %08x %08x\n", d.raw[0], d.raw[1],
             d.raw[2], d.raw[3], d.raw[4], d.raw[5], d.raw[6], d.raw[7]);
}

} // namespace

void report_failed_handshake(const Native &n) noexcept {
    if (n.link.diag) report_kinds(*n.link.diag);
}

void restart_stats(Native &n) noexcept {
    n.stats_us = now_usec();
    n.stats_rx = n.station.rx_packets;
    n.stats_tx = n.station.tx_packets;
    n.rounds = n.longest_gap_ms = n.scans = n.most_waiting = n.busy_us = 0;
    n.link.burst = 0;
}

/* Counts since the driver started, except the loop's, which are those of the period. */
void report_reception(Native &n) noexcept {
    if (!n.link.reorder || n.phase != Phase::kConnected || now_usec() - n.stats_us < kStatsUs) return;
    const bool traffic = n.station.rx_packets != n.stats_rx || n.station.tx_packets != n.stats_tx;
    if (traffic) {
        const mt::Link &l = n.link;
        const mt::Reorder &r = *l.reorder;
        klog("[Q8B-WIFI-NATIVE] ht rx: addba accepted=%u declined=%u failed=%u, sn=%u no_sn=%u, reordered=%u "
             "missed=%u\n",
             l.addba_taken, l.addba_declined, l.addba_failed, l.numbered, l.unnumbered, r.reordered,
             r.missed);
        klog("[Q8B-WIFI-NATIVE] ht drops: replayed=%u sent_again=%u old=%u unprotected=%u bad=%u no_pn=%u "
             "amsdu=%u\n",
             l.replayed, l.repeats, r.stale, l.unprotected, l.bad, l.no_pn, l.amsdu);
        klog("[Q8B-WIFI-NATIVE] ht fw ba: rx_add=%u rx_delete=%u tx_add=%u tx_window=%u\n", l.fw_rx_add,
             l.fw_rx_delete, l.fw_tx_add, l.fw_tx_window);
        klog("[Q8B-WIFI-NATIVE] ht loop: rounds=%u longest_gap_ms=%u most_per_round=%u ring_full=%u "
             "scans=%u busy_ms=%u of %u spilled=%u woken=%u\n",
             n.rounds, n.longest_gap_ms, l.burst, l.ring_full, n.scans, n.busy_us / 1000u,
             static_cast<uint32_t>((now_usec() - n.stats_us) / 1000u), l.spilled, l.woken);
        const uint32_t *const t = l.tx.done_ms;
        klog("[Q8B-WIFI-NATIVE] ht tx queue: done_ms 0=%u 1-2=%u 3-9=%u 10-99=%u 100+=%u, sent=%u full=%u "
             "reclaimed=%u most_in_card=%u most_waiting=%u\n",
             t[0], t[1], t[2], t[3], t[4], l.tx.sent, l.tx.full, l.tx.reclaimed, l.tx.most_busy,
             n.most_waiting);
        const auto &a = l.tx_ba;
        klog("[Q8B-WIFI-NATIVE] ht tx ba: state=%u asked=%u accepted=%u refused=%u timeout=%u ignored=%u "
             "stopped=%u window=%u ssn=%u tokens=%u\n",
             static_cast<unsigned>(a.state), a.asked, a.taken, a.refused, a.timeouts, a.ignored, a.stopped,
             a.window, a.ssn, n.dev.tx_frames);
        if (l.diag) report_kinds(*l.diag);
    }
    restart_stats(n);
}

} // namespace malum::q8b_wifi_native
