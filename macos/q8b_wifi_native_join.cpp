/* Joining, the handshake and the data path for macOS (see q8b_wifi_native_state.hpp). The contract with macOS is the
 * Pi 5 worker's (wifi_native_boot.cpp): macOS hands over the PMK with the join, the kext runs the WPA2 handshake
 * (wifi_native_wpa2.cpp) and tells macOS "associated", then "connected" only once both keys are in the card.
 * No network name, BSSID, key or full MAC address goes to the log. */
#include "q8b_wifi_native_state.hpp"

#include "vma2_kpi.hpp"
#include "wifi_io80211_26b131.hpp"
#include "wifi_link_report.hpp"
#include "wifi_native_skywalk.hpp"
#include "wifi_native_wcl_join.hpp"

namespace malum::q8b_wifi_native {

namespace {

namespace mt = malum::mt7925;
using namespace malum::wifi_native::native;
using malum::wifi_native::ByteView;
using malum::wifi_native::erase_secret;
using malum::wifi_native::LinkChange;
using malum::wifi_native::load_le16;
using malum::wifi_native::mac_tag;
using malum::wifi_native::same_bytes;
using malum::wifi_native::ScanBss;

constexpr uint64_t kHandshakeUs = 8000000u, kReportUs = 5000000u;
constexpr uint16_t kReasonUnspecified = 1, kReasonHandshakeTimeout = 15; /* IEEE 802.11 reason codes */
/* the most the association allows */
uint32_t top_mbps(const mt7925::Link &l) noexcept {
    return l.ht ? wlan::link_mbps(l.bss.width, l.bss.vht, l.bss.he, l.bss.eht) : 54u;
}
constexpr unsigned kTxPerPass = 32;

/* ---- what macOS is told ---- */

void post(Native &n, uint32_t type, const uint8_t *bytes, size_t count) noexcept {
    post_stock_scan_event(&n.station.wcl, type, {bytes, count});
}

void post_link_status(Native &n, const uint8_t *bssid, bool up, uint32_t reason) noexcept {
    uint8_t link[kLinkStatusIndBytes];
    write_link_status_ind(link, bssid, up, reason);
    post(n, kMessageLinkStatusInd, link, sizeof(link));
}

void post_connect_complete(Native &n, const uint8_t *bssid, uint16_t status, uint16_t reason) noexcept {
    uint8_t connect[kConnectCompleteBytes];
    write_connect_complete_event(connect, status, reason, bssid);
    post(n, kMessageConnectComplete, connect, sizeof(connect));
}

void post_association(Native &n, const uint8_t *bssid, uint16_t status, uint16_t reason) noexcept {
    uint8_t assoc[kAssocEventBytes];
    write_assoc_event(assoc, status, reason, true, bssid);
    post(n, kMessageAssocComplete, assoc, sizeof(assoc));
    uint8_t set_ssid[kSetSsidEventBytes];
    write_set_ssid_event(set_ssid, status, reason, bssid);
    post(n, kMessageSetSsidComplete, set_ssid, sizeof(set_ssid));
}

/* A join that never associated: the three events that end it. */
void post_join_failure(Native &n, const uint8_t *bssid) noexcept {
    post_association(n, bssid, 1, kReasonUnspecified);
    post_connect_complete(n, bssid, 1, kReasonUnspecified);
}

void post_deauth(Native &n, uint16_t reason, const uint8_t *bssid) noexcept {
    uint8_t deauth[kDeauthDisassocBytes];
    write_deauth_disassoc_event(deauth, reason, bssid, true);
    post(n, kMessageDeauthDisassoc, deauth, sizeof(deauth));
    post_link_status(n, bssid, false, reason);
}

/* ---- frames ---- */

void on_eapol(void *context, const uint8_t *frame, uint32_t len) noexcept {
    Native &n = *static_cast<Native *>(context);
    if (!n.wpa2.armed()) return;
    Wpa2Supplicant::Result result{};
    n.wpa2.process_eapol({frame, len}, aes128_decrypt_block, result);
    using Action = Wpa2Supplicant::Action;
    if (result.action == Action::SendM2 || result.action == Action::InstallPtkGtkAndSendM4 ||
        result.action == Action::InstallGtkAndSendG2)
        /* sent by the worker after this pass: the card's buffer is still being read */
        (void)stage_pending_eapol(n.eapol, result);
    else
        klog("[Q8B-WIFI-NATIVE] EAPOL frame of %u bytes not answered%s\n", len,
             result.action == Action::MicMismatch ? ": wrong MIC" : "");
    erase_secret(&result, sizeof(result));
}

void on_data(void *context, const uint8_t *frame, uint32_t len) noexcept {
    Native &n = *static_cast<Native *>(context);
    if (!n.station.pool || !n.station.rx) return;
    auto *packet = fill_skywalk_packet(*n.station.pool, {frame, len});
    if (!packet) return; /* no buffer: the frame is dropped, as on a full queue */
    n.rx_group[n.rx_grouped++] = packet;
    if (n.rx_grouped == kRxGroup) deliver_received(n);
}

/* What service_pending_eapol (wifi_native_wpa2.hpp) asks of a link. */
struct CardLink {
    enum class Tx : uint8_t { Sent, Blocked, Failed };
    mt::Link &link;
    Tx send_data(ByteView frame) noexcept {
        const mt::Err e = mt::send(link, frame.bytes, static_cast<uint32_t>(frame.count));
        return e == mt::Err::kOk ? Tx::Sent : e == mt::Err::kNoBuffer ? Tx::Blocked : Tx::Failed;
    }
    bool set_ccmp_key(bool pairwise, unsigned index, const uint8_t *key, const uint8_t *rsc) noexcept {
        /* the key for broadcast management frames: they are not believed in either case (mt7925_link.cpp) */
        if (!pairwise && index >= 4) return link.proof != wlan::Proof::kPsk;
        return mt::install_key(link, pairwise, static_cast<uint8_t>(index), key, rsc) == mt::Err::kOk;
    }
    bool authorize() noexcept { return link.state == mt::LinkState::kUp || mt::authorize(link); }
};

PacketTransmission send_from_macos(void *context, ByteView frame) noexcept {
    Native &n = *static_cast<Native *>(context);
    const bool eapol = frame.count >= 14 && frame.bytes[12] == 0x88 && frame.bytes[13] == 0x8e;
    const mt::LinkState state = n.link.state;
    if (state != mt::LinkState::kUp && !(eapol && state == mt::LinkState::kAssociated))
        return PacketTransmission::Dropped;
    const mt::Err e = mt::send(n.link, frame.bytes, static_cast<uint32_t>(frame.count));
    if (e == mt::Err::kNoBuffer) return PacketTransmission::Retry;
    return e == mt::Err::kOk ? PacketTransmission::Sent : PacketTransmission::Dropped;
}

/* ---- the join ---- */

/* The station's record of the connection, gone. Called with the lock held. */
void forget_access_point(StationEndpoint &station) noexcept {
    station.associated = false;
    station.connected = false;
    station.connect_complete_sent = false;
    station.cached_rssi = 0;
    station.cached_rate_mbps = 0;
    station.active_beacon_len = 0;
    station.active_rsn_len = 0;
    mem_zero(&station.active_bss, sizeof(station.active_bss));
}

void forget_pmk(StationEndpoint &station) noexcept {
    kpi_IOLockLock(station.lock);
    erase_secret(station.cached_pmk, sizeof(station.cached_pmk));
    station.cached_pmk_len = 0;
    kpi_IOLockUnlock(station.lock);
}

enum class Interrupt : uint8_t { kNone, kReplaced, kCancelled };

/* Whether macOS has moved on while the worker was busy with a join. */
Interrupt interrupted(Native &n) noexcept {
    if (stop_requested(n)) return Interrupt::kCancelled;
    kpi_IOLockLock(n.station.lock);
    const Interrupt i = n.station.join_pending ? Interrupt::kReplaced
                        : n.station.join_abort_pending || n.station.leave_pending || !n.station.radio_up
                            ? Interrupt::kCancelled
                            : Interrupt::kNone;
    kpi_IOLockUnlock(n.station.lock);
    return i;
}

struct Search {
    Native &n;
    const WclJoinRequest &request;
    bool password; /* we have one: SAE is possible, and WPA2 through the key made of it */
    bool sae;      /* the best so far is joined with SAE */
    uint32_t rank; /* of the best so far; UINT32_MAX: none */
};

void on_candidate(void *context, const wlan::Bss &bss, const uint8_t *ies, uint32_t size) noexcept {
    auto &s = *static_cast<Search *>(context);
    const ByteView ssid = s.request.ssid;
    if (bss.ssid_len != ssid.count || !same_bytes(bss.ssid, ssid.bytes, ssid.count) || !band_flag(bss.band))
        return;
    const bool sae = s.password && wlan::joinable_sae(bss);
    /* A request for WPA3 is never answered with WPA2, and where both are allowed SAE wins. */
    if (!sae && (s.request.authentication != PersonalAuthentication::Wpa2Psk || !wlan::joinable(bss))) return;
    if (s.rank != UINT32_MAX && s.sae && !sae) return;
    ScanBss seen{};
    for (unsigned i = 0; i < 6; ++i)
        seen.bssid[i] = bss.bssid[i];
    seen.chanspec = primary_scan_chanspec(bss.channel, band_flag(bss.band));
    const uint32_t rank = s.request.candidate_rank(seen);
    if (rank == UINT32_MAX) return;
    if (sae == s.sae && (rank > s.rank || (rank == s.rank && bss.signal <= s.n.found.signal))) return;
    seen.control_channel = bss.channel;
    seen.rssi = bss.signal;
    seen.beacon_interval = bss.interval;
    seen.capability = bss.capability;
    seen.ssid = {bss.ssid, bss.ssid_len};
    seen.information_elements = whole_elements(ies, size);
    const size_t bytes = write_wcl_beacon(seen, s.n.found_beacon, sizeof(s.n.found_beacon));
    if (!bytes) return;
    s.n.found_beacon_len = bytes;
    s.n.found = bss;
    s.rank = rank;
    s.sae = sae;
}

bool search_stop(void *context) noexcept {
    return interrupted(static_cast<Search *>(context)->n) != Interrupt::kNone;
}

void pass_to_link(void *context, const uint8_t *buf, uint32_t len) noexcept {
    mt::receive(static_cast<Search *>(context)->n.link, buf, len);
}

/* The access point macOS named: first on the candidates' channels, then on all of them. */
bool find_access_point(Native &n, const WclJoinRequest &request, bool password, bool &sae) noexcept {
    Search search{n, request, password, false, UINT32_MAX};
    for (unsigned pass = 0; pass < 2 && search.rank == UINT32_MAX; ++pass) {
        for (const uint8_t band : kBands) {
            if (!has_band(n, band)) continue;
            if (search_stop(&search)) return false;
            uint8_t channels[16]; /* at most 10 candidates */
            uint32_t count = 0;
            for (unsigned i = 0; pass == 0 && i < request.candidate_count && count < sizeof(channels); ++i) {
                WclJoinCandidate candidate{};
                if (!request.candidate_at(i, candidate)) continue;
                const unsigned primary = wcl_primary_channel(candidate.chanspec);
                if (primary && chanspec_band(candidate.chanspec) == band_flag(band))
                    channels[count++] = static_cast<uint8_t>(primary);
            }
            if (pass == 0 && !count) continue;
            const mt::ScanHooks hooks{
                &search, on_candidate, pass_to_link, search_stop, pass ? nullptr : channels, count};
            n.table.count = n.table.dropped = 0;
            mt::ScanStats stats{};
            const mt::Err e = mt::scan(n.dev, band, n.table, stats, nullptr, &hooks);
            if (e != mt::Err::kOk) klog("[Q8B-WIFI-NATIVE] scan for a join: %s\n", mt::err_name(e));
        }
    }
    sae = search.sae;
    return search.rank != UINT32_MAX;
}

/* What macOS may ask about the access point in use. */
void remember_access_point(Native &n, ByteView rsn) noexcept {
    auto &station = n.station;
    const int16_t rssi = n.link.signal ? n.link.signal : n.found.signal;
    kpi_IOLockLock(station.lock);
    forget_access_point(station);
    for (unsigned i = 0; i < 6; ++i)
        station.active_bss.bssid[i] = n.found.bssid[i];
    station.active_bss.chanspec = load_le16(n.found_beacon + 4);
    station.active_bss.channel = n.found.channel;
    station.active_bss.rssi = rssi;
    mem_copy(station.active_beacon, n.found_beacon, n.found_beacon_len);
    station.active_beacon_len = n.found_beacon_len;
    static_assert(sizeof(station.active_rsn) >= wlan::kOwnRsnMax);
    mem_copy(station.active_rsn, rsn.bytes, rsn.count);
    station.active_rsn_len = rsn.count;
    station.cached_rssi = rssi;
    station.cached_noise = 0;
    station.cached_rate_mbps = top_mbps(n.link);
    station.associated = true;
    kpi_IOLockUnlock(station.lock);
}

struct Join {
    uint8_t request[kWclAssociateBytes];
    uint8_t key[64];
    uint32_t key_len;
    bool usable_pmk, password; /* what `key` is: WPA2's PMK, or a password for SAE */
};

/* WPA2's key from a password: PBKDF2-HMAC-SHA1 over the network's name, 4096 rounds (802.11 annex J.4). */
void password_to_pmk(ByteView password, ByteView ssid, uint8_t (&pmk)[32]) noexcept {
    uint8_t salt[32 + 4] = {}, u[20], t[20];
    const size_t name = ssid.count < 32 ? ssid.count : 32;
    mem_copy(salt, ssid.bytes, name);
    for (uint8_t block = 1; block <= 2; ++block) {
        salt[name + 3] = block;
        Wpa2Supplicant::hmac_sha1(password.bytes, password.count, salt, name + 4, u);
        mem_copy(t, u, sizeof(t));
        for (unsigned round = 1; round < 4096; ++round) {
            Wpa2Supplicant::hmac_sha1(password.bytes, password.count, u, sizeof(u), u);
            for (unsigned i = 0; i < sizeof(t); ++i)
                t[i] ^= u[i];
        }
        mem_copy(pmk + 20 * (block - 1), t, block == 1 ? 20 : 12);
    }
    erase_secret(u, sizeof(u));
    erase_secret(t, sizeof(t));
}

/* ---- SAE (mt7925::SaeHost) ---- */

/* What message 3 has to repeat. */
malum::wifi_native::StationBss announced(const wlan::Bss &bss) noexcept {
    malum::wifi_native::StationBss peer{};
    mem_copy(peer.bssid, bss.bssid, sizeof(peer.bssid));
    peer.rsn_bytes = bss.rsn_len;
    mem_copy(peer.rsn, bss.rsn_element, bss.rsn_len);
    peer.rsnxe_bytes = bss.rsnxe_len;
    mem_copy(peer.rsnxe, bss.rsnxe, bss.rsnxe_len);
    return peer;
}

uint32_t sae_frame(void *context, bool again, const uint8_t *&body) noexcept {
    auto &sae = static_cast<Native *>(context)->sae;
    const ByteView frame = again ? sae.repeat() : sae.frame();
    body = frame.bytes;
    return static_cast<uint32_t>(frame.count);
}

mt::SaeStep sae_input(void *context, const uint8_t *body, uint32_t len) noexcept {
    Native &n = *static_cast<Native *>(context);
    switch (n.sae.input({body, len})) {
    case SaeExchange::Step::None:
        return mt::SaeStep::kNone;
    case SaeExchange::Step::Send:
        return mt::SaeStep::kSend;
    case SaeExchange::Step::Failed:
        return mt::SaeStep::kFailed;
    case SaeExchange::Step::Accepted:
        break;
    }
    const malum::wifi_native::StationBss peer = announced(n.found);
    uint8_t rsn[wlan::kOwnRsnMax];
    const uint32_t bytes = wlan::build_rsn(rsn, n.link.proof);
    uint64_t seed = 0;
    kpi_read_random(&seed, sizeof(seed));
    return n.wpa2.arm_sae(n.sae.pmk(), peer, n.link.own, {rsn, bytes}, seed) ? mt::SaeStep::kAccepted
                                                                             : mt::SaeStep::kFailed;
}

void join(Native &n, const Join &j) noexcept {
    WclJoinRequest request{};
    WclJoinCandidate candidate{};
    const bool readable =
        read_wcl_join_request({j.request, sizeof(j.request)}, request) == JoinRequestResult::Valid;
    const uint8_t *named =
        readable && request.candidate_at(0, candidate) ? candidate.bssid : malum::wifi_native::kAnyBssid;
    const char *refused = nullptr;
    bool sae = false;
    if (!readable || !request.candidate_count)
        refused = "no usable request";
    else if (request.authentication == PersonalAuthentication::Open)
        refused = "open networks are not supported";
    else if (!j.usable_pmk && !(j.password && n.station.wpa3))
        refused = "macOS gave no usable key";
    else if (request.authentication == PersonalAuthentication::Wpa3Sae && !j.password)
        refused = "WPA3 needs the password";
    else if (n.lent)
        refused = "the access point has the card";
    else if (n.address_unset)
        refused = "the card did not take the address";
    else if (!find_access_point(n, request, j.password, sae))
        refused = "no such access point this driver can join";
    if (const Interrupt i = interrupted(n); i != Interrupt::kNone) {
        if (i == Interrupt::kCancelled) post_join_failure(n, named);
        return; /* replaced: macOS would take a failure for the next network's */
    }
    if (refused) {
        klog("[Q8B-WIFI-NATIVE] join refused: %s\n", refused);
        post_join_failure(n, named);
        return;
    }

    mt::leave(n.link);
    n.link.proof = !sae ? wlan::Proof::kPsk : n.found.sae_h2e ? wlan::Proof::kSaeH2e : wlan::Proof::kSae;
    uint8_t rsn[wlan::kOwnRsnMax];
    const uint32_t rsn_bytes = wlan::build_rsn(rsn, n.link.proof);
    uint64_t seed = 0;
    kpi_read_random(&seed, sizeof(seed));
    /* ready before the association: message 1 can arrive with the answer to it. With SAE sae_input() does it. */
    uint8_t pmk[32];
    if (j.password && !sae)
        password_to_pmk({j.key, j.key_len}, request.ssid, pmk);
    else
        mem_copy(pmk, j.key, sizeof(pmk));
    const bool ready = sae ? n.sae.start({j.key, j.key_len}, request.ssid, n.link.own, n.found.bssid,
                                         n.found.sae_h2e, kpi_read_random)
                           : n.wpa2.arm(pmk, n.found.bssid, n.link.own, {rsn, rsn_bytes}, seed);
    erase_secret(pmk, sizeof(pmk));
    if (ready && !sae) n.wpa2.expect(announced(n.found));
    if (!ready) {
        n.sae.reset();
        post_join_failure(n, n.found.bssid);
        return;
    }
    mt::join_bss(n.link, n.found);
    n.sae.reset();
    const Interrupt i = interrupted(n);
    if (n.link.state != mt::LinkState::kAssociated || i != Interrupt::kNone) {
        klog("[Q8B-WIFI-NATIVE] join did not associate: %s (status %u, reason %u)\n",
             mt::fail_name(n.link.fail), n.link.status, n.link.reason);
        const uint8_t bssid[6] = {n.found.bssid[0], n.found.bssid[1], n.found.bssid[2],
                                  n.found.bssid[3], n.found.bssid[4], n.found.bssid[5]};
        drop_connection(n);
        if (i != Interrupt::kReplaced) post_join_failure(n, bssid);
        return;
    }
    remember_access_point(n, {rsn, rsn_bytes});
    n.phase = Phase::kHandshake;
    n.deadline_us = now_usec() + kHandshakeUs;
    klog("[Q8B-WIFI-NATIVE] associated (bssid=%04x wpa3=%u), waiting for the handshake\n",
         mac_tag(n.found.bssid), static_cast<unsigned>(n.link.proof));
    klog("[Q8B-WIFI-NATIVE] link: band=%s GHz channel=%u ap_ht=%u ap_wmm=%u ht=%u edca=%u ps_off=%u vht=%u "
         "he=%u eht=%u "
         "width=%u centre=%u\n",
         n.found.band == wlan::kBand2g   ? "2.4"
         : n.found.band == wlan::kBand5g ? "5"
                                         : "6",
         n.found.channel, n.found.ht, n.found.wmm, n.link.ht, n.link.edca_sent, n.link.ps_off,
         n.link.ht && n.link.bss.vht, n.link.ht && n.link.bss.he, n.link.ht && n.link.bss.eht,
         20u << static_cast<unsigned>(n.link.bss.width), n.link.bss.centre);
    post_association(n, n.found.bssid, 0, 0);
    post_link_status(n, n.found.bssid, true, 0);
}

void current_bssid(Native &n, uint8_t (&bssid)[6]) noexcept {
    kpi_IOLockLock(n.station.lock);
    mem_copy(bssid, n.station.active_bss.bssid, sizeof(bssid));
    kpi_IOLockUnlock(n.station.lock);
}

} // namespace

void wire_link(Native &n) noexcept {
    n.link.host = {&n, on_eapol, on_data};
    n.link.sae = {&n, sae_frame, sae_input};
}

void drop_connection(Native &n) noexcept {
    mt::leave(n.link);
    n.wpa2.reset();
    erase_secret(&n.eapol, sizeof(n.eapol));
    erase_secret(&n.keys, sizeof(n.keys));
    n.phase = Phase::kIdle;
    kpi_IOLockLock(n.station.lock);
    forget_access_point(n.station);
    kpi_IOLockUnlock(n.station.lock);
}

void end_connection(Native &n) noexcept {
    if (n.phase == Phase::kIdle) return;
    uint8_t bssid[6];
    current_bssid(n, bssid);
    drop_connection(n);
    post_link_status(n, bssid, false, 0);
}

void take_keys(Native &n) noexcept {
    auto &station = n.station;
    kpi_IOLockLock(station.lock);
    while (station.key_head != station.key_tail) {
        auto &item = station.key_ring[station.key_head];
        if (item.cipher_type == 6u || item.cipher_type == 9u || item.cipher_type == kCipherSaePassword) {
            erase_secret(station.cached_pmk, sizeof(station.cached_pmk));
            const bool fits = item.key_len && item.key_len <= sizeof(station.cached_pmk);
            if (fits) mem_copy(station.cached_pmk, item.key_data, item.key_len);
            station.cached_pmk_len = fits ? item.key_len : 0u;
            station.cached_pmk_passphrase = item.cipher_type == 9u;
            station.cached_sae_password = item.cipher_type == kCipherSaePassword;
        } /* the session keys come from our handshake; macOS's "clear" is done by leaving */
        erase_secret(&item, sizeof(item));
        station.key_head = (station.key_head + 1u) % StationEndpoint::kKeyRingSize;
    }
    kpi_IOLockUnlock(station.lock);
}

void take_address(Native &n) noexcept {
    auto &station = n.station;
    uint8_t address[6];
    kpi_IOLockLock(station.lock);
    const bool pending = station.mac_pending;
    station.mac_pending = false;
    mem_copy(address, station.pending_address, sizeof(address));
    kpi_IOLockUnlock(station.lock);
    if (!pending) return;
    if (same_bytes(address, n.link.own, 6)) {
        n.address_unset = false;
        return;
    }
    end_connection(n);
    if (mt::remove_interface(n.dev, n.link.own) != mt::Err::kOk ||
        mt::add_interface(n.dev, address) != mt::Err::kOk) {
        klog("[Q8B-WIFI-NATIVE] the card did not take the new address\n");
        (void)mt::add_interface(n.dev, n.link.own);
        n.address_unset = true;
        return;
    }
    mem_copy(n.link.own, address, sizeof(address));
    n.address_unset = false;
    kpi_IOLockLock(station.lock);
    mem_copy(station.radio_address, address, sizeof(address));
    kpi_IOLockUnlock(station.lock);
}

void take_leave(Native &n) noexcept {
    auto &station = n.station;
    kpi_IOLockLock(station.lock);
    const bool leave = station.leave_pending, abort = station.join_abort_pending, off = !station.radio_up;
    station.leave_pending = false;
    station.join_abort_pending = false;
    station.power_pending = false; /* nothing to switch: with the radio off nothing is sent or scanned */
    uint8_t bssid[6];
    mem_copy(bssid, station.active_bss.bssid, sizeof(bssid));
    kpi_IOLockUnlock(station.lock);
    if (off) forget_pmk(station);
    if (!leave && !abort) return;
    const Phase was = n.phase;
    if (was == Phase::kIdle) return;
    drop_connection(n);
    forget_pmk(station);
    post_link_status(n, bssid, false, 0);
    klog("[Q8B-WIFI-NATIVE] left the network (leave=%u abort=%u)\n", leave, abort);
}

void service_join(Native &n) noexcept {
    auto &station = n.station;
    Join j{};
    kpi_IOLockLock(station.lock);
    const bool pending = station.join_pending;
    if (pending) {
        station.join_pending = false;
        mem_copy(j.request, station.join_request, sizeof(j.request));
        erase_secret(station.join_request, sizeof(station.join_request));
        static_assert(sizeof(station.cached_pmk) <= sizeof(j.key));
        j.password = station.cached_sae_password && station.cached_pmk_len;
        j.usable_pmk = station.cached_pmk_len == 32 && !station.cached_pmk_passphrase && !j.password;
        if (j.usable_pmk || j.password) {
            j.key_len = station.cached_pmk_len;
            mem_copy(j.key, station.cached_pmk, j.key_len);
        }
    }
    kpi_IOLockUnlock(station.lock);
    if (!pending) return;
    end_connection(n);
    join(n, j);
    if (n.phase == Phase::kIdle) {
        n.wpa2.reset();
        erase_secret(&n.eapol, sizeof(n.eapol));
        kpi_IOLockLock(station.lock);
        const bool replaced = station.join_pending; /* its key may already be in place */
        kpi_IOLockUnlock(station.lock);
        if (!replaced) forget_pmk(station);
    }
    erase_secret(&j, sizeof(j));
}

void service_eapol(Native &n) noexcept {
    if (!n.eapol.active) return;
    if (n.link.state != mt::LinkState::kAssociated && n.link.state != mt::LinkState::kUp) {
        erase_secret(&n.eapol, sizeof(n.eapol)); /* the link ended while its keys were waiting */
        return;
    }
    CardLink link{n.link};
    const EapolStep step = service_pending_eapol(n.eapol, n.keys, link, now_usec());
    if (!step.done) return;
    klog("[Q8B-WIFI-NATIVE] handshake reply sent=%u new_keys=%u installed=%u\n", step.sent, step.keys,
         step.installed);
    erase_secret(&n.eapol, sizeof(n.eapol));
}

void service_link(Native &n) noexcept {
    if (n.phase == Phase::kIdle) return;
    uint8_t bssid[6];
    current_bssid(n, bssid);
    const bool down = n.link.state == mt::LinkState::kDown;
    const uint16_t reason =
        n.link.fail == mt::LinkFail::kDeauthenticated && n.link.reason ? n.link.reason : kReasonUnspecified;
    if (n.phase == Phase::kConnected) {
        if (!down) return;
        klog("[Q8B-WIFI-NATIVE] link lost: %s (reason %u)\n", mt::fail_name(n.link.fail), n.link.reason);
        drop_connection(n);
        post_deauth(n, reason, bssid);
        return;
    }
    if (n.link.state == mt::LinkState::kUp) {
        n.phase = Phase::kConnected;
        n.report_us = now_usec();
        n.reported_heard = n.link.heard;
        n.reported_rx = n.station.rx_packets;
        n.reported_tx = n.station.tx_packets;
        restart_stats(n);
        kpi_IOLockLock(n.station.lock);
        n.station.connected = true;
        n.station.connect_complete_sent = true;
        kpi_IOLockUnlock(n.station.lock);
        klog("[Q8B-WIFI-NATIVE] connected (bssid=%04x)\n", mac_tag(bssid));
        post_connect_complete(n, bssid, 0, 0);
        return;
    }
    if (!down && now_usec() < n.deadline_us) return;
    /* a wrong password ends here: the access point repeats message 1, deauthenticates or says nothing */
    const uint16_t why = down ? reason : kReasonHandshakeTimeout;
    klog("[Q8B-WIFI-NATIVE] handshake failed (reason %u): wrong password?\n", why);
    report_failed_handshake(n);
    klog("[Q8B-WIFI-NATIVE] in that time: beacons=%u quiet_ms=%u unprotected=%u spilled=%u woken=%u bad=%u "
         "bad_to_us=%u\n",
         n.link.heard, n.link.quiet_ms, n.link.unprotected, n.link.spilled, n.link.woken, n.link.bad,
         n.link.bad_to_us);
    drop_connection(n);
    forget_pmk(n.station);
    post_connect_complete(n, bssid, 1, why);
    post_link_status(n, bssid, false, why);
}

void service_tx(Native &n) noexcept {
    auto &station = n.station;
    if (!station.tx) return;
    for (unsigned i = 0; i < kTxPerPass; ++i) {
        kpi_IOLockLock(station.lock);
        auto *packet = station.tx_waiting.front();
        if (i == 0 && station.tx_waiting.count() > n.most_waiting)
            n.most_waiting = station.tx_waiting.count();
        kpi_IOLockUnlock(station.lock);
        if (!packet) return;
        const PacketTransmission done = transmit_skywalk_packet(*station.tx, *packet, send_from_macos, &n);
        if (done == PacketTransmission::Retry) return;
        kpi_IOLockLock(station.lock);
        if (done == PacketTransmission::Sent) ++station.tx_packets;
        station.tx_waiting.pop();
        kpi_IOLockUnlock(station.lock);
    }
}

void deliver_received(Native &n) noexcept {
    const uint32_t count = n.rx_grouped;
    if (!count) return;
    n.rx_grouped = 0;
    if (!deliver_skywalk_packets(*n.station.pool, *n.station.rx, n.rx_group, count)) return;
    kpi_IOLockLock(n.station.lock);
    n.station.rx_packets += count;
    kpi_IOLockUnlock(n.station.lock);
}

void service_report(Native &n) noexcept {
    report_reception(n);
    if (n.phase != Phase::kConnected || now_usec() - n.report_us < kReportUs) return;
    n.report_us = now_usec();
    /* real counts only: with the access point gone they stay at zero and macOS leaves by itself */
    LinkChange change{};
    change.rx = static_cast<uint32_t>(n.station.rx_packets - n.reported_rx);
    change.firmware.tx = static_cast<uint32_t>(n.station.tx_packets - n.reported_tx);
    change.firmware.beacons = n.link.heard - n.reported_heard;
    change.firmware_known = true;
    n.reported_rx = n.station.rx_packets;
    n.reported_tx = n.station.tx_packets;
    n.reported_heard = n.link.heard;
    kpi_IOLockLock(n.station.lock);
    if (n.link.signal < 0) n.station.cached_rssi = n.link.signal;
    const int16_t rssi = n.station.cached_rssi;
    kpi_IOLockUnlock(n.station.lock);
    uint8_t message[kLinkQualityBytes];
    write_link_quality(message, change, rssi, 0, top_mbps(n.link));
    post(n, kMessageLinkQuality, message, sizeof(message));
}

} // namespace malum::q8b_wifi_native
