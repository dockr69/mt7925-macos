#pragma once
/* The card as an access point: answers searches, lets stations join with WPA2-PSK and carries their frames. One
 * network, 802.11n in 20 MHz or at 5 GHz 802.11ac in 80 MHz, aggregation of TID 0, no protected management frames: a forged goodbye throws a station out, which then
 * joins again. The caller holds one lock around every call. Host-tested against a fake card and this project's own
 * station (tests/mt7925_ap_driver.cpp). */
#include "mt7925_ba.hpp"
#include "mt7925_sta.hpp"
#include "wlan_ap.hpp"
#include "wlan_authenticator.hpp"

namespace malum::mt7925 {

inline constexpr uint32_t kApClients = 4;
/* a handshake frame is repeated after kEapolWaitMs; a joined station may be silent for kApQuietMs, one that only
 * started for kApStartMs */
inline constexpr uint32_t kEapolWaitMs = 1000, kApQuietMs = 300000, kApStartMs = 5000, kApTxLimitMs = 2000;
inline constexpr uint32_t kApRequests = 8, kApProbes = 4 /* of them */, kApEapols = 4, kApEapolBytes = 320;

struct ApHost {
    void *ctx;
    void (*data)(void *ctx, const uint8_t *frame, uint32_t len); /* Ethernet, from a joined station */
    void (*random)(void *buffer, uint32_t bytes);
};

/* Our block-ack session towards a station, begun after kApBaAfter frames: the sequence number of one frame is asked of
 * the card, then the station is asked for the session. */
inline constexpr uint32_t kApBaAfter = 16, kApBaWaitMs = 1000, kApBaPauseMs = 5000, kApBaTries = 5;
enum class ApBa : uint8_t { kIdle, kProbe, kAsked, kOn };

enum class ClientState : uint8_t { kFree, kAuthenticated, kHandshake, kUp };
struct ApClient {
    ClientState state;
    uint8_t mac[6];
    bool wmm;
    uint32_t wait_ms, quiet_ms;
    uint64_t pn[8]; /* the last packet number, by TID */
    wlan::Authenticator auth;
    bool ht;
    Reorder *reorder; /* what it sends; active: a session */
    struct {
        bool pending;
        uint8_t dialog;
        uint16_t ssn, size;
    } ask[16]; /* its block-ack requests by TID, the latest of each */
    struct {
        ApBa state;
        bool probing, have_sn; /* the frame asked about is under way; its number is in `sn` */
        uint8_t dialog, tries;
        uint16_t sn, ssn, window;
        uint32_t wait_ms, frames, since; /* frames since the last attempt, and since the one asked about */
    } ba;
};

struct Ap {
    Dev *dev;
    ApHost host;
    uint8_t own[6]; /* the card's address, and the network's */
    bool on;
    wlan::ApNetwork net;
    uint8_t pmk[32], gtk[16];
    Reorder *reorder; /* kApClients of them, from the caller; null: no 802.11n */
    uint8_t dialogs;  /* the last token used */
    Tx tx;
    ApClient
        client[kApClients]; /* number i has the card's record kWlanPeer + i and the association ID i + 1 */
    /* what arrived and needs an answer or a command: handled by ap_poll() once the rings are empty */
    wlan::Request request[kApRequests];
    uint32_t requests;
    struct {
        uint8_t client;
        uint16_t len;
        uint8_t data[kApEapolBytes];
    } eapol[kApEapols];
    uint32_t eapols;
    /* for the report */
    uint32_t probes, joined, refused, wrong_password, overrun, delivered, sent, replayed, dropped, raw;
    uint32_t rx_sessions, tx_sessions, ba_refused;
    uint16_t last_status;
};

/* Starts the network on a card that bring_up() left as a station; `pmk` as PBKDF2 gives it. */
Err ap_start(Ap &ap, const wlan::ApNetwork &net, const uint8_t pmk[32]) noexcept;
/* Says goodbye to the stations and forgets the keys. The card goes on with the beacon until it is stopped. */
void ap_stop(Ap &ap) noexcept;
/* Takes what the card has received; `elapsed_ms` since the last call. True if there was anything. */
bool ap_poll(Ap &ap, uint32_t elapsed_ms) noexcept;
/* An Ethernet frame to a joined station or to all; kNotReady if it is for neither. */
Err ap_send(Ap &ap, const uint8_t *frame, uint32_t len) noexcept;
uint32_t ap_joined(const Ap &ap) noexcept;

} // namespace malum::mt7925
