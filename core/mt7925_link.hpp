#pragma once
/* One station's link: find the network, authenticate, associate, carry the frames of the handshake to the helper,
 * take its keys, and notice the loss of the access point. The 4-way handshake itself runs in a root helper
 * (tools/malum-wifid.cpp): the password and the parsing of EAPOL stay out of the kernel. Not yet seen on this
 * board. Host-tested against a fake card and access point (tests/mt7925_link_driver.cpp). */
#include "mt7925_ba.hpp"
#include "mt7925_diag.hpp"
#include "mt7925_sta.hpp"

namespace malum::mt7925 {

enum class LinkState : uint8_t { kDown, kJoining, kAssociated, kUp };
enum class LinkFail : uint8_t {
    kNone,
    kNotFound, /* no joinable access point with that name */
    kNoGrant,  /* the card did not give the channel */
    kNoAuth,
    kAuthRefused,
    kPassword, /* SAE: the access point's proof does not match */
    kNoAssoc,
    kAssocRefused,
    kDeauthenticated, /* or disassociated; `reason` says why */
    kLost,            /* nothing heard from the access point */
    kCard,            /* a command to the card failed */
};
const char *fail_name(LinkFail f) noexcept;

/* Assumption to confirm on the board: the access point's beacons reach the host while associated. */
inline constexpr uint32_t kLostMs = 15000;
inline constexpr uint32_t kJoinTries = 3, kJoinWaitMs = 300, kRocMs = 4000, kTxLimitMs = 2000,
                          kGoodbyeMs = 50;
/* Assumption: the card reports the packet number of every frame it decrypted. Without it a replayed frame cannot
 * be told from a new one, so such frames are dropped and counted (no_pn). */
inline constexpr bool kRequirePn = true;

/* Our own block-ack session (TID 0): after kTxBaAfter data frames with keys in, the card is asked for the
 * sequence number of one, then the access point for the session. At most kTxBaTries requests per association. */
inline constexpr uint32_t kTxBaAfter = 16, kTxBaWaitMs = 1000, kTxBaPauseMs = 5000, kTxBaTries = 5;
enum class TxBa : uint8_t { kIdle, kProbe, kAsked, kOn };

struct LinkHost {
    void *ctx;
    void (*eapol)(void *ctx, const uint8_t *frame, uint32_t len); /* Ethernet frames */
    void (*data)(void *ctx, const uint8_t *frame, uint32_t len);
};

/* The SAE exchange of a join, run by the caller: the link carries its frames. Bodies start at the algorithm number. */
inline constexpr uint32_t kAuthBodyMax = 512, kSaeTries = 4, kSaeWaitMs = 800;
enum class SaeStep : uint8_t { kNone, kSend, kAccepted, kFailed };
struct SaeHost {
    void *ctx;
    /* what to send now, `again` if it went unanswered; returns the length */
    uint32_t (*frame)(void *ctx, bool again, const uint8_t *&body);
    /* kAccepted: the caller has the PMK and is ready for message 1, which may come with the association answer */
    SaeStep (*input)(void *ctx, const uint8_t *body, uint32_t len);
};

/* An unprotected goodbye on a protected link proves nothing: the access point is asked whether our keys are still
 * good (802.11 11.13), and only its silence ends the link. */
inline constexpr uint32_t kSaQueryMs = 250, kSaQueryTries = 4;

struct Link {
    Dev *dev;
    LinkHost host;
    /* kPsk: an open authentication. The others need `sae` and mean protected management frames. Set by the caller
     * while the link is down. */
    wlan::Proof proof;
    SaeHost sae;
    struct {
        uint16_t len;
        uint8_t body[kAuthBodyMax];
    } auth[2]; /* authentication frames not looked at yet: a commit and a confirm can come together */
    uint32_t auth_count;
    uint64_t mgmt_pn; /* of the last protected management frame */
    struct {
        bool asking, answer; /* we ask; we owe an answer */
        uint8_t tries;
        uint16_t id, answer_id;
        uint32_t left_ms;
    } query;
    uint32_t forged; /* unprotected or replayed management frames on a protected link */
    uint8_t own[6];
    uint32_t bands; /* a bit per band the card has */
    LinkState state;
    LinkFail fail;
    uint16_t reason, status; /* of the access point's last refusal */
    wlan::Bss bss;
    Tx tx;
    uint32_t quiet_ms;
    /* receive protection */
    bool pairwise_in, group_in[4];
    uint8_t pairwise_key[16], group_key[4][16];
    uint64_t pairwise_pn[8], group_pn[4]; /* pairwise: per TID, the access point counts them apart */
    /* what was dropped */
    uint32_t replayed, no_pn, bad, unprotected;
    uint32_t first_bad[4]; /* the first bad frame's descriptor: flags, no address */
    uint32_t delivered, beacon_loss; /* beacon_loss: the firmware said so */
    uint32_t heard;                  /* beacons of the joined access point */
    uint32_t amsdu;                  /* A-MSDU frames dropped */
    int8_t signal;                   /* of its latest management frame, dBm; 0: none yet */
    /* what the worker reports about reception: block-ack requests, translated unicast data frames with and without
     * a sequence number, and how full one pass found the data ring (the reader of `burst` resets it) */
    uint32_t addba_taken, addba_declined, addba_failed, numbered, unnumbered;
    uint32_t burst, ring_full;
    RxDiag *diag; /* counts for the caller's report; null: none */
    /* 802.11n: offered only if the caller gives a reorder buffer */
    Reorder *reorder;
    bool ht;                /* negotiated with this access point */
    bool edca_sent, ps_off; /* what the card took after the association */
    struct {
        bool pending;
        uint8_t dialog;
        uint16_t ssn, size;
    } ask[16];     /* block-ack requests by TID, the latest of each; answered by the next poll() */
    bool rx_ended; /* the firmware saw TID 0's session end: the next poll() stops reordering */
    /* what the firmware said about block acks, and replayed frames marked as sent again */
    /* This station never sleeps. An access point that thinks so keeps our frames, so it is told otherwise. */
    uint16_t aid;
    bool held;
    uint32_t woken;     /* how often */
    uint32_t bad_to_us; /* of `bad`: addressed to this station */
    bool keying;      /* a key is on its way into the card */
    uint32_t spilled; /* data frames taken while a command waited */
    uint32_t fw_rx_add, fw_rx_delete, fw_tx_add, fw_tx_window, repeats;
    bool own_tx_ba; /* also ask for a session of our own (malum_q8b_wifi_ht=2) */
    bool wide;      /* use the network's channel width and 802.11ac (malum_q8b_wifi_ht=3) */
    bool use_he;    /* and 802.11ax (malum_q8b_wifi_ht=4) */
    bool use_eht;   /* and 802.11be (malum_q8b_wifi_ht=5) */
    struct {
        TxBa state;
        uint8_t dialog, tries;
        uint16_t ssn, window, sn; /* sn: of the frame asked about */
        bool have_sn;
        uint32_t wait_ms, frames; /* a timeout or a pause; data frames since the last attempt */
        struct {
            bool pending;
            uint16_t status, size;
        } answer;  /* to our dialog, for the next poll() */
        bool stop; /* the access point ended the session */
        uint32_t asked, taken, refused, timeouts, ignored, stopped;
    } tx_ba;
    uint8_t dialogs; /* the last token used */
};

/* Scans and joins; returns with the link associated (state kAssociated) or down with `fail` set. */
void join(Link &link, const uint8_t *ssid, uint32_t ssid_len, wlan::ScanTable &table) noexcept;
/* The same for a network the caller has already found: authenticates and associates with `bss`. */
void join_bss(Link &link, const wlan::Bss &bss) noexcept;
/* One received buffer the caller took from the card itself, during a scan. */
void receive(Link &link, const uint8_t *buf, uint32_t len) noexcept;
/* Takes what the card has received; `elapsed_ms` since the last call. True if there was anything. */
bool poll(Link &link, uint32_t elapsed_ms) noexcept;
/* An Ethernet frame out: any once the link is up, only EAPOL before. */
Err send(Link &link, const uint8_t *frame, uint32_t len) noexcept;
/* A key from the helper. A key that is already in is left alone, so that its packet numbers never start over. */
Err install_key(Link &link, bool pairwise, uint8_t index, const uint8_t key[16], const uint8_t rsc[6]) noexcept;
/* The handshake is done: data may flow. Refused without both keys. */
bool authorize(Link &link) noexcept;
/* Deauthenticates if associated, removes the records and forgets the keys. */
void leave(Link &link) noexcept;

} // namespace malum::mt7925
