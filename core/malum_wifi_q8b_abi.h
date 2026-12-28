#pragma once
/* The user client of the Q8B Wi-Fi driver, for the root helper (tools/malum-wifid.cpp). Plain C layout. */
#include <stdint.h>

#define MWQ_SERVICE "MalumQ8BWiFi" /* the class of the network controller the helper opens */
#define MWQ_ABI 1u

enum {
    MWQ_STATE = 0,      /* out: mwq_state */
    MWQ_JOIN = 1,       /* in: mwq_join; blocks while it scans, authenticates and associates */
    MWQ_READ_EAPOL = 2, /* out: mwq_frame, len 0 when none waits */
    MWQ_SEND_EAPOL = 3, /* in: mwq_frame */
    MWQ_SET_KEY = 4,    /* in: mwq_key */
    MWQ_AUTHORIZE = 5,  /* the handshake is done */
    MWQ_LEAVE = 6,
    /* with malum_q8b_wifi_ap=1 only these; without it none of them. Beside malum_q8b_wifi=2 the card changes hands,
     * and start and stop block for some seconds; else the network starts once and stays on until the restart. */
    MWQ_AP_START = 7, /* in: mwq_ap_start */
    MWQ_AP_STATE = 8, /* out: mwq_ap_state */
    MWQ_AP_STOP = 9,
    MWQ_SELECTORS = 10,
};

enum { MWQ_DOWN = 0, MWQ_JOINING = 1, MWQ_ASSOCIATED = 2, MWQ_UP = 3 };

#define MWQ_FRAME_MAX 1514u
#define MWQ_RSN_MAX 64u

struct mwq_state {
    uint32_t abi, state, fail;
    uint16_t reason, status; /* of the access point's last refusal */
    uint32_t generation;     /* counts the joins: a new one needs a new handshake */
    uint8_t own[6], bssid[6];
    uint32_t rsn_len;
    uint8_t rsn[MWQ_RSN_MAX]; /* the access point's RSN element */
};
struct mwq_join {
    uint32_t ssid_len;
    uint8_t ssid[32];
};
struct mwq_frame {
    uint32_t len;
    uint8_t data[MWQ_FRAME_MAX]; /* an Ethernet frame of type 0x888e */
};
struct mwq_key {
    uint32_t pairwise, index;
    uint8_t key[16];
    uint8_t rsc[6];
    uint8_t pad[2];
};
struct mwq_ap_start {
    uint32_t ssid_len, channel; /* 1 to 11; with a country also 12, 13, 36, 40, 44, 48 */
    uint8_t ssid[32];
    uint8_t pmk[32]; /* WPA2-PSK */
};
struct mwq_ap_state {
    uint32_t abi, on, stations;               /* joined now */
    uint32_t probes, joined, refused, status; /* since the start; the last refusal's status */
    uint32_t wrong_password, received, sent, dropped;
};
