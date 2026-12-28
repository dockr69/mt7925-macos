#pragma once
/* The receive descriptor in front of every frame the MT7925 puts on an RX ring. Layout as in Linux mt76
 * (mt7925/mac.c, mt76_connac3_mac.h); not yet seen on this board. Pure: host-tested and fuzzed. */
#include <stdint.h>

namespace malum::mt7925 {

struct RxFrame {
    const uint8_t *data; /* inside the given buffer: an 802.11 frame, or 802.3 when header_translated */
    uint32_t len;
    bool header_translated;
    bool amsdu;            /* an A-MSDU, or one of the frames the card split it into */
    uint8_t band, channel; /* band 1..3 */
    bool has_signal;
    int8_t signal; /* dBm, the strongest chain */
    uint16_t wlan_idx;
    uint8_t sec_mode, key_id; /* sec_mode 0: the card did not decrypt */
    bool icv_error, mic_error, cipher_mismatch, fcs_error;
    bool has_pn;
    uint8_t pn[6]; /* packet number, most significant first */
    bool has_sn;   /* a QoS data frame: the two below are its own */
    uint16_t sn;
    uint8_t tid;
    uint16_t fc; /* the 802.11 frame control of a translated frame; 0 if the card did not report it */
    bool retry;  /* a QoS data frame marked as sent again */
    /* how it was sent (P-RXV): mode 0 CCK, 1 OFDM, 2/3 HT, 4 VHT, 8.. HE; bw 0: 20, 1: 40, 2: 80 MHz */
    bool has_rate, short_gi;
    uint8_t rate_mode, rate_idx, nss, bw;
};

/* False for anything that is not a received frame, or that does not fit its own length. */
bool parse_rx(const uint8_t *buf, uint32_t size, RxFrame &out) noexcept;

} // namespace malum::mt7925
