/* See wlan_authenticator.hpp. */
#include "wlan_authenticator.hpp"

#include "wifi_native_wpa2.hpp"

namespace malum::wlan {

namespace {

using Crypto = wifi_native::native::Wpa2Supplicant;
using wifi_native::erase_secret;

constexpr uint32_t kEth = 14, kEapol = 4, kKey = 95, kFrame = kEth + kEapol + kKey;
/* places in the Ethernet frame */
constexpr uint32_t kInfo = kEth + 5, kKeyLen = kEth + 7, kReplay = kEth + 9, kNonce = kEth + 17,
                   kRsc = kEth + 65, kMic = kEth + 81, kDataLen = kEth + 97;
/* key information: HMAC-SHA1 with AES key wrap, and the flags */
constexpr uint32_t kVersion2 = 2, kPairwise = 1u << 3, kInstall = 1u << 6, kAck = 1u << 7, kHasMic = 1u << 8,
                   kSecure = 1u << 9, kEncrypted = 1u << 12;
constexpr uint32_t kReplyFlags = 0x7fc8u; /* everything but the version and the reserved bits */

void copy(uint8_t *to, const uint8_t *from, uint32_t n) noexcept {
    for (uint32_t i = 0; i < n; ++i)
        to[i] = from[i];
}
bool same(const uint8_t *a, const uint8_t *b, uint32_t n) noexcept {
    uint8_t d = 0;
    for (uint32_t i = 0; i < n; ++i)
        d |= a[i] ^ b[i];
    return !d;
}
void put16(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 8), p[1] = static_cast<uint8_t>(v);
}
uint32_t get16(const uint8_t *p) noexcept {
    return uint32_t(p[0]) << 8 | p[1];
}
/* over the EAPOL frame with the MIC field empty */
void mic_of(const uint8_t kck[16], const uint8_t *frame, uint32_t len, uint8_t out[16]) noexcept {
    uint8_t text[kEapolFrameMax], sum[20];
    copy(text, frame, len);
    for (uint32_t i = 0; i < 16; ++i)
        text[kMic + i] = 0;
    Crypto::hmac_sha1(kck, 16, text + kEth, len - kEth, sum);
    copy(out, sum, 16);
}

} // namespace

bool aes_key_wrap(const uint8_t kek[16], const uint8_t *plain, uint32_t len, uint8_t *out) noexcept {
    if (len < 16 || len > 120 || len % 8) return false;
    uint8_t block[16], mixed[16];
    for (uint32_t i = 0; i < 8; ++i)
        block[i] = 0xa6;
    copy(out + 8, plain, len);
    const uint32_t n = len / 8;
    for (uint32_t j = 0; j < 6; ++j)
        for (uint32_t i = 1; i <= n; ++i) {
            copy(block + 8, out + 8 * i, 8);
            wifi_native::native::aes128_encrypt_block(kek, block, mixed);
            copy(block, mixed, 8);
            block[7] ^= static_cast<uint8_t>(n * j + i); /* at most 90 */
            copy(out + 8 * i, mixed + 8, 8);
        }
    copy(out, block, 8);
    erase_secret(mixed, sizeof(mixed));
    return true;
}

void Authenticator::reset() noexcept {
    erase_secret(this, sizeof(*this));
    gtk_index_ = 1;
}

bool Authenticator::start(const uint8_t pmk[32], const uint8_t own[6], const uint8_t station[6],
                          const uint8_t *station_rsn, uint32_t station_rsn_len, const uint8_t *own_rsn,
                          uint32_t own_rsn_len, const uint8_t nonce[32], const uint8_t gtk[16],
                          uint8_t gtk_index) noexcept {
    reset();
    if (!station_rsn_len || station_rsn_len > kAuthRsnMax || !own_rsn_len || own_rsn_len > kAuthRsnMax ||
        gtk_index < 1 || gtk_index > 3)
        return false;
    copy(pmk_, pmk, 32), copy(own_, own, 6), copy(station_, station, 6), copy(nonce_, nonce, 32);
    copy(gtk_, gtk, 16);
    gtk_index_ = gtk_index;
    copy(station_rsn_, station_rsn, station_rsn_len), copy(own_rsn_, own_rsn, own_rsn_len);
    station_rsn_len_ = station_rsn_len, own_rsn_len_ = own_rsn_len;
    state_ = State::kSent1;
    tries_ = 1;
    message1();
    first_replay_ = replay_;
    return true;
}

/* A key frame without data and MIC, under the next number. */
void Authenticator::begin(uint32_t info) noexcept {
    for (uint32_t i = 0; i < sizeof(frame_); ++i)
        frame_[i] = 0;
    copy(frame_, station_, 6), copy(frame_ + 6, own_, 6);
    frame_[12] = 0x88, frame_[13] = 0x8e;
    frame_[kEth] = 2, frame_[kEth + 1] = 3; /* 802.1X-2004, a key frame */
    frame_[kEth + 4] = 2;                   /* an RSN key */
    put16(frame_ + kInfo, info);
    put16(frame_ + kKeyLen, 16);
    ++replay_;
    for (uint32_t i = 0; i < 8; ++i)
        frame_[kReplay + i] = static_cast<uint8_t>(replay_ >> (56 - 8 * i));
    copy(frame_ + kNonce, nonce_, 32);
    frame_len_ = kFrame;
    put16(frame_ + kEth + 2, kKey);
}

void Authenticator::message1() noexcept {
    begin(kVersion2 | kPairwise | kAck);
}

void Authenticator::message3(const uint8_t group_rsc[6]) noexcept {
    begin(kVersion2 | kPairwise | kInstall | kAck | kHasMic | kSecure | kEncrypted);
    copy(frame_ + kRsc, group_rsc, 6);
    uint8_t data[kAuthRsnMax + 24 + 8] = {};
    uint32_t n = own_rsn_len_;
    copy(data, own_rsn_, n);
    const uint8_t gtk_head[] = {0xdd, 22, 0x00, 0x0f, 0xac, 1, gtk_index_, 0};
    copy(data + n, gtk_head, sizeof(gtk_head));
    copy(data + n + sizeof(gtk_head), gtk_, 16);
    n += sizeof(gtk_head) + 16;
    if (n % 8) data[n] = 0xdd, n = (n + 7) & ~7u; /* padding: 0xdd, then zeros */
    (void)aes_key_wrap(ptk_ + 16, data, n, frame_ + kFrame);
    erase_secret(data, sizeof(data));
    put16(frame_ + kDataLen, n + 8);
    frame_len_ = kFrame + n + 8;
    put16(frame_ + kEth + 2, kKey + n + 8);
    uint8_t mic[16];
    mic_of(ptk_, frame_, frame_len_, mic);
    copy(frame_ + kMic, mic, 16);
}

bool Authenticator::repeat(const uint8_t group_rsc[6]) noexcept {
    if ((state_ != State::kSent1 && state_ != State::kSent3) || tries_ >= kEapolTries) return false;
    ++tries_;
    state_ == State::kSent1 ? message1() : message3(group_rsc);
    return true;
}

Authenticator::Step Authenticator::input(const uint8_t *f, uint32_t len,
                                         const uint8_t group_rsc[6]) noexcept {
    if (state_ != State::kSent1 && state_ != State::kSent3) return Step::kNone;
    if (len < kFrame || !same(f, own_, 6) || !same(f + 6, station_, 6) || f[12] != 0x88 || f[13] != 0x8e ||
        f[kEth + 1] != 3 || f[kEth + 4] != 2)
        return Step::kNone;
    const uint32_t body = get16(f + kEth + 2), data_len = get16(f + kDataLen);
    if (body < kKey || body > len - kEth - kEapol || data_len > body - kKey) return Step::kNone;
    const uint32_t whole = kEth + kEapol + body; /* behind it: Ethernet padding */
    if (whole > kEapolFrameMax) return Step::kNone;
    const uint32_t info = get16(f + kInfo);
    /* some stations leave the secure bit out of message 4 */
    const bool second = state_ == State::kSent1;
    const uint32_t flags = info & kReplyFlags & ~(second ? 0u : kSecure);
    if ((info & 7u) != kVersion2 || flags != (kPairwise | kHasMic)) return Step::kNone;
    uint64_t number = 0;
    for (uint32_t i = 0; i < 8; ++i)
        number = number << 8 | f[kReplay + i];
    if (number < first_replay_ || number > replay_) return Step::kNone;

    uint8_t mic[16];
    if (!second) {
        mic_of(ptk_, f, whole, mic);
        if (data_len || !same(mic, f + kMic, 16)) return Step::kNone;
        state_ = State::kDone;
        return Step::kDone;
    }
    uint8_t ptk[48];
    Crypto::derive_ptk(pmk_, own_, station_, nonce_, f + kNonce, ptk);
    mic_of(ptk, f, whole, mic);
    const bool good = same(mic, f + kMic, 16);
    if (good) copy(ptk_, ptk, sizeof(ptk));
    erase_secret(ptk, sizeof(ptk));
    if (!good) {
        bad_mic_ = true;
        return Step::kNone;
    }
    bad_mic_ = false;
    /* the elements of the association came unprotected: here the station proves them */
    if (data_len < station_rsn_len_ || !same(f + kFrame, station_rsn_, station_rsn_len_)) {
        reset();
        return Step::kFailed;
    }
    state_ = State::kSent3;
    tries_ = 1;
    message3(group_rsc);
    first_replay_ = replay_;
    return Step::kSend;
}

} // namespace malum::wlan
