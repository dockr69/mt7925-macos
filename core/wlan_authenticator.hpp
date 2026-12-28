#pragma once
/* The access point's side of the WPA2-PSK 4-way handshake (IEEE 802.11-2020, 12.7.6) with one station. No radio, no
 * clock: the caller sends the frames, asks for a repeat after a timeout and installs the keys. Host-tested against
 * this project's own station (tests/authenticator_driver.cpp). */
#include <stddef.h>
#include <stdint.h>

namespace malum::wlan {

inline constexpr uint32_t kEapolFrameMax = 14 + 4 + 95 + 128, kAuthRsnMax = 64, kEapolTries = 4;

class Authenticator {
  public:
    enum class Step : uint8_t {
        kNone,  /* the frame was dropped */
        kSend,  /* message 3 is in frame() */
        kDone,  /* install tk() for the station and let its data pass */
        kFailed /* message 2 names other security than the association: throw the station out */
    };

    /* `station_rsn` is the RSN element of its association request, `own_rsn` ours from the beacon, both whole.
     * `nonce` and `gtk` are random; the group key belongs to all stations. False for elements that do not fit. */
    bool start(const uint8_t pmk[32], const uint8_t own[6], const uint8_t station[6],
               const uint8_t *station_rsn, uint32_t station_rsn_len, const uint8_t *own_rsn,
               uint32_t own_rsn_len, const uint8_t nonce[32], const uint8_t gtk[16],
               uint8_t gtk_index) noexcept;
    /* What to send now, an Ethernet frame: message 1 after start(). */
    const uint8_t *frame() const noexcept { return frame_; }
    uint32_t frame_len() const noexcept { return frame_len_; }
    /* After a timeout: frame() is the last message again under a new number. False when kEapolTries are used up. */
    bool repeat(const uint8_t group_rsc[6]) noexcept;
    /* An Ethernet frame of type 0x888e from the station. `group_rsc`: the group key's last packet number, most
     * significant byte last. */
    Step input(const uint8_t *frame, uint32_t len, const uint8_t group_rsc[6]) noexcept;
    const uint8_t *tk() const noexcept { return ptk_ + 32; }
    bool done() const noexcept { return state_ == State::kDone; }
    /* An answer with a wrong MIC came: almost always a wrong password. */
    bool wrong_password() const noexcept { return bad_mic_; }
    void reset() noexcept;

  private:
    enum class State : uint8_t { kIdle, kSent1, kSent3, kDone };
    void message1() noexcept;
    void message3(const uint8_t group_rsc[6]) noexcept;
    void begin(uint32_t info) noexcept;

    State state_ = State::kIdle;
    bool bad_mic_ = false;
    uint8_t tries_ = 0, gtk_index_ = 1;
    uint8_t pmk_[32]{}, own_[6]{}, station_[6]{}, nonce_[32]{}, gtk_[16]{}, ptk_[48]{};
    uint8_t station_rsn_[kAuthRsnMax]{}, own_rsn_[kAuthRsnMax]{};
    uint32_t station_rsn_len_ = 0, own_rsn_len_ = 0;
    uint64_t replay_ = 0, first_replay_ = 0; /* of the last message, and of its first try */
    uint8_t frame_[kEapolFrameMax]{};
    uint32_t frame_len_ = 0;
};

/* RFC 3394: `plain` of 16 to 120 bytes, a multiple of 8; `out` gets 8 bytes more. */
bool aes_key_wrap(const uint8_t kek[16], const uint8_t *plain, uint32_t len, uint8_t *out) noexcept;

} // namespace malum::wlan
