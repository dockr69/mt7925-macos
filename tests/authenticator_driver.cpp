/* The access point's handshake (wlan_authenticator.cpp) against this project's own station (wifi_native_wpa2.cpp),
 * which macOS's networks have proven. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <random>
#include <vector>

#include "../core/wifi_native_wpa2.hpp"
#include "../core/wlan_authenticator.hpp"

using namespace malum;
using Station = wifi_native::native::Wpa2Supplicant;
using Step = wlan::Authenticator::Step;
using Bytes = std::vector<uint8_t>;

#define CHECK(x)                                                                                             \
    do {                                                                                                     \
        if (!(x)) {                                                                                          \
            fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #x);                                   \
            exit(1);                                                                                         \
        }                                                                                                    \
    } while (0)

namespace {

const uint8_t kAp[6] = {2, 1, 1, 1, 1, 1}, kSta[6] = {2, 2, 2, 2, 2, 2};
const Bytes kRsn = {48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0};
const uint8_t kRsc[6] = {9, 1, 0, 0, 0, 0};

struct Pair {
    uint8_t pmk[32], other[32], nonce[32], gtk[16];
    wlan::Authenticator ap;
    Station sta;
    Pair(bool wrong = false, const Bytes &associated = kRsn) {
        for (int i = 0; i < 32; ++i)
            pmk[i] = static_cast<uint8_t>(i), other[i] = static_cast<uint8_t>(i + wrong),
            nonce[i] = static_cast<uint8_t>(200 - i);
        for (int i = 0; i < 16; ++i)
            gtk[i] = static_cast<uint8_t>(0x40 + i);
        CHECK(ap.start(pmk, kAp, kSta, associated.data(), static_cast<uint32_t>(associated.size()),
                       kRsn.data(), static_cast<uint32_t>(kRsn.size()), nonce, gtk, 2));
        CHECK(sta.arm(other, kAp, kSta, {kRsn.data(), kRsn.size()}, 77));
    }
    Station::Result to_station() {
        Station::Result r;
        sta.process_eapol({ap.frame(), ap.frame_len()}, wifi_native::native::aes128_decrypt_block, r);
        return r;
    }
    Step to_ap(const Station::Result &r) {
        return ap.input(r.reply, static_cast<uint32_t>(r.reply_len), kRsc);
    }
};

void good() {
    Pair p;
    auto m2 = p.to_station();
    CHECK(m2.action == Station::Action::SendM2 && p.to_ap(m2) == Step::kSend);
    auto m4 = p.to_station();
    CHECK(m4.action == Station::Action::InstallPtkGtkAndSendM4 && m4.have_gtk && m4.gtk_index == 2);
    CHECK(!memcmp(m4.gtk, p.gtk, 16) && !memcmp(m4.rsc, kRsc, 6));
    CHECK(!p.ap.done() && p.to_ap(m4) == Step::kDone && p.ap.done() && !memcmp(p.ap.tk(), m4.tk, 16));
    CHECK(p.to_ap(m4) == Step::kNone && !p.ap.repeat(kRsc));
}

void lost_frames() {
    Pair p;
    const auto early = p.to_station(); /* its answer is late */
    CHECK(p.ap.repeat(kRsc));
    CHECK(p.to_ap(early) == Step::kSend); /* the nonce is still the same one */
    const auto m4 = p.to_station();
    CHECK(p.ap.repeat(kRsc)); /* message 4 was lost */
    const auto again = p.to_station();
    CHECK(again.reply_len && !memcmp(again.tk, m4.tk, 16) && p.to_ap(again) == Step::kDone);
    Pair silent;
    for (uint32_t i = 1; i < wlan::kEapolTries; ++i)
        CHECK(silent.ap.repeat(kRsc));
    CHECK(!silent.ap.repeat(kRsc));
}

void refusals() {
    Pair wrong(true);
    CHECK(wrong.to_ap(wrong.to_station()) == Step::kNone && wrong.ap.wrong_password() && !wrong.ap.done());
    Bytes other = kRsn;
    other[19] = 8; /* the association claimed something else */
    Pair forged(false, other);
    CHECK(forged.to_ap(forged.to_station()) == Step::kFailed);
    CHECK(forged.to_ap(forged.to_station()) == Step::kNone);
    /* any changed byte, any shorter frame */
    const auto m2 = [] {
        Pair p;
        return p.to_station();
    }();
    for (size_t i = 0; i < m2.reply_len; ++i) {
        Pair p;
        (void)p.to_station();
        auto r = m2;
        r.reply[i] ^= 0x10;
        const Step s = p.to_ap(r);
        CHECK(s == Step::kNone ||
              i == 14); /* only the 802.1X version is not looked at, but the MIC covers it */
        CHECK(i != 14 || s == Step::kNone);
        CHECK(p.ap.input(m2.reply, static_cast<uint32_t>(i), kRsc) == Step::kNone);
        CHECK(p.to_ap(m2) == Step::kSend); /* and the right one still counts */
    }
    /* message 2 again, and message 4 before message 3 */
    Pair p;
    const auto second = p.to_station();
    CHECK(p.to_ap(second) == Step::kSend && p.to_ap(second) == Step::kNone);
    wlan::Authenticator a;
    CHECK(a.input(second.reply, static_cast<uint32_t>(second.reply_len), kRsc) == Step::kNone);
    CHECK(!a.start(p.pmk, kAp, kSta, kRsn.data(), 0, kRsn.data(), 22, p.nonce, p.gtk, 1));
    CHECK(!a.start(p.pmk, kAp, kSta, kRsn.data(), 65, kRsn.data(), 22, p.nonce, p.gtk, 1));
    CHECK(!a.start(p.pmk, kAp, kSta, kRsn.data(), 22, kRsn.data(), 22, p.nonce, p.gtk, 0));
}

void wrap() { /* RFC 3394, 4.1 */
    uint8_t kek[16], plain[16], out[24];
    for (int i = 0; i < 16; ++i)
        kek[i] = static_cast<uint8_t>(i), plain[i] = static_cast<uint8_t>(i * 0x11);
    CHECK(wlan::aes_key_wrap(kek, plain, 16, out));
    const uint8_t want[24] = {0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8,
                              0xfb, 0x5a, 0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5};
    CHECK(!memcmp(out, want, 24));
    CHECK(!wlan::aes_key_wrap(kek, plain, 8, out) && !wlan::aes_key_wrap(kek, plain, 20, out));
}

void fuzz() {
    std::mt19937 rng(1);
    Pair p;
    const auto m2 = p.to_station();
    for (int i = 0; i < 100000; ++i) {
        Bytes f(m2.reply, m2.reply + m2.reply_len);
        f.resize(rng() % 300);
        for (int k = rng() % 6; k >= 0 && !f.empty(); --k)
            f[rng() % f.size()] = static_cast<uint8_t>(rng());
        if (f == Bytes(m2.reply, m2.reply + m2.reply_len)) continue;
        const Step s = p.ap.input(f.data(), static_cast<uint32_t>(f.size()), kRsc);
        CHECK(s == Step::kNone || (f.size() >= m2.reply_len && !memcmp(f.data(), m2.reply, m2.reply_len)));
        if (s != Step::kNone) p = Pair(), (void)p.to_station();
    }
}

} // namespace

int main() {
    good(), lost_frames(), refusals(), wrap(), fuzz();
    puts("authenticator: OK");
}
