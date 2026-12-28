/* Host test for the receive reorder buffer of the MT7925 driver (malum-kext/mt7925_ba.cpp) and for the block-ack
 * management frames. */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#include "../core/mt7925_ba.hpp"
#include "../core/wlan_frames.hpp"

#define CHECK(x)                                                                                             \
    do {                                                                                                     \
        if (!(x)) {                                                                                          \
            std::fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #x);                              \
            std::exit(1);                                                                                    \
        }                                                                                                    \
    } while (0)

using namespace malum;
using namespace malum::mt7925;

namespace {

std::vector<unsigned> g_out;

void sink(void *, const RxFrame &rx) {
    CHECK(rx.len == 20 && rx.data[1] == rx.data[19]);
    g_out.push_back(rx.data[0] | rx.data[1] << 8);
}

/* A frame whose bytes name its sequence number; the buffer is gone after the call, as a card's is. */
void push(Reorder &r, unsigned sn) {
    std::vector<uint8_t> data(20, static_cast<uint8_t>(sn >> 8));
    data[0] = static_cast<uint8_t>(sn);
    RxFrame rx{};
    rx.data = data.data();
    rx.len = 20;
    reorder_push(r, static_cast<uint16_t>(sn), rx, sink, nullptr);
}

std::vector<unsigned> took() {
    std::vector<unsigned> v;
    v.swap(g_out);
    return v;
}

using V = std::vector<unsigned>;

void order() {
    auto r = std::make_unique<Reorder>();
    reorder_start(*r, 10);
    push(*r, 10);
    CHECK(took() == V({10}));
    push(*r, 12), push(*r, 13);
    CHECK(took().empty());
    push(*r, 12); /* again */
    push(*r, 11);
    CHECK(took() == V({11, 12, 13}));
    push(*r, 11); /* behind the window */
    CHECK(took().empty());
}

void window() {
    auto r = std::make_unique<Reorder>();
    reorder_start(*r, 4090); /* the numbers wrap at 4096 */
    push(*r, 4092), push(*r, 2);
    CHECK(took().empty());
    push(*r, 10); /* past the window, which now starts at 4091: that one is still waited for */
    CHECK(took().empty());
    push(*r, 30); /* far past it: everything held, in order */
    CHECK(took() == V({4092, 2, 10}));
    for (unsigned sn = 15; sn < 30; ++sn)
        push(*r, sn);
    const V got = took();
    CHECK(got.size() == 16 && got.front() == 15 && got.back() == 30);
}

void timeout() {
    auto r = std::make_unique<Reorder>();
    reorder_start(*r, 0);
    push(*r, 2), push(*r, 5);
    reorder_age(*r, kReorderWaitMs - 1, sink, nullptr);
    CHECK(took().empty());
    reorder_age(*r, 1, sink, nullptr); /* the hole is given up */
    CHECK(took() == V({2}));
    reorder_age(*r, kReorderWaitMs, sink, nullptr);
    CHECK(took() == V({5}));
    push(*r, 6);
    CHECK(took() == V({6}));
    push(*r, 8);
    reorder_stop(*r, sink, nullptr);
    CHECK(took() == V({8}) && !r->active);
}

void frames() {
    const uint8_t own[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0, 0, 0, 0, 2};
    std::vector<uint8_t> f(24, 0);
    f[0] = 0xd0;
    std::memcpy(&f[4], own, 6);
    std::memcpy(&f[10], ap, 6);
    std::memcpy(&f[16], ap, 6);
    /* ADDBA request: dialog 7, immediate, A-MSDU, TID 0, 64 buffers, start 0x123 */
    const std::vector<uint8_t> body = {3, 0, 7, 0x03, 0x10, 0, 0, 0x30, 0x12};
    std::vector<uint8_t> a = f;
    a.insert(a.end(), body.begin(), body.end());
    const wlan::MgmtInfo m = wlan::parse_mgmt(a.data(), a.size(), own, ap);
    CHECK(m.kind == wlan::Mgmt::kAddba && m.dialog == 7 && m.tid == 0 && m.size == 64 && m.ssn == 0x123);
    for (size_t n = 0; n < a.size(); ++n) { /* cut short: nothing */
        const std::vector<uint8_t> part(a.begin(), a.begin() + n);
        CHECK(wlan::parse_mgmt(part.data(), n, own, ap).kind == wlan::Mgmt::kNone);
    }
    /* management frames may carry an HT control field (the order bit): the body starts four bytes later */
    std::vector<uint8_t> h = f;
    h[1] |= 0x80;
    h.insert(h.end(), {0x11, 0x22, 0x33, 0x44});
    h.insert(h.end(), body.begin(), body.end());
    const wlan::MgmtInfo y = wlan::parse_mgmt(h.data(), h.size(), own, ap);
    CHECK(y.kind == wlan::Mgmt::kAddba && y.dialog == 7 && y.ssn == 0x123);
    for (size_t n = 0; n < h.size(); ++n) {
        const std::vector<uint8_t> part(h.begin(), h.begin() + n);
        CHECK(wlan::parse_mgmt(part.data(), n, own, ap).kind == wlan::Mgmt::kNone);
    }
    std::vector<uint8_t> d = f;
    d.insert(d.end(), {3, 2, 0x00, 0x50, 39, 0}); /* DELBA, TID 5 */
    const wlan::MgmtInfo x = wlan::parse_mgmt(d.data(), d.size(), own, ap);
    CHECK(x.kind == wlan::Mgmt::kDelba && x.tid == 5 && !x.initiator);
    d[27] = 0x58; /* the sender began the session */
    CHECK(wlan::parse_mgmt(d.data(), d.size(), own, ap).initiator);
    uint8_t out[wlan::kMgmtMax];
    const uint32_t n = wlan::build_addba_response(out, own, ap, 7, 0, 0, 16);
    CHECK(n == 33 && out[0] == 0xd0 && out[24] == 3 && out[25] == 1 && out[26] == 7 && !out[27] && !out[28]);
    CHECK((out[29] | out[30] << 8) == (2 | 16 << 6) && !out[31] && !out[32]);
}

/* Our own session: the request and the answer to it. */
void originator() {
    const uint8_t own[6] = {2, 0, 0, 0, 0, 1}, ap[6] = {2, 0, 0, 0, 0, 2};
    uint8_t out[wlan::kMgmtMax];
    const uint32_t n = wlan::build_addba_request(out, own, ap, 9, 0, 64, 0xabc);
    CHECK(n == 33 && out[0] == 0xd0 && !std::memcmp(out + 4, ap, 6) && !std::memcmp(out + 10, own, 6));
    CHECK(out[24] == 3 && out[25] == 0 && out[26] == 9);
    CHECK((out[27] | out[28] << 8) == (2 | 64 << 6) && !out[29] && !out[30]); /* immediate, no A-MSDU */
    CHECK((out[31] | out[32] << 8) == 0xabc << 4);

    std::vector<uint8_t> a(24, 0);
    a[0] = 0xd0;
    std::memcpy(&a[4], own, 6);
    std::memcpy(&a[10], ap, 6);
    std::memcpy(&a[16], ap, 6);
    a.insert(a.end(), {3, 1, 9, 0, 0, 0x02, 0x10, 0, 0}); /* accepted, immediate, TID 0, 64 buffers */
    wlan::MgmtInfo m = wlan::parse_mgmt(a.data(), a.size(), own, ap);
    CHECK(m.kind == wlan::Mgmt::kAddbaAnswer && m.dialog == 9 && !m.status && m.tid == 0 && m.size == 64 &&
          m.immediate);
    for (size_t k = 0; k < a.size(); ++k) {
        const std::vector<uint8_t> part(a.begin(), a.begin() + k);
        CHECK(wlan::parse_mgmt(part.data(), k, own, ap).kind == wlan::Mgmt::kNone);
    }
    a[27] = 37, a[29] = 0x00;
    m = wlan::parse_mgmt(a.data(), a.size(), own, ap);
    CHECK(m.status == 37 && !m.immediate);

    /* what we offer for receiving: as before, or 64 KiB with Linux's spacing on either band */
    wlan::Bss b{};
    b.ht = b.wmm = true;
    const auto ampdu = [&](uint8_t band, bool large) {
        b.band = band;
        uint8_t f[wlan::kMgmtMax];
        const uint32_t len = wlan::build_assoc(f, own, b, true, large);
        for (uint32_t at = 24 + 4; at + 2 <= len; at += 2u + f[at + 1])
            if (f[at] == 45) return f[at + 4];
        return uint8_t{0xff};
    };
    CHECK(ampdu(wlan::kBand5g, false) == 0x12 && ampdu(wlan::kBand2g, false) == 0x12);
    CHECK(ampdu(wlan::kBand5g, true) == 0x03 && ampdu(wlan::kBand2g, true) == 0x0f);
}

void wide_window() {
    auto r = std::make_unique<Reorder>();
    reorder_start(*r, 0, kBaSlots);
    for (uint16_t sn = 1; sn < kBaSlots; ++sn)
        push(*r, sn);
    CHECK(took().empty() && r->held == kBaSlots - 1 && !r->missed);
    push(*r, 0);
    CHECK(took().size() == kBaSlots && !r->held);
    push(*r, kBaSlots + 1); /* one missing again */
    push(*r, 2 * kBaSlots); /* a window further: the start moves, nothing held is lost */
    CHECK(took().size() == 1 && r->held == 1 && r->head == kBaSlots + 2 && r->missed >= 1);
    reorder_stop(*r, sink, nullptr);
    took();
}

/* The firmware's block-ack event (0x2c): tags with their length, nothing read past the end. */
void offload() {
    const std::vector<uint8_t> body = {0, 0, 0,  0, /* padding */
                                       0, 0, 16, 0, 1, 0, 64, 0, 0,    0,    0x30, 0x12,
                                       7, 0, 0,  0,              /* RX ADDBA: from 0x123, dialog 7 */
                                       9, 0, 4,  0,              /* a tag we do not know */
                                       1, 0, 8,  0, 1, 0, 6,  0, /* RX DELBA of TID 6 */
                                       2, 0, 12, 0, 1, 0, 32, 0, 0x45, 0x03, 5,    0}; /* TX ADDBA of TID 5 */
    uint32_t at = 0;
    BaEvent e{};
    CHECK(next_ba_event(body.data(), body.size(), at, e));
    CHECK(e.news == BaNews::kRxAdd && e.wlan == 1 && e.window == 64 && e.ssn == 0x123 && e.dialog == 7 &&
          !e.tid);
    CHECK(next_ba_event(body.data(), body.size(), at, e));
    CHECK(e.news == BaNews::kRxDelete && e.wlan == 1 && e.tid == 6);
    CHECK(next_ba_event(body.data(), body.size(), at, e));
    CHECK(e.news == BaNews::kTxAdd && e.window == 32 && e.ssn == 0x345 && e.tid == 5);
    CHECK(!next_ba_event(body.data(), body.size(), at, e));
    for (size_t n = 0; n <= body.size(); ++n) { /* cut anywhere: only whole tags */
        const std::vector<uint8_t> part(body.begin(), body.begin() + n);
        uint32_t k = 0, found = 0;
        while (next_ba_event(part.data(), n, k, e))
            ++found;
        CHECK(found == (n >= body.size() ? 3u : n >= 32 ? 2u : n >= 20 ? 1u : 0u));
    }
    for (const uint8_t length : {0, 3, 13, 200}) { /* a length that cannot be, or too short for its tag */
        std::vector<uint8_t> bad(body.begin(), body.begin() + 20);
        bad[6] = length;
        uint32_t k = 0;
        CHECK(!next_ba_event(bad.data(), bad.size(), k, e));
    }
}

/* What the worker reports: frames that had to wait, repetitions, numbers given up. */
void counters() {
    auto r = std::make_unique<Reorder>();
    reorder_start(*r, 0);
    push(*r, 0), push(*r, 2), push(*r, 2), push(*r, 1), push(*r, 0);
    CHECK(r->reordered == 1 && r->stale == 2 && !r->missed);
    push(*r, 5); /* 3 and 4 never come */
    reorder_age(*r, kReorderWaitMs, sink, nullptr);
    CHECK(r->reordered == 2 && r->missed == 2);
    push(*r, 100); /* a jump: 6 to 84 are given up at once */
    CHECK(r->missed == 2 + 79);
    reorder_start(*r, 200); /* a new session counts on */
    CHECK(r->reordered == 3 && r->stale == 2 && r->missed == 81);
    took();
}

} // namespace

int main() {
    counters();
    order();
    window();
    timeout();
    frames();
    originator();
    wide_window();
    offload();
    std::puts("mt7925 ba: OK");
    return 0;
}
