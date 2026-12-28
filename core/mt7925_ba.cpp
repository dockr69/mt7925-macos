/* See mt7925_ba.hpp. */
#include "mt7925_ba.hpp"

namespace malum::mt7925 {

namespace {

constexpr uint16_t kSnMask = 0xfff, kSnHalf = 0x800;

uint16_t ahead(uint16_t sn, uint16_t head) noexcept {
    return static_cast<uint16_t>((sn - head) & kSnMask);
}

/* Moves the window on by one, handing over the frame at its start if it is there. */
void advance(Reorder &r, ReorderSink sink, void *context) noexcept {
    Reorder::Slot &s = r.slot[r.head % kBaSlots];
    r.head = static_cast<uint16_t>((r.head + 1u) & kSnMask);
    if (!s.used) {
        ++r.missed;
        return;
    }
    s.used = false;
    --r.held;
    if (sink) sink(context, s.rx);
}

void in_order(Reorder &r, ReorderSink sink, void *context) noexcept {
    while (r.held && r.slot[r.head % kBaSlots].used)
        advance(r, sink, context);
}

} // namespace

bool next_ba_event(const uint8_t *body, uint32_t len, uint32_t &at, BaEvent &out) noexcept {
    const auto half = [body](uint32_t i) { return static_cast<uint16_t>(body[i] | body[i + 1] << 8); };
    if (!at) at = 4;
    while (at < len && len - at >= 4) {
        const uint32_t tag = half(at), n = half(at + 2), start = at;
        /* up to the last field read of each tag */
        const uint32_t need = tag == 0 ? 16 : tag == 1 ? 8 : tag == 2 ? 11 : 4;
        if (n < need || n > len - at) return false;
        at += n;
        if (tag > 2) continue;
        out = {};
        out.news = static_cast<BaNews>(tag);
        out.wlan = half(start + 4);
        if (tag == 1) {
            out.tid = body[start + 6];
            return true;
        }
        out.window = half(start + 6);
        if (tag == 0) {
            out.ssn = static_cast<uint16_t>(half(start + 10) >> 4); /* as the ADDBA request carries it */
            out.dialog = body[start + 12];
            out.tid = body[start + 13];
        } else {
            out.ssn = half(start + 8) & 0xfffu;
            out.tid = body[start + 10];
        }
        return true;
    }
    return false;
}

void reorder_start(Reorder &r, uint16_t ssn, uint16_t window) noexcept {
    r.window = static_cast<uint16_t>(window && window <= kBaSlots ? window : kBaWindow);
    r.active = true;
    r.head = ssn & kSnMask;
    r.held = r.waited_ms = 0;
    for (auto &s : r.slot)
        s.used = false;
}

void reorder_push(Reorder &r, uint16_t sn, const RxFrame &rx, ReorderSink sink, void *context) noexcept {
    if (!r.active || rx.len > kBaFrameBytes) return;
    sn &= kSnMask;
    uint16_t d = ahead(sn, r.head);
    if (d >= kSnHalf) { /* behind the window: a repetition */
        ++r.stale;
        return;
    }
    if (d >= r.window) { /* past it: the window ends at this frame */
        const uint16_t start = static_cast<uint16_t>((sn - r.window + 1u) & kSnMask);
        for (uint32_t i = 0; i < r.window && r.held && r.head != start; ++i)
            advance(r, sink, context);
        if (!r.held || ahead(sn, r.head) >= r.window) {
            r.missed += ahead(start, r.head);
            r.head = start;
        }
    }
    Reorder::Slot &s = r.slot[sn % kBaSlots];
    if (s.used) {
        ++r.stale;
        return;
    }
    if (sn != r.head) ++r.reordered;
    s.rx = rx;
    for (uint32_t i = 0; i < rx.len; ++i)
        s.data[i] = rx.data[i];
    s.rx.data = s.data;
    s.used = true;
    ++r.held;
    in_order(r, sink, context);
}

void reorder_age(Reorder &r, uint32_t elapsed_ms, ReorderSink sink, void *context) noexcept {
    if (!r.active || !r.held) {
        r.waited_ms = 0;
        return;
    }
    r.waited_ms += elapsed_ms;
    if (r.waited_ms < kReorderWaitMs) return;
    r.waited_ms = 0;
    for (uint32_t i = 0; i < r.window && !r.slot[r.head % kBaSlots].used; ++i)
        advance(r, sink, context);
    in_order(r, sink, context);
}

void reorder_drop(Reorder &r) noexcept {
    for (auto &s : r.slot)
        s.used = false;
    r.held = r.waited_ms = 0;
}

void reorder_stop(Reorder &r, ReorderSink sink, void *context) noexcept {
    if (!r.active) return;
    for (uint32_t i = 0; i < r.window && r.held; ++i)
        advance(r, sink, context);
    r.active = false;
}

} // namespace malum::mt7925
