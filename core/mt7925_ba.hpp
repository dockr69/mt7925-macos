#pragma once
/* Receiving an 802.11n block-ack session: the access point aggregates frames, the card acknowledges them one by one
 * and hands them over as they arrive, so the host puts them back in order. A frame the access point repeats carries
 * an older packet number than frames already here, so the order is restored before the replay check.
 * One session, TID 0; other TIDs are declined. Pure: host-tested. */
#include <stdint.h>

#include "mt7925_rx.hpp"

namespace malum::mt7925 {

inline constexpr uint32_t kBaWindow = 16;       /* half the card's small receive ring */
inline constexpr uint32_t kBaSlots = 64;        /* the window with the large ring */
inline constexpr uint32_t kReorderWaitMs = 100; /* a missing frame is given up after this */
inline constexpr uint32_t kBaFrameBytes = 1600; /* an Ethernet frame */

struct Reorder {
    bool active;
    uint16_t head;   /* the next sequence number expected */
    uint16_t window; /* of this session, at most kBaSlots */
    uint32_t held, waited_ms;
    /* over all sessions: frames that came ahead of their turn, repetitions dropped, numbers given up */
    uint32_t reordered, stale, missed;
    struct Slot {
        bool used;
        RxFrame rx; /* data points at the copy */
        uint8_t data[kBaFrameBytes];
    } slot[kBaSlots]; /* by sequence number modulo kBaSlots */
};

/* What the firmware tells about block acks it has heard: UNI_EVENT_ID_BA_OFFLOAD (0x2c), as MediaTek's gen4m
 * names it. It keeps the action frames themselves. The body: four bytes, then tags with a length each. */
enum class BaNews : uint8_t { kRxAdd, kRxDelete, kTxAdd };
struct BaEvent {
    BaNews news;
    uint16_t wlan, window, ssn; /* ssn: a sequence number; no window or ssn with kRxDelete */
    uint8_t tid, dialog;        /* dialog: with kRxAdd only */
};
/* The next tag from `at` on (0 at first); false at the end or where the lengths stop adding up. */
bool next_ba_event(const uint8_t *body, uint32_t len, uint32_t &at, BaEvent &out) noexcept;

using ReorderSink = void (*)(void *context, const RxFrame &rx);

void reorder_start(Reorder &r, uint16_t ssn, uint16_t window = kBaWindow) noexcept;
/* Takes the frame numbered `sn` (12 bits); what is now in order leaves through `sink`, during this call. */
void reorder_push(Reorder &r, uint16_t sn, const RxFrame &rx, ReorderSink sink, void *context) noexcept;
/* `elapsed_ms` passed: after kReorderWaitMs with frames held, the first gap is skipped. */
void reorder_age(Reorder &r, uint32_t elapsed_ms, ReorderSink sink, void *context) noexcept;
/* Forgets what is held; the session and the number expected next stay. */
void reorder_drop(Reorder &r) noexcept;
/* Ends the session; what is held comes out in order. A null sink drops it. */
void reorder_stop(Reorder &r, ReorderSink sink, void *context) noexcept;

} // namespace malum::mt7925
