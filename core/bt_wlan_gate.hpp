#pragma once
/* The gate between the Bluetooth and the WLAN bring-up on the MT7925 combo chip. The board log
 * (q8b-ws9-20261224-083437) shows every Bluetooth bring-up failure with a WLAN WFSYS reset landing inside the
 * Bluetooth firmware download. The WLAN bring-up therefore waits here until Bluetooth is done. No kernel calls
 * and no I/O, so the host tests (tests/test_bt_wlan_gate.py) drive it directly. The shared phase is published
 * by the Bluetooth thread and read by the WLAN thread (mt7925_bt_usb.hpp). */
#include <stdint.h>

namespace malum::bt_wlan_gate {

/* What the Bluetooth side is doing, as the WLAN side sees it. */
enum class Bt : uint8_t {
    kOff = 0,        /* malum_bt not set, or the Bluetooth thread never started */
    kNoDevice = 1,   /* thread running, the USB controller has not appeared yet */
    kBringingUp = 2, /* controller appeared, its firmware download is running */
    kUp = 3,         /* controller up; it may still re-enumerate */
    kFailed = 4,     /* bring-up failed */
};

enum class Go : uint8_t {
    kWait = 0,  /* keep waiting for Bluetooth */
    kStart = 1, /* Bluetooth is done or out of time: WLAN may start */
};

/* How long the WLAN side waits, in microseconds.
 * kNoDeviceUs is the Bluetooth thread's own give-up (kNoChipUs, mt7925_bt_usb.cpp). kBringUpUs only guards
 * against a download that never ends: a silent chip ends it in the driver's 5 s WMT timeout, and the longest
 * bring-up in the log took 5220 ms. kUpRestUs covers a controller that re-enumerates right after "up": its new
 * bring-up then holds the gate again. The log has no such case, so the length is an estimate, not a
 * measurement. kMaxWaitUs ends the wait when the phases keep changing. */
constexpr uint64_t kNoDeviceUs = 20000000ull;
constexpr uint64_t kBringUpUs = 10000000ull;
constexpr uint64_t kUpRestUs = 1000000ull;
constexpr uint64_t kMaxWaitUs = kNoDeviceUs + kBringUpUs;

/* Whether the WLAN bring-up may start, given the Bluetooth phase and how long the WLAN side has been in it. */
inline Go decide(Bt bt, uint64_t waited_us) noexcept {
    switch (bt) {
    case Bt::kOff:
    case Bt::kFailed:
        return Go::kStart;
    case Bt::kUp:
        return waited_us >= kUpRestUs ? Go::kStart : Go::kWait;
    case Bt::kNoDevice:
        return waited_us >= kNoDeviceUs ? Go::kStart : Go::kWait;
    case Bt::kBringingUp:
        return waited_us >= kBringUpUs ? Go::kStart : Go::kWait;
    }
    return Go::kStart; /* an out-of-range phase must not wedge the WLAN thread */
}

/* A short reason for the log: why the WLAN bring-up starts in this phase. */
inline const char *why(Bt bt) noexcept {
    switch (bt) {
    case Bt::kOff:
        return "bluetooth off";
    case Bt::kNoDevice:
        return "no bluetooth device, time limit reached";
    case Bt::kBringingUp:
        return "bluetooth bring-up, time limit reached";
    case Bt::kUp:
        return "bluetooth up";
    case Bt::kFailed:
        return "bluetooth failed";
    }
    return "bluetooth done";
}

struct Outcome {
    Bt bt; /* the phase the gate opened in */
    uint64_t waited_us;
};

/* Polls phase() until decide() lets the WLAN side go; every new phase gets a clock of its own. now() is in
 * microseconds, sleep() waits between two looks. */
template <class Phase, class Now, class Sleep> Outcome wait(Phase phase, Now now, Sleep sleep) noexcept {
    const uint64_t entered = now();
    uint64_t since = entered;
    Bt last = phase();
    for (;;) {
        const Bt cur = phase();
        const uint64_t t = now();
        if (cur != last) {
            last = cur;
            since = t;
        }
        if (decide(cur, t - since) == Go::kStart || t - entered >= kMaxWaitUs) return {cur, t - entered};
        sleep();
    }
}

} // namespace malum::bt_wlan_gate
