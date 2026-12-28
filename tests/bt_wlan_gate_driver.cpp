/* Scenarios for malum-kext/bt_wlan_gate.hpp (tests/test_bt_wlan_gate.py). The gate is pure logic, so these
 * run on the host with no kernel and no fake device: they drive decide() and why() directly. */
#include "bt_wlan_gate.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

using namespace malum::bt_wlan_gate;

#define CHECK(e)                                                                                             \
    do {                                                                                                     \
        if (!(e)) {                                                                                          \
            std::printf("line %d: %s\n", __LINE__, #e);                                                      \
            std::exit(1);                                                                                    \
        }                                                                                                    \
    } while (0)

namespace {

/* malum_bt unset or the thread never started: WLAN must not wait at all. */
void bt_off_starts_now() {
    CHECK(decide(Bt::kOff, 0) == Go::kStart);
    CHECK(decide(Bt::kOff, kNoDeviceUs * 2) == Go::kStart);
    CHECK(decide(Bt::kOff, 1ull << 40) == Go::kStart);
}

/* The controller never enumerates: WLAN waits, but only up to the bound, then starts anyway. */
void no_device_waits_then_starts() {
    CHECK(decide(Bt::kNoDevice, 0) == Go::kWait);
    CHECK(decide(Bt::kNoDevice, kNoDeviceUs - 1) == Go::kWait);
    CHECK(decide(Bt::kNoDevice, kNoDeviceUs) == Go::kStart);
    CHECK(decide(Bt::kNoDevice, kNoDeviceUs + 1000) == Go::kStart);
}

/* The download is running: WLAN waits for it to end, with a safety valve above the longest seen download. */
void bringing_up_waits_then_starts() {
    CHECK(decide(Bt::kBringingUp, 0) == Go::kWait);
    CHECK(decide(Bt::kBringingUp, kBringUpUs - 1) == Go::kWait);
    CHECK(decide(Bt::kBringingUp, kBringUpUs) == Go::kStart);
    CHECK(decide(Bt::kBringingUp, kBringUpUs + 1000) == Go::kStart);
}

/* Bluetooth gave up: WLAN starts at once, however long it has waited. */
void failed_starts_now() {
    CHECK(decide(Bt::kFailed, 0) == Go::kStart);
    CHECK(decide(Bt::kFailed, kNoDeviceUs * 2) == Go::kStart);
}

/* "Up" is followed by a short rest: a controller that re-enumerates shows up again within it. */
void up_rests_then_starts() {
    CHECK(decide(Bt::kUp, 0) == Go::kWait);
    CHECK(decide(Bt::kUp, kUpRestUs - 1) == Go::kWait);
    CHECK(decide(Bt::kUp, kUpRestUs) == Go::kStart);
}

/* wait() against a scripted Bluetooth side: the phase is a function of the time since the WLAN side came. */
constexpr uint64_t kStepUs = 50000u, kSecond = 1000000u;
Outcome run(Bt (*script)(uint64_t)) {
    uint64_t t = 0u;
    return wait([&] { return script(t); }, [&] { return t; },
                [&] {
                    t += kStepUs;
                    CHECK(t < 100 * kSecond); /* the gate must always open */
                });
}

void wait_passes_when_bluetooth_is_off() {
    const Outcome o = run([](uint64_t) { return Bt::kOff; });
    CHECK(o.bt == Bt::kOff && o.waited_us == 0u);
}
void wait_rests_after_up() {
    const Outcome o = run([](uint64_t t) { return t < 2 * kSecond ? Bt::kBringingUp : Bt::kUp; });
    CHECK(o.bt == Bt::kUp && o.waited_us == 2 * kSecond + kUpRestUs);
}
/* The device reappears during the rest: the second bring-up is waited for as well. */
void wait_covers_a_second_bring_up() {
    const Outcome o = run([](uint64_t t) {
        return t < kSecond / 2 ? Bt::kUp : t < 2 * kSecond ? Bt::kBringingUp : Bt::kUp;
    });
    CHECK(o.bt == Bt::kUp && o.waited_us == 2 * kSecond + kUpRestUs);
}
/* A late controller: the bring-up gets its own time limit, not what the search left over. */
void wait_times_each_phase_on_its_own() {
    const Outcome o = run([](uint64_t t) {
        return t < 15 * kSecond ? Bt::kNoDevice : t < 17 * kSecond ? Bt::kBringingUp : Bt::kFailed;
    });
    CHECK(o.bt == Bt::kFailed && o.waited_us == 17 * kSecond);
}
/* Phases that keep changing must not hold WLAN for ever. */
void wait_is_bounded_overall() {
    const Outcome o = run([](uint64_t t) { return (t / (kSecond / 2)) % 2 ? Bt::kUp : Bt::kBringingUp; });
    CHECK(o.waited_us == kMaxWaitUs);
}

/* The no-device bound is the Bluetooth thread's own give-up, the bring-up limit sits above the longest
 * bring-up the board log shows (5.2 s), and the rest after "up" is a short pause. */
void limits_are_justified() {
    CHECK(kNoDeviceUs == 20000000ull); /* kNoChipUs in mt7925_bt_usb.cpp */
    CHECK(kBringUpUs > 5220000ull);    /* longest bring-up seen */
    CHECK(kBringUpUs < kNoDeviceUs);
    CHECK(kUpRestUs > 0 && kUpRestUs < kBringUpUs);
    CHECK(kMaxWaitUs == kNoDeviceUs + kBringUpUs);
}

/* Every phase gets a non-empty, distinct reason for the log. */
void why_names_every_phase() {
    const Bt phases[] = {Bt::kOff, Bt::kNoDevice, Bt::kBringingUp, Bt::kUp, Bt::kFailed};
    const char *seen[5] = {};
    for (const Bt b : phases) {
        const char *w = why(b);
        CHECK(w != nullptr);
        CHECK(w[0] != '\0');
        for (const char *s : seen)
            if (s) CHECK(std::strcmp(s, w) != 0);
        /* remember it by position so the distinctness check above stays O(n^2) but tiny */
        for (const char *&s : seen)
            if (!s) {
                s = w;
                break;
            }
    }
}

} // namespace

int main(int argc, char **argv) {
    const std::map<std::string, void (*)()> scenarios = {
        {"bt_off_starts_now", bt_off_starts_now},
        {"no_device_waits_then_starts", no_device_waits_then_starts},
        {"bringing_up_waits_then_starts", bringing_up_waits_then_starts},
        {"failed_starts_now", failed_starts_now},
        {"up_rests_then_starts", up_rests_then_starts},
        {"limits_are_justified", limits_are_justified},
        {"why_names_every_phase", why_names_every_phase},
        {"wait_passes_when_bluetooth_is_off", wait_passes_when_bluetooth_is_off},
        {"wait_rests_after_up", wait_rests_after_up},
        {"wait_covers_a_second_bring_up", wait_covers_a_second_bring_up},
        {"wait_times_each_phase_on_its_own", wait_times_each_phase_on_its_own},
        {"wait_is_bounded_overall", wait_is_bounded_overall},
    };
    if (argc != 2 || !scenarios.count(argv[1])) return 2;
    scenarios.at(argv[1])();
    std::printf("%s PASS\n", argv[1]);
    return 0;
}
