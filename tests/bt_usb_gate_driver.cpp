/* Where mt7925_bt_usb.cpp publishes the gate phase (tests/test_bt_wlan_gate.py). The KPI, the xHCI driver and
 * the chip driver are stand-ins. kpi_IOCreateThread runs the new thread at once, up to its first sleep: the
 * order in which it preempts its creator. */
#include "bt_port_q8b.hpp"
#include "mt7925_bt_usb.hpp"
#include "vma2_kpi.hpp"

#include <csetjmp>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>

#define CHECK(e)                                                                                             \
    do {                                                                                                     \
        if (!(e)) {                                                                                          \
            std::printf("line %d: %s\n", __LINE__, #e);                                                      \
            std::exit(1);                                                                                    \
        }                                                                                                    \
    } while (0)

using malum::bt_wlan_gate::Bt;
namespace usb = malum::bt_usb;
namespace bt = malum::mt7925bt;

namespace {
std::jmp_buf g_parked;
bool g_thread_starts = true;
bt::Fault g_result = bt::Fault::kOk;
uint32_t g_bring_ups = 0u;
} // namespace

void kpi_IOSleep(unsigned int) {
    std::longjmp(g_parked, 1);
}
void *kpi_IOMallocData(size_t size) {
    return std::malloc(size);
}
malum::IOLock *kpi_IOLockAlloc() {
    static malum::IOLock lock;
    return &lock;
}
void kpi_IOLockLock(malum::IOLock *) {}
void kpi_IOLockUnlock(malum::IOLock *) {}
uintptr_t kpi_ml_static_ptovirt(uint64_t) {
    return 0u;
}
int kpi_PE_parse_boot_argn(const char *, void *out, int) {
    *static_cast<int *>(out) = 1;
    return 1;
}
void *kpi_IOCreateThread(malum::IOThreadFunc fn, void *arg) {
    static int thread;
    if (!g_thread_starts) return nullptr;
    if (!setjmp(g_parked)) fn(arg);
    return &thread;
}

namespace malum::bt::q8b {
const Host *connect(const Controller &) noexcept {
    return nullptr;
}
} // namespace malum::bt::q8b

namespace malum::xhci::raw {
bool alloc_page_locked(Page &) noexcept {
    return true;
}
void free_page_locked(Page &) noexcept {}
void lock(uint8_t) noexcept {}
void unlock(uint8_t) noexcept {}
bool online_locked(uint8_t) noexcept {
    return true;
}
bool configure_locked(const Device &, const Endpoint *, uint32_t) noexcept {
    return true;
}
bool control_locked(uint8_t, uint8_t, uint8_t, uint8_t, uint16_t, uint16_t, uint16_t, uint8_t *,
                    uint32_t *) noexcept {
    return false;
}
void queue_locked(uint8_t, uint8_t, uint8_t, Ring &, uint64_t, uint32_t) noexcept {}
} // namespace malum::xhci::raw

namespace malum::mt7925bt {
void Driver::init(const Usb &, const bt::Host &) noexcept {
    up_ = false;
}
Fault Driver::bring_up(FirmwareFn) noexcept {
    CHECK(usb::gate_phase() == Bt::kBringingUp);
    ++g_bring_ups;
    up_ = g_result == Fault::kOk;
    return g_result;
}
Fault Driver::poll() noexcept {
    return Fault::kOk;
}
bool Driver::send(bt::Packet, const uint8_t *, size_t) noexcept {
    return false;
}
const char *fault_name(Fault) noexcept {
    return "";
}
Layout find_layout(const uint8_t *, uint32_t, LogFn, void *) noexcept {
    const Endpoint in{0x81, 1, 16, 0}, bulk_in{0x82, 0, 512, 0}, bulk_out{0x02, 0, 512, 0};
    return {true, 0, in, bulk_in, bulk_out};
}
bool known_device(uint16_t, uint16_t) noexcept {
    return true;
}
bool parse_fw_place(const uint8_t *, uint64_t &, size_t &) noexcept {
    return false;
}
bool file_is(const char *, const char *) noexcept {
    return false;
}
} // namespace malum::mt7925bt

namespace {

void attach() {
    usb::offer_locked({0, 2, 3, 0, 0, 0}, 0x0e8d, 0x7925, nullptr, 0u);
}

void off_without_a_thread() {
    g_thread_starts = false;
    usb::prepare();
    usb::start();
    CHECK(usb::gate_phase() == Bt::kOff);
}
void no_device_yet() {
    usb::prepare();
    CHECK(usb::gate_phase() == Bt::kOff);
    usb::start();
    CHECK(usb::gate_phase() == Bt::kNoDevice);
}
/* The controller enumerated before start(): the thread is done before its creator runs on. */
void start_keeps(bt::Fault result, Bt want) {
    g_result = result;
    usb::prepare();
    attach();
    usb::start();
    CHECK(g_bring_ups == 1u);
    CHECK(usb::gate_phase() == want);
}
void up_is_not_overwritten() {
    start_keeps(bt::Fault::kOk, Bt::kUp);
}
void failed_is_not_overwritten() {
    start_keeps(bt::Fault::kWmtPoll, Bt::kFailed);
}

} // namespace

int main(int argc, char **argv) {
    const std::map<std::string, void (*)()> scenarios = {
        {"off_without_a_thread", off_without_a_thread},
        {"no_device_yet", no_device_yet},
        {"up_is_not_overwritten", up_is_not_overwritten},
        {"failed_is_not_overwritten", failed_is_not_overwritten},
    };
    if (argc != 2 || !scenarios.count(argv[1])) return 2;
    scenarios.at(argv[1])();
    std::printf("%s PASS\n", argv[1]);
    return 0;
}
