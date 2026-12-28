/* Host test for the Q8B native Wi-Fi worker (malum-kext/q8b_wifi_native.cpp), step 1 of
 * docs/research/2026-12-24-q8b-wifi-native-plan.md: registration order, a failure in every step
 * (nothing stays half-registered and the boot goes on), jobs queued before the worker starts, and
 * the radio-off/on acknowledgement. The worker itself is compiled in against stubbed KPIs and a fake
 * start_mac80211_service; the real ScanEvents and WCL beacon writer are linked in unchanged. Each
 * scenario runs as its own process because the worker polls forever by design. */

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <vector>

#include "vma2_kpi.hpp"

/* The kernel resolves these two data symbols through the linker script (vma2_kpi_addrs.ld); the host
 * test completes the opaque types and gives them stand-ins so the inline DeviceTree read links. The
 * worker translation unit only ever sees the forward declarations, so there is a single definition. */
namespace malum {
struct OSMetaClass {
    uint64_t storage[4];
};
struct IOLock {
    std::mutex m;
};
} // namespace malum
extern "C" const malum::OSMetaClass kpi_gMetaClass_OSData{};
extern "C" const malum::IORegistryPlane *const kpi_gIODTPlane = nullptr;

#include "q8b_wifi_native.hpp"
#include "q8b_wifi_native_state.hpp"
#include "usb_mac.hpp"
#include "wifi_io80211_26b131.hpp"
#include "wifi_native_skywalk.hpp"
#include "wifi_native_registry.hpp"
#include "q8b_wifi_native_card.hpp"

namespace host {

#undef CHECK
#define CHECK(condition)                                                                                     \
    do {                                                                                                     \
        if (!(condition)) {                                                                                  \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                             \
            std::fflush(nullptr);                                                                            \
            std::_Exit(1);                                                                                   \
        }                                                                                                    \
    } while (false)

/* Stub-controlled state, set by each scenario before start_if_requested(). */
int g_boot_arg = -1;       /* value of malum_q8b_wifi; -1: the argument is absent */
int g_six_arg = -1;        /* value of malum_q8b_wifi_6g */
int g_ht_arg = -1;         /* value of malum_q8b_wifi_ht */
int g_wpa3_arg = -1;       /* value of malum_wifi_wpa3 */
int g_ap_arg = -1;
bool g_on_board = true;    /* the DeviceTree names an SC8280XP */
const char *g_serial = ""; /* the NVMe "Serial Number" */
bool g_lock_alloc_fail = false;
bool g_thread_create_fail = false;
bool g_reg_result = true;         /* what the fake start_mac80211_service returns */
bool g_scan_before_start = false; /* the fake queues a scan while registering */

std::atomic<int> g_threads_created{0};
std::atomic<int> g_alloc_count{0};
std::atomic<int> g_lock_freed{0};

/* What the fake start_mac80211_service saw at the moment of registration. */
malum::wifi_native::native::StationEndpoint *g_station_seen = nullptr;
uint8_t g_address_at_start[6]{};
bool g_radio_up_at_start = false;
malum::IOLock *g_lock_at_start = nullptr;
std::atomic<int> g_start_calls{0};

struct ScanEventRecord {
    void *context;
    uint32_t type;
    std::vector<uint8_t> payload;
    size_t count;
};
ScanEventRecord g_events[64];
std::thread::id g_worker;
std::deque<std::function<void()>> g_jobs; /* run by the worker thread when it sleeps */
std::mutex g_jobs_mutex;
std::atomic<int> g_event_count{0};
std::mutex g_events_mutex;
const void *g_dropped[8]{};
std::atomic<int> g_dropped_count{0};

/* Opaque fake objects: only ever handed back through the stubs below, never dereferenced. */
constexpr uintptr_t kFakeDict = 0x1001;
constexpr uintptr_t kFakeNvme = 0x1002;
constexpr uintptr_t kFakeString = 0x1003;
constexpr uintptr_t kFakeDtEntry = 0x1004;
constexpr uintptr_t kFakeOsData = 0x1005;
std::atomic<int> g_nvme_releases{0};

/* "Qualcomm SC8280XP", the name the loader's DeviceTree gives the SoC (q8b_pcie.hpp on_board). */
const char kSocName[] = "Qualcomm SC8280XP";

template <typename Pred> bool wait_for(Pred pred, int timeout_ms = 3000) {
    for (int waited = 0; waited < timeout_ms; waited += 5) {
        if (pred()) return true;
        usleep(5000);
    }
    return pred();
}

} // namespace host

/* ---- KPI stubs (extern "C" to match the declarations in vma2_kpi.hpp) ---- */

std::mutex g_klog_mutex;
std::vector<std::string> g_klog; /* every line, with its values filled in */

extern "C" void malum_darwin_iolog_tramp(const char *fmt, const uint64_t *args, size_t count) {
    uint64_t a[12] = {};
    for (size_t i = 0; i < count && i < 12; ++i)
        a[i] = args[i];
    char line[512];
    /* every argument is one 64-bit variadic slot, as on the target */
    std::snprintf(line, sizeof(line), fmt, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10],
                  a[11]);
    std::fprintf(stderr, "[klog] %s", line);
    std::lock_guard<std::mutex> guard(g_klog_mutex);
    g_klog.emplace_back(line);
}

/* How many log lines hold `part`. */
size_t logged(const std::string &part) {
    std::lock_guard<std::mutex> guard(g_klog_mutex);
    size_t n = 0;
    for (const std::string &line : g_klog)
        n += line.find(part) != std::string::npos;
    return n;
}

extern "C" void kpi_OSObject_release(const malum::OSObject *object) {
    if (object == reinterpret_cast<const malum::OSObject *>(host::kFakeNvme)) host::g_nvme_releases++;
}

struct IOSkywalkPacket {
    Bytes frame;
};

extern "C" void kpi_bzero(void *dst, size_t len) {
    std::memset(dst, 0, len);
}

extern "C" void *kpi_IOMallocData(size_t size) {
    host::g_alloc_count++;
    return std::malloc(size);
}

extern "C" malum::IOLock *kpi_IOLockAlloc(void) {
    if (host::g_lock_alloc_fail) return nullptr;
    return new malum::IOLock;
}

extern "C" void kpi_IOLockLock(malum::IOLock *lock) {
    lock->m.lock();
}

extern "C" void kpi_IOLockUnlock(malum::IOLock *lock) {
    lock->m.unlock();
}

extern "C" void kpi_IOLockFree(malum::IOLock *lock) {
    host::g_lock_freed++;
    delete lock;
}

extern "C" int kpi_PE_parse_boot_argn(const char *name, void *out, int max_len) {
    const int *value = !std::strcmp(name, "malum_q8b_wifi")      ? &host::g_boot_arg
                       : !std::strcmp(name, "malum_q8b_wifi_ht") ? &host::g_ht_arg
                       : !std::strcmp(name, "malum_q8b_wifi_6g") ? &host::g_six_arg
                       : !std::strcmp(name, "malum_wifi_wpa3")   ? &host::g_wpa3_arg
                       : !std::strcmp(name, "malum_q8b_wifi_ap") ? &host::g_ap_arg
                                                                 : nullptr;
    if (!value || *value < 0 || max_len < static_cast<int>(sizeof(int))) return 0;
    std::memcpy(out, value, sizeof(*value));
    return 1;
}

extern "C" void *kpi_IOCreateThread(malum::IOThreadFunc fn, void *arg) {
    if (host::g_thread_create_fail) return nullptr;
    host::g_threads_created++;
    std::thread thread(fn, arg);
    host::g_worker = thread.get_id();
    thread.detach();
    return reinterpret_cast<void *>(0x7e3);
}

extern "C" void kpi_IOExitThread(void) {}

extern "C" void kpi_IOSleep(unsigned int milliseconds) {
    if (std::this_thread::get_id() == host::g_worker) {
        std::function<void()> job;
        {
            std::lock_guard<std::mutex> guard(host::g_jobs_mutex);
            if (!host::g_jobs.empty()) {
                job = std::move(host::g_jobs.front());
                host::g_jobs.pop_front();
            }
        }
        if (job) job();
    }
    usleep(milliseconds * 1000u);
}

extern "C" int kpi_IOLockSleepDeadline(malum::IOLock *lock, void *, uint64_t, uint32_t) {
    kpi_IOLockUnlock(lock);
    kpi_IOSleep(1);
    kpi_IOLockLock(lock);
    return 0;
}

extern "C" void kpi_nanoseconds_to_absolutetime(uint64_t nanoseconds, uint64_t *result) {
    *result = nanoseconds;
}
extern "C" void *kpi_current_thread(void) {
    return nullptr;
}
extern "C" int kpi_thread_policy_set(void *, uint32_t, const uint32_t *, uint32_t) {
    return 0;
}

extern "C" void kpi_IODelay(unsigned) {}

std::atomic<uint64_t> g_clock_skip_us{0};

extern "C" void kpi_clock_get_uptime(uint64_t *out) {
    *out = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count()) +
           g_clock_skip_us * 1000u;
}

extern "C" void kpi_absolutetime_to_nanoseconds(uint64_t abstime, uint64_t *out) {
    *out = abstime;
}

extern "C" void kpi_read_random(void *buffer, uint32_t bytes) {
    for (uint32_t i = 0; i < bytes; ++i)
        static_cast<uint8_t *>(buffer)[i] = static_cast<uint8_t>(0x5c + 7 * i);
}

extern "C" malum::OSDictionary *kpi_IOService_serviceMatching(const char *, malum::OSDictionary *) {
    return reinterpret_cast<malum::OSDictionary *>(host::kFakeDict);
}

extern "C" malum::IOService *kpi_IOService_copyMatchingService(malum::OSDictionary *) {
    return reinterpret_cast<malum::IOService *>(host::kFakeNvme);
}

extern "C" const malum::OSObject *kpi_IORegistryEntry_getProperty(const void *self, const char *key) {
    if (self == reinterpret_cast<const void *>(host::kFakeNvme) && std::strcmp(key, "Serial Number") == 0)
        return reinterpret_cast<const malum::OSObject *>(host::kFakeString);
    if (self == reinterpret_cast<const void *>(host::kFakeDtEntry) &&
        std::strcmp(key, "product-soc-name") == 0)
        return reinterpret_cast<const malum::OSObject *>(host::kFakeOsData);
    return nullptr;
}

extern "C" const char *kpi_OSString_getCStringNoCopy(const malum::OSObject *) {
    return host::g_serial;
}

extern "C" const malum::OSObject *kpi_OSMetaClassBase_safeMetaCast(const malum::OSObject *me,
                                                                   const malum::OSMetaClass *) {
    return me;
}

extern "C" malum::IORegistryEntry *kpi_IORegistryEntry_fromPath(const char *, const malum::IORegistryPlane *,
                                                                char *, int *, malum::IORegistryEntry *) {
    return host::g_on_board ? reinterpret_cast<malum::IORegistryEntry *>(host::kFakeDtEntry) : nullptr;
}

extern "C" unsigned int kpi_OSData_getLength(const malum::OSObject *) {
    return static_cast<unsigned int>(sizeof(host::kSocName));
}

extern "C" const void *kpi_OSData_getBytesNoCopy(const malum::OSObject *) {
    return host::kSocName;
}

/* ---- the fake IO80211 registration path and WCL event sink (same namespace as the declarations) ---- */

namespace malum::wifi_native::native {

std::atomic<int> g_withdrawn{0}; /* and unavailable ones */
std::atomic<int> g_announced{0}; /* DRIVER_AVAILABLE events after the registration */

bool publish_mac80211_availability(bool available) noexcept {
    if (available) ++g_announced;
    else
        ++g_withdrawn;
    return true;
}

using host::ScanEventRecord;

bool start_mac80211_service(StationEndpoint &station) noexcept {
    host::g_start_calls++;
    host::g_station_seen = &station;
    std::memcpy(host::g_address_at_start, station.address, sizeof(host::g_address_at_start));
    host::g_radio_up_at_start = station.radio_up;
    host::g_lock_at_start = station.lock;
    static char pool, rx, tx;
    station.pool = reinterpret_cast<::IOSkywalkPacketBufferPool *>(&pool);
    station.rx = reinterpret_cast<::IOSkywalkRxCompletionQueue *>(&rx);
    station.tx = reinterpret_cast<::IOSkywalkTxCompletionQueue *>(&tx);
    station.accepting = true;
    if (host::g_scan_before_start) {
        /* the registry publishes the station and a scan request lands before the worker's first poll */
        kpi_IOLockLock(station.lock);
        station.scan_pending = true;
        kpi_IOLockUnlock(station.lock);
    }
    return host::g_reg_result;
}

void post_stock_scan_event(void *context, uint32_t type, ByteView payload) noexcept {
    std::lock_guard<std::mutex> guard(host::g_events_mutex);
    const int n = host::g_event_count.load();
    if (n < 64) {
        ScanEventRecord &record = host::g_events[n];
        record.context = context;
        record.type = type;
        record.payload.assign(payload.bytes, payload.bytes + payload.count);
        record.count = payload.count;
        host::g_event_count.store(n + 1);
    }
}

std::mutex g_packets_mutex;
std::vector<Bytes> g_delivered; /* what reached macOS */
std::vector<std::pair<const void *, PacketTransmission>> g_completed;

::IOSkywalkPacket *fill_skywalk_packet(::IOSkywalkPacketBufferPool &, ByteView frame) noexcept {
    return new ::IOSkywalkPacket{Bytes(frame.bytes, frame.bytes + frame.count)};
}

bool deliver_skywalk_packets(::IOSkywalkPacketBufferPool &, ::IOSkywalkRxCompletionQueue &,
                             ::IOSkywalkPacket *const *packets, unsigned count) noexcept {
    std::lock_guard<std::mutex> guard(g_packets_mutex);
    for (unsigned i = 0; i < count; ++i) {
        g_delivered.push_back(packets[i]->frame);
        delete packets[i];
    }
    return true;
}

PacketTransmission transmit_skywalk_packet(::IOSkywalkTxCompletionQueue &, ::IOSkywalkPacket &packet,
                                           SendFrame send, void *context) noexcept {
    const auto result = send && !packet.frame.empty()
                            ? send(context, {packet.frame.data(), packet.frame.size()})
                            : PacketTransmission::Dropped;
    if (result != PacketTransmission::Retry) {
        std::lock_guard<std::mutex> guard(g_packets_mutex);
        g_completed.push_back({&packet, result});
    }
    return result;
}

} // namespace malum::wifi_native::native

namespace host {

using malum::wifi_native::native::kMessageAssocComplete;
using malum::wifi_native::native::kMessageConnectComplete;
using malum::wifi_native::native::kMessageSetSsidComplete;
using malum::wifi_native::native::kWclScanDone;
using malum::wifi_native::native::StationEndpoint;

/* The MAC the worker must derive: the board serial with the "/wifi" tag, FNV-1a, locally administered. */
void expected_wifi_mac(uint8_t out[6], const char *serial) {
    uint8_t buf[64 + 5];
    size_t k = 0;
    for (; *serial && k < 64; ++serial)
        buf[k++] = static_cast<uint8_t>(*serial);
    const uint8_t tag[5] = {'/', 'w', 'i', 'f', 'i'};
    for (uint8_t c : tag)
        buf[k++] = c;
    malum::usb_mac::derive(buf, k, out);
}

void case_order() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_start_calls.load() == 1; }));
    /* the address is set before the registry reads it, and is a stable locally administered unicast
     * address derived from the board serial with the "/wifi" tag */
    uint8_t expected[6];
    expected_wifi_mac(expected, g_serial);
    for (int i = 0; i < 6; ++i)
        CHECK(g_address_at_start[i] == expected[i]);
    CHECK((g_address_at_start[0] & 0x02u) != 0u); /* locally administered */
    CHECK((g_address_at_start[0] & 0x01u) == 0u); /* unicast */
    /* the tag keeps it apart from the USB address derived from the same serial */
    uint8_t usb[6];
    malum::usb_mac::derive(reinterpret_cast<const uint8_t *>(g_serial), std::strlen(g_serial), usb);
    CHECK(std::memcmp(usb, g_address_at_start, 6) != 0);
    /* the radio is already "on" and the lock in place at the moment of publication */
    CHECK(g_radio_up_at_start);
    CHECK(g_lock_at_start != nullptr);
    CHECK(g_nvme_releases.load() == 1); /* the matched service is given back */
    std::puts("order: OK");
}

void case_off() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_start_calls.load() == 1; }));
    StationEndpoint *station = g_station_seen;
    /* the menu switches the radio off, the way the registry's power_requested does */
    kpi_IOLockLock(station->lock);
    station->radio_up = false;
    station->power_target = false;
    station->power_pending = true;
    station->leave_pending = true;
    kpi_IOLockUnlock(station->lock);
    /* the worker acknowledges: nothing is left pending and the menu keeps showing "off" */
    CHECK(wait_for([&] {
        kpi_IOLockLock(station->lock);
        const bool done = !station->power_pending && !station->leave_pending;
        kpi_IOLockUnlock(station->lock);
        return done;
    }));
    kpi_IOLockLock(station->lock);
    const bool up = station->radio_up;
    kpi_IOLockUnlock(station->lock);
    CHECK(!up);
    /* and back on */
    kpi_IOLockLock(station->lock);
    station->radio_up = true;
    station->power_target = true;
    station->power_pending = true;
    kpi_IOLockUnlock(station->lock);
    CHECK(wait_for([&] {
        kpi_IOLockLock(station->lock);
        const bool done = !station->power_pending;
        kpi_IOLockUnlock(station->lock);
        return done;
    }));
    std::puts("off: OK");
}

void case_scan() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    g_scan_before_start = true; /* a scan request lands while registering, before the worker's first poll */
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_event_count.load() > 0; }));
    CHECK(g_event_count.load() == 1); /* exactly one event: the empty scan-done, no beacon at all */
    const ScanEventRecord &record = g_events[0];
    CHECK(record.type == kWclScanDone);
    CHECK(record.count == 4);
    CHECK(record.payload[0] == 0 && record.payload[1] == 0 && record.payload[2] == 0 &&
          record.payload[3] == 0);
    CHECK(record.context == static_cast<void *>(&g_station_seen->wcl));
    std::puts("scan: OK");
}

/* A WPA2 join with one candidate access point, as macOS words it. */
void queue_join(StationEndpoint &station, const uint8_t *bssid) {
    std::memset(station.join_request, 0, sizeof(station.join_request));
    station.join_request[0x14] = 0x08; /* WPA2-PSK */
    station.join_request[0x1c] = 4;    /* SSID length */
    std::memcpy(station.join_request + 0x20, "test", 4);
    station.join_request[0x214] = 1; /* one candidate */
    std::memcpy(station.join_request + 0x218 + 4, bssid, 6);
    station.join_pending = true;
}

StationEndpoint *started() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_start_calls.load() == 1; }));
    return g_station_seen;
}

/* ---- scanning, with beacons on the fake card's air ---- */

using malum::wifi_native::native::kWclBeacon;
using malum::wifi_native::native::kWclBeaconHeaderBytes;
using malum::wifi_native::native::kWclBeaconIeMax;

const Bytes kPsk = element(48, rsn_body({2}));

void on_air(uint8_t who, const std::string &ssid, uint8_t channel, int dbm, const Bytes &extra = kPsk) {
    card::g_air.push_back({beacon(who, ssid, channel, true, extra), channel, dbm});
}

/* A scan request as macOS words it: the wanted channels (empty: all) and one name (empty: any). */
void queue_scan(StationEndpoint &station, const std::vector<std::pair<unsigned, unsigned>> &channels = {},
                const std::string &ssid = "") {
    kpi_IOLockLock(station.lock);
    std::memset(station.scan_request, 0, sizeof(station.scan_request));
    uint8_t *r = station.scan_request;
    r[0x40] = 1; /* active */
    std::memset(r + 0x14, 0xff, 6);
    r[0x54] = static_cast<uint8_t>(channels.size());
    for (size_t i = 0; i < channels.size(); ++i) {
        r[0x58 + 12 * i + 4] = static_cast<uint8_t>(channels[i].first);
        r[0x58 + 12 * i + 8] = static_cast<uint8_t>(channels[i].second); /* 0x08: 2.4 GHz, 0x10: 5 GHz */
        r[0x58 + 12 * i + 9] = static_cast<uint8_t>(channels[i].second >> 8); /* 0x2000: 6 GHz */
    }
    if (!ssid.empty()) {
        r[0x1318] = 1;
        r[0x131c + 4] = static_cast<uint8_t>(ssid.size());
        std::memcpy(r + 0x131c + 8, ssid.data(), ssid.size());
    }
    station.scan_pending = true;
    kpi_IOLockUnlock(station.lock);
}

uint32_t le(const std::vector<uint8_t> &v, size_t at, unsigned n = 4) {
    uint32_t x = 0;
    for (unsigned i = 0; i < n; ++i)
        x |= uint32_t(v[at + i]) << (8 * i);
    return x;
}

/* Waits for the scan's end and returns the status of "scan done", which must be the last and only one. */
uint32_t scan_end(int first = 0) {
    CHECK(wait_for([&] {
        std::lock_guard<std::mutex> guard(g_events_mutex);
        return g_event_count.load() > first && g_events[g_event_count.load() - 1].type == kWclScanDone;
    }));
    usleep(50000);
    int done = 0;
    for (int i = first; i < g_event_count.load(); ++i)
        done += g_events[i].type == kWclScanDone;
    CHECK(done == 1);
    return le(g_events[g_event_count.load() - 1].payload, 0);
}

bool running(StationEndpoint &station) {
    kpi_IOLockLock(station.lock);
    const bool on = station.scan_running;
    kpi_IOLockUnlock(station.lock);
    return on;
}

void case_channels() {
    StationEndpoint *station = started();
    CHECK(std::strcmp(station->channels.country, "00") == 0);
    CHECK(station->channels.count == 13 + 25);
    CHECK(station->channels.entries[0].chanspec == 0x1001);
    CHECK(station->channels.entries[0].flags == (0x08 | 0x02 | 0x80));
    CHECK(station->channels.entries[11].flags == (0x08 | 0x02)); /* 12: no transmit */
    CHECK(station->channels.entries[13].chanspec == 0xd024);
    CHECK(station->channels.entries[13 + 4].flags == (0x10 | 0x02 | 0x100)); /* 52: radar */
}

/* 6 GHz is offered up to channel 93, and scanned on its preferred channels unless a request names others. */
void case_six() {
    using namespace malum::wifi_native::native;
    g_six_arg = 1, g_ht_arg = 4, g_wpa3_arg = 1;
    StationEndpoint *station = started();
    CHECK(station->modes.six && !station->modes.eht);
    const auto &c = station->channels;
    CHECK(c.count == 13 + 25 + 24 && c.entries[38].chanspec == 0x5001 && c.entries[61].chanspec == 0x505d);
    CHECK(c.entries[38].flags == (0x2000 | 0x02));
    static uint8_t table[kChannelTableBytes + 1];
    table[kChannelTableBytes] = 0xaa;
    write_channel_table(c, table);
    CHECK(table[3200] == c.count && !table[3201] && table[3202] == '0' && table[3205] == 1);
    CHECK(table[kChannelTableBytes] == 0xaa);
    CHECK(table[0] == 1 && table[1] == 0x10 && table[6] == 1 && !table[7]); /* channel 1 at 2.4 GHz */
    CHECK(table[38 * 8] == 1 && table[38 * 8 + 1] == 0x50 && table[38 * 8 + 6] == 1 &&
          table[38 * 8 + 7] == 4);
    auto without = c;
    without.count = 38;
    write_channel_table(without, table);
    CHECK(!table[3205] && !table[38 * 8 + 6]);
    CHECK(chanspec_band(0x5025) == 0x2000 && wcl_primary_channel(0x5025) == 37 &&
          !wcl_primary_channel(0x5026));
    queue_scan(*station);
    CHECK(scan_end() == 0);
    CHECK((card::g_six == std::vector<uint8_t>{5, 21, 37, 53, 69, 85}));
    CHECK(g_events[0].type == kWclCountryChanged && g_events[0].payload[0] == '0');
    const int first = g_event_count.load();
    queue_scan(*station, {{1, 0x2000}, {37, 0x2000}, {97, 0x2000}});
    CHECK(scan_end(first) == 0);
    CHECK((card::g_six == std::vector<uint8_t>{1, 37}));
}

void case_scan_results() {
    on_air(1, "first", 6, -40);
    on_air(2, "second", 36, -72);
    StationEndpoint *station = started();
    queue_scan(*station);
    CHECK(scan_end() == 0);
    CHECK(g_event_count.load() == 3);
    const auto &a = g_events[0].payload;
    CHECK(g_events[0].type == kWclBeacon && g_events[0].context == static_cast<void *>(&station->wcl));
    CHECK(le(a, 0) == a.size() - kWclBeaconHeaderBytes);
    CHECK(le(a, 4, 2) == 0x1006 && a[0x27] == 6);
    CHECK(a[0x26] == 5 && std::memcmp(&a[6], "first", 5) == 0);
    CHECK(a[0x29] == 0x02 && a[0x29 + 5] == 1);
    CHECK(static_cast<int32_t>(le(a, 0x30)) == -40);
    CHECK(le(a, 0x38, 2) == 100 && le(a, 0x3a, 2) == 0x11);
    CHECK(a[kWclBeaconHeaderBytes] == 0 && a[kWclBeaconHeaderBytes + 1] == 5); /* the SSID element */
    CHECK(le(g_events[1].payload, 4, 2) == 0xd024);
    CHECK(card::g_scans.load() == 2); /* one per band */
}

void case_scan_filter() {
    on_air(1, "first", 6, -40);
    on_air(2, "second", 36, -72);
    on_air(3, "third", 36, -60);
    StationEndpoint *station = started();
    queue_scan(*station, {{36, 0x10}});
    CHECK(scan_end() == 0);
    CHECK(g_event_count.load() == 3 && card::g_scans.load() == 1);
    int first = g_event_count.load();
    queue_scan(*station, {}, "third");
    CHECK(scan_end(first) == 0);
    CHECK(g_event_count.load() == first + 2 && g_events[first].payload[0x29 + 5] == 3);
    /* a channel we do not have */
    first = g_event_count.load();
    queue_scan(*station, {{36, 0x08}});
    CHECK(scan_end(first) == static_cast<uint32_t>(malum::kIOReturnBadArgument));
}

/* Beacons nobody should trust: what reaches macOS is whole elements within its limit, or nothing. */
void case_scan_broken() {
    Bytes cut = kPsk;
    cut.insert(cut.end(), {221, 200, 1, 2, 3}); /* promises more than the frame has */
    on_air(1, "cut", 1, -40, cut);
    Bytes big = kPsk;
    for (int i = 0; i < 6; ++i) { /* as much as one card buffer of 2 KiB holds */
        const Bytes e = element(221, Bytes(250, static_cast<uint8_t>(i)));
        big.insert(big.end(), e.begin(), e.end());
    }
    big.insert(big.end(), 60, 221); /* and a rest that is no element */
    on_air(2, "big", 1, -40, big);
    Bytes stub(beacon(3, "stub", 1, false));
    stub.resize(30);
    card::g_air.push_back({stub, 1, -40});
    Bytes group = beacon(4, "group", 1, false);
    group[16] |= 1; /* a group address as BSSID */
    card::g_air.push_back({group, 1, -40});
    on_air(5, std::string(33, 'x'), 1, -40);
    StationEndpoint *station = started();
    queue_scan(*station, {{1, 0x08}});
    CHECK(scan_end() == 0);
    int seen = 0;
    for (int i = 0; i + 1 < g_event_count.load(); ++i) {
        const auto &b = g_events[i].payload;
        const uint32_t ies = le(b, 0);
        CHECK(ies <= kWclBeaconIeMax && ies == b.size() - kWclBeaconHeaderBytes);
        CHECK(malum::wifi_native::valid_ies({b.data() + kWclBeaconHeaderBytes, ies}));
        const uint8_t who = b[0x29 + 5];
        CHECK(who == 1 || who == 2 || who == 5);
        if (who == 5) CHECK(b[0x26] == 0); /* too long a name is no name */
        if (who == 2) CHECK(ies > 1500);
        ++seen;
    }
    CHECK(seen == 3);
}

/* The record's own limit, which the card's 2 KiB buffers cannot reach. */
void case_elements() {
    Bytes ies;
    for (int i = 0; i < 10; ++i) {
        const Bytes e = element(221, Bytes(250, 1));
        ies.insert(ies.end(), e.begin(), e.end());
    }
    CHECK(malum::q8b_wifi_native::whole_elements(ies.data(), ies.size()).count == 8 * 252);
    for (uint32_t n = 0; n <= 600; ++n) {
        const Bytes part(ies.begin(), ies.begin() + n); /* its own allocation, for the sanitizer */
        const auto kept = malum::q8b_wifi_native::whole_elements(part.data(), n);
        CHECK(kept.count == n / 252 * 252);
    }
}

void case_scan_abort() {
    card::g_hold_scan = true;
    StationEndpoint *station = started();
    queue_scan(*station);
    CHECK(wait_for([] { return card::g_scans.load() == 1; }));
    CHECK(running(*station) && g_event_count.load() == 0);
    kpi_IOLockLock(station->lock);
    station->scan_abort_pending = true;
    kpi_IOLockUnlock(station->lock);
    CHECK(scan_end() == static_cast<uint32_t>(malum::kIOReturnAborted));
    CHECK(card::g_cancels.load() == 1 && card::g_scans.load() == 1 && !running(*station));
}

void case_scan_off() {
    card::g_hold_scan = true;
    StationEndpoint *station = started();
    queue_scan(*station);
    CHECK(wait_for([] { return card::g_scans.load() == 1; }));
    kpi_IOLockLock(station->lock);
    station->radio_up = false;
    station->power_pending = true;
    station->leave_pending = true;
    kpi_IOLockUnlock(station->lock);
    CHECK(scan_end() == static_cast<uint32_t>(malum::kIOReturnOffline));
    CHECK(card::g_cancels.load() == 1);
}

/* Cancelled by macOS or by the power switch before the worker took it: it still ends. */
void case_scan_dropped() {
    StationEndpoint *station = started();
    kpi_IOLockLock(station->lock);
    station->scans_dropped = 1;
    kpi_IOLockUnlock(station->lock);
    CHECK(scan_end() == static_cast<uint32_t>(malum::kIOReturnAborted));
    CHECK(card::g_scans.load() == 0);
}

void case_quiesce() {
    card::g_hold_scan = true;
    StationEndpoint *station = started();
    queue_scan(*station);
    CHECK(wait_for([] { return card::g_scans.load() == 1; }));
    malum::q8b_wifi_native::quiesce();
    CHECK(card::g_master_offs.load() == 1 && !card::g_master && card::g_cancels.load() == 1);
    CHECK(scan_end() == static_cast<uint32_t>(malum::kIOReturnOffline));
}

void case_nocard() {
    g_boot_arg = 2;
    card::g_bring_up_fails = true;
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_lock_freed.load() == 1; }));
    CHECK(wait_for([] { return card::g_master_offs.load() == 1; }));
    CHECK(g_start_calls.load() == 0 && g_event_count.load() == 0);
}

/* A join is refused with the events macOS waits for, and the key it came with does not stay in memory. */
void case_join() {
    StationEndpoint *station = started();
    const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    kpi_IOLockLock(station->lock);
    std::memset(station->cached_pmk, 0x5a, sizeof(station->cached_pmk));
    station->cached_pmk_len = 32;
    queue_join(*station, bssid);
    kpi_IOLockUnlock(station->lock);
    CHECK(wait_for([] { return g_event_count.load() >= 3; }));
    CHECK(g_event_count.load() == 3);
    const uint32_t types[3] = {kMessageAssocComplete, kMessageSetSsidComplete, kMessageConnectComplete};
    for (int i = 0; i < 3; ++i) {
        CHECK(g_events[i].type == types[i]);
        CHECK(g_events[i].payload[0] == 1); /* status: failed */
    }
    CHECK(std::memcmp(g_events[2].payload.data() + 4, bssid, 4) == 0);
    kpi_IOLockLock(station->lock);
    CHECK(!station->join_pending && !station->associated && !station->connected);
    CHECK(station->cached_pmk_len == 0);
    for (uint8_t byte : station->cached_pmk)
        CHECK(byte == 0);
    kpi_IOLockUnlock(station->lock);
}

#include "q8b_wifi_native_join_cases.hpp"
#include "q8b_wifi_native_ht_cases.hpp"

/* The access point asks for the card while macOS is connected: macOS loses the network and is refused until the card is
 * back; then it joins again. */
void case_lend() {
    namespace net = malum::q8b_wifi_net;
    using malum::wifi_native::native::g_withdrawn;
    g_ap_arg = 1;
    StationEndpoint *station = on_the_air();
    connected(*station);
    CHECK(net::g_offered && card::g_starts.size() == 1);
    int before = g_event_count.load();
    net::g_ask = net::Ask::kStart;
    CHECK(wait_for([] { return net::g_served.load() > 3; }) && net::g_ready);
    CHECK(count_events(kMessageLinkStatusInd, before) == 1 && g_withdrawn == 1 && g_ap.deauths == 1);
    CHECK(card::g_starts.size() == 2 && card::g_starts[1].second == malum::mt7925::Country::kGermany);
    CHECK(!std::memcmp(card::g_starts[1].first.data(), net::g_offered->own, 6));
    kpi_IOLockLock(station->lock);
    CHECK(!station->connected && !station->associated);
    kpi_IOLockUnlock(station->lock);

    const int scans = card::g_scans;
    before = g_event_count.load();
    queue_scan(*station);
    CHECK(locked_wait(*station, [&] { return !station->scan_pending && !station->scan_running; }));
    CHECK(card::g_scans == scans && g_event_count.load() == before + 1);
    kpi_IOLockLock(station->lock);
    queue_join(*station, card::AccessPoint::kBssid);
    kpi_IOLockUnlock(station->lock);
    CHECK(wait_for([&] { return count_events(kMessageConnectComplete, before) == 1; }));
    CHECK(card::g_starts.size() == 2 && !net::g_ended);

    net::g_ask = net::Ask::kStop;
    CHECK(wait_for([] { return net::g_ended.load() == 1; }));
    CHECK(wait_for([] { return malum::wifi_native::native::g_announced.load() >= 1; }));
    CHECK(card::g_starts.size() == 3 && card::g_starts[2].second == malum::mt7925::Country::kWorld);
    CHECK(!std::memcmp(card::g_starts[2].first.data(), station->address, 6));
    ask_to_join(*station);
    CHECK(locked_wait(*station, [&] { return station->connected; }));
}

/* The system goes down while the access point has the card: it is not started again. */
void case_lend_quiesce() {
    namespace net = malum::q8b_wifi_net;
    g_ap_arg = 1;
    (void)started();
    net::g_ask = net::Ask::kStart;
    CHECK(wait_for([] { return net::g_served.load() > 1; }));
    net::g_ask = net::Ask::kGone;
    CHECK(wait_for([] { return net::g_ended.load() == 1; }));
    malum::q8b_wifi_native::quiesce();
    CHECK(card::g_starts.size() == 2 && !card::g_master);
}

/* airportd takes a driver it saw appear for unavailable until the event says otherwise, and it listens long after
 * the registration: macOS's power-on and its first scan are answered with the event again. */
void case_announce() {
    using malum::wifi_native::native::g_announced;
    StationEndpoint *station = started();
    usleep(50000);
    CHECK(g_announced.load() == 0);
    const auto power = [&](bool on) {
        kpi_IOLockLock(station->lock);
        station->radio_up = on;
        station->power_target = on;
        station->power_pending = true;
        station->announce_pending = station->announce_pending || on;
        kpi_IOLockUnlock(station->lock);
        CHECK(locked_wait(*station, [&] { return !station->power_pending && !station->announce_pending; }));
        usleep(50000);
    };
    power(false);
    CHECK(g_announced.load() == 0);
    power(true);
    CHECK(g_announced.load() == 1);
    queue_scan(*station);
    CHECK(scan_end() == 0 && wait_for([] { return g_announced.load() == 2; }));
    const int before = g_event_count.load();
    queue_scan(*station);
    CHECK(scan_end(before) == 0 && g_announced.load() == 2);
}

/* Keys macOS hands over are dropped and wiped, so the ring never fills up. */
void case_keys() {
    StationEndpoint *station = started();
    kpi_IOLockLock(station->lock);
    for (unsigned i = 0; i < 3; ++i) {
        station->key_ring[i].key_len = 16;
        std::memset(station->key_ring[i].key_data, 0x5a, sizeof(station->key_ring[i].key_data));
    }
    station->key_tail = 3;
    kpi_IOLockUnlock(station->lock);
    CHECK(wait_for([&] {
        kpi_IOLockLock(station->lock);
        const bool done = station->key_head == station->key_tail;
        kpi_IOLockUnlock(station->lock);
        return done;
    }));
    kpi_IOLockLock(station->lock);
    for (unsigned i = 0; i < 3; ++i)
        for (uint8_t byte : station->key_ring[i].key_data)
            CHECK(byte == 0);
    kpi_IOLockUnlock(station->lock);
}

/* The registry hands the interface radio_address when it is enabled. */
void case_address() {
    StationEndpoint *station = started();
    CHECK(std::memcmp(station->radio_address, station->address, 6) == 0);
    const uint8_t chosen[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    kpi_IOLockLock(station->lock);
    std::memcpy(station->pending_address, chosen, 6);
    station->mac_pending = true;
    kpi_IOLockUnlock(station->lock);
    CHECK(wait_for([&] {
        kpi_IOLockLock(station->lock);
        const bool done = !station->mac_pending && std::memcmp(station->radio_address, chosen, 6) == 0;
        kpi_IOLockUnlock(station->lock);
        return done;
    }));
}

void case_bootarg_ignored(int value, bool present) {
    g_boot_arg = present ? value : -1;
    g_on_board = true;
    malum::q8b_wifi_native::start_if_requested();
    usleep(50000); /* give a wrongly started worker the chance to run */
    CHECK(g_threads_created.load() == 0);
    CHECK(g_start_calls.load() == 0);
    CHECK(g_alloc_count.load() == 0);
    std::puts("bootarg: OK");
}

void case_notboard() {
    g_boot_arg = 2;
    g_on_board = false;
    malum::q8b_wifi_native::start_if_requested();
    usleep(50000);
    CHECK(g_threads_created.load() == 0);
    CHECK(g_start_calls.load() == 0);
    CHECK(g_alloc_count.load() == 0);
    std::puts("notboard: OK");
}

void case_errlock() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    g_lock_alloc_fail = true;
    malum::q8b_wifi_native::start_if_requested();
    usleep(50000);
    CHECK(g_threads_created.load() == 0); /* no worker thread ... */
    CHECK(g_start_calls.load() == 0);     /* ... and nothing registered */
    CHECK(g_alloc_count.load() == 1);     /* the station was allocated but never published */
    std::puts("errlock: OK");
}

void case_errthread() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    g_thread_create_fail = true;
    malum::q8b_wifi_native::start_if_requested();
    usleep(50000);
    CHECK(g_threads_created.load() == 0);
    CHECK(g_start_calls.load() == 0);
    CHECK(g_lock_freed.load() == 1); /* the lock was given back */
    std::puts("errthread: OK");
}

void case_errreg() {
    g_boot_arg = 2;
    g_serial = "TESTSERIAL01";
    g_reg_result = false; /* the registration fails */
    malum::q8b_wifi_native::start_if_requested();
    CHECK(wait_for([] { return g_lock_freed.load() == 1; }));
    CHECK(g_start_calls.load() == 1);
    CHECK(g_event_count.load() == 0); /* nothing published, so no scan event either */
    std::puts("errreg: OK");
}

} // namespace host

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <case>\n", argv[0]);
        return 2;
    }
    const char *name = argv[1];
    if (!std::strcmp(name, "order")) {
        host::case_order();
    } else if (!std::strcmp(name, "lend")) {
        host::case_lend();
    } else if (!std::strcmp(name, "lend_quiesce")) {
        host::case_lend_quiesce();
    } else if (!std::strcmp(name, "off")) {
        host::case_off();
    } else if (!std::strcmp(name, "scan")) {
        host::case_scan();
    } else if (!std::strcmp(name, "six")) {
        host::case_six();
    } else if (!std::strcmp(name, "channels")) {
        host::case_channels();
    } else if (!std::strcmp(name, "scan_results")) {
        host::case_scan_results();
    } else if (!std::strcmp(name, "scan_filter")) {
        host::case_scan_filter();
    } else if (!std::strcmp(name, "scan_broken")) {
        host::case_scan_broken();
    } else if (!std::strcmp(name, "elements")) {
        host::case_elements();
    } else if (!std::strcmp(name, "scan_abort")) {
        host::case_scan_abort();
    } else if (!std::strcmp(name, "scan_off")) {
        host::case_scan_off();
    } else if (!std::strcmp(name, "scan_dropped")) {
        host::case_scan_dropped();
    } else if (!std::strcmp(name, "quiesce")) {
        host::case_quiesce();
    } else if (!std::strcmp(name, "nocard")) {
        host::case_nocard();
    } else if (!std::strcmp(name, "wpa3")) {
        host::case_wpa3();
    } else if (!std::strcmp(name, "wpa3_mixed")) {
        host::case_wpa3_mixed();
    } else if (!std::strcmp(name, "password_wpa2")) {
        host::case_password_wpa2();
    } else if (!std::strcmp(name, "forged_beacon")) {
        host::case_forged_beacon();
    } else if (!std::strcmp(name, "wpa3_no_downgrade")) {
        host::case_wpa3_no_downgrade();
    } else if (!std::strcmp(name, "wpa3_wrong_password")) {
        host::case_wpa3_wrong_password();
    } else if (!std::strcmp(name, "connect")) {
        host::case_connect();
    } else if (!std::strcmp(name, "wrong_password")) {
        host::case_wrong_password();
    } else if (!std::strcmp(name, "handshake_timeout")) {
        host::case_handshake_timeout();
    } else if (!std::strcmp(name, "no_answer")) {
        host::case_no_answer();
    } else if (!std::strcmp(name, "unsupported")) {
        host::case_unsupported();
    } else if (!std::strcmp(name, "leave")) {
        host::case_leave();
    } else if (!std::strcmp(name, "deauthenticated")) {
        host::case_deauthenticated();
    } else if (!std::strcmp(name, "power_off_connected")) {
        host::case_power_off_connected();
    } else if (!std::strcmp(name, "scan_connected")) {
        host::case_scan_connected();
    } else if (!std::strcmp(name, "private_address")) {
        host::case_private_address();
    } else if (!std::strcmp(name, "abort_join")) {
        host::case_abort_join();
    } else if (!std::strcmp(name, "announce")) {
        host::case_announce();
    } else if (!std::strcmp(name, "ht")) {
        host::case_ht();
    } else if (!std::strcmp(name, "ht_no_own_tx")) {
        host::case_ht_no_own_tx();
    } else if (!std::strcmp(name, "ht_own_tx")) {
        host::case_ht_own_tx();
    } else if (!std::strcmp(name, "ht_off")) {
        host::case_ht_off();
    } else if (!std::strcmp(name, "ht_old_ap")) {
        host::case_ht_old_ap();
    } else if (!std::strcmp(name, "join")) {
        host::case_join();
    } else if (!std::strcmp(name, "keys")) {
        host::case_keys();
    } else if (!std::strcmp(name, "tx")) {
        host::case_tx();
    } else if (!std::strcmp(name, "address")) {
        host::case_address();
    } else if (!std::strcmp(name, "bootarg1")) {
        host::case_bootarg_ignored(1, true);
    } else if (!std::strcmp(name, "bootarg0")) {
        host::case_bootarg_ignored(0, true);
    } else if (!std::strcmp(name, "absent")) {
        host::case_bootarg_ignored(0, false);
    } else if (!std::strcmp(name, "notboard")) {
        host::case_notboard();
    } else if (!std::strcmp(name, "errlock")) {
        host::case_errlock();
    } else if (!std::strcmp(name, "errthread")) {
        host::case_errthread();
    } else if (!std::strcmp(name, "errreg")) {
        host::case_errreg();
    } else {
        std::fprintf(stderr, "unknown case: %s\n", name);
        return 2;
    }
    /* The worker polls forever by design (a kernel driver is never torn down), so the process ends
     * here instead of joining the thread. _Exit skips the leak check, which would otherwise flag the
     * never-freed kernel-style allocations and the still-running poller; the streams are flushed
     * first so the scenario's result line is not lost. */
    std::fflush(nullptr);
    std::_Exit(0);
}
