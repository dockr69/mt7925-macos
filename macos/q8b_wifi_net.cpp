/* See q8b_wifi_net.hpp. Built the way eth_q8b.cpp builds its controller (IOEthernetController's vtable copied,
 * the family's pull model for output). One lock covers the card: the poll thread, the output thread and the user
 * client take it in turns. The card is polled, every millisecond while frames move and every ten otherwise:
 * no interrupt of pcie4 is set up in this kernel. Not yet run on the board. */
#include "q8b_wifi_net.hpp"

#include "kheap.hpp"
#include "q8b_wifi_hw.hpp"
#include "vma2_kpi.hpp"

namespace malum::q8b_wifi_net {

namespace {

namespace mt = malum::mt7925;

constexpr uint32_t kInstanceSize = 0x200u; /* IOEthernetController is 0x118 */
constexpr IOReturn kIOReturnNoResources = static_cast<IOReturn>(0xe00002beU);
constexpr uint32_t kInputOptionQueuePacket = 0x1u, kMbufDontWait = 1u;
constexpr uint32_t kIfmEtherAuto = 0x20u, kLinkValid = 0x1u, kLinkActive = 0x2u;
constexpr uint32_t kBusyMs = 1u, kIdleMs = 10u, kBusyTurns = 100u;
constexpr uint32_t kReportMs = 5000u, kReports = 6u;
constexpr uint32_t kHandOverMs = 20000u; /* the firmware is loaded in two to three seconds */

CustomMetaClass g_meta{}, g_client_meta{};
uint64_t *g_vptr = nullptr, *g_client_vptr = nullptr;
uint32_t g_client_size = 0u;
void *g_self = nullptr, *g_iface = nullptr, *g_medium = nullptr;
IOLock *g_lock = nullptr;
/* on the heap: the kext's static memory is small */
mt::Control *g_control = nullptr;
mt::Ap *g_ap = nullptr;   /* set: the card is an access point, and g_control is not used */
uint8_t *g_out = nullptr; /* one Ethernet frame, under the lock */
/* a lent card, all under the lock: what malum-share asks for and with what, whether it still waits, whether that
 * was dealt with, and the outcome */
bool g_lent = false, g_waiting = false, g_answered = false;
Ask g_ask = Ask::kNone;
mt::ControlResult g_answer = mt::ControlResult::kFailed;
mt::Country g_country = mt::Country::kWorld;
mwq_ap_start g_start{};
bool g_quiesced = false, g_stalled = false, g_input = false;

template <typename Ret, typename... Args> Ret vcall(void *obj, uint32_t slot, Args... args) noexcept {
    auto *vt = *reinterpret_cast<uint64_t **>(obj);
    using Fn = Ret (*)(void *, Args...);
    return reinterpret_cast<Fn>(vt[slot])(obj, args...);
}
template <typename Fn> Fn base_slot(uint32_t slot) noexcept {
    return reinterpret_cast<Fn>(kpi_vtable_IOEthernetController[2u + slot]);
}
void release(void *o) noexcept {
    if (o) kpi_OSObject_release(static_cast<const OSObject *>(o));
}

mt::Dev &card() noexcept {
    return g_ap ? *g_ap->dev : *g_control->link->dev;
}
mt::Tx &card_tx() noexcept {
    return g_ap ? g_ap->tx : g_control->link->tx;
}

/* ---- frames ---- */

void on_eapol(void *, const uint8_t *frame, uint32_t len) noexcept {
    mt::control_eapol(*g_control, frame, len);
}
void on_data(void *, const uint8_t *frame, uint32_t len) noexcept {
    mbuf_t m = nullptr;
    unsigned int chunks = 1u;
    if (!g_iface || kpi_mbuf_allocpacket(kMbufDontWait, len, &chunks, &m) != 0 || !m) return;
    auto *d = static_cast<uint8_t *>(kpi_mbuf_data(m));
    for (uint32_t i = 0; i < len; ++i)
        d[i] = frame[i];
    kpi_mbuf_setlen(m, len);
    kpi_mbuf_pkthdr_setlen(m, len);
    kpi_IONetworkInterface_inputPacket(g_iface, m, len, kInputOptionQueuePacket, nullptr);
    g_input = true;
}

/* The family's output thread: only what the card has buffers for. Without a link the frames are dropped. */
IOReturn h_output_start(void *, void *iface, IOOptionBits) noexcept {
    IOReturn status = kIOReturnSuccess;
    kpi_IOLockLock(g_lock);
    for (;;) {
        const bool up = g_ap ? g_ap->on : g_control->link->state == mt::LinkState::kUp;
        if (up && card_tx().in_card >= card().tx_frames) {
            g_stalled = true;
            status = kIOReturnNoResources;
            break;
        }
        mbuf_t m = nullptr;
        uint32_t count = 0u;
        if (kpi_IONetworkInterface_dequeueOutputPackets(iface, 1u, &m, nullptr, &count, nullptr) != kIOReturnSuccess ||
            !m)
            break;
        const size_t len = kpi_mbuf_pkthdr_len(m);
        uint32_t sent = 0, errors = 1;
        if (!g_quiesced && up && len <= wlan::kEthMax && kpi_mbuf_copydata(m, 0u, len, g_out) == 0) {
            const auto n = static_cast<uint32_t>(len);
            const mt::Err e = g_ap ? mt::ap_send(*g_ap, g_out, n) : mt::send(*g_control->link, g_out, n);
            sent = e == mt::Err::kOk;
            /* a bridge also sends what is for nobody here */
            errors = !sent && !(g_ap && e == mt::Err::kNotReady);
        }
        kpi_mbuf_freem(m);
        if (ifnet_t ifp = kpi_IONetworkInterface_getIfnet(iface))
            kpi_ifnet_stat_increment_out(ifp, sent, sent ? static_cast<uint32_t>(len) : 0u, errors);
    }
    kpi_IOLockUnlock(g_lock);
    return status;
}

/* ---- the controller ---- */

const OSMetaClass *h_getMetaClass(const void *) noexcept {
    return g_meta.as_meta();
}
void h_dtor(void *) noexcept {}

IOReturn gated_link(OSObject *self, void *status, void *, void *, void *) noexcept {
    kpi_IONetworkController_setLinkStatus(self, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(status)), g_medium,
                                          0u, nullptr);
    return kIOReturnSuccess;
}
void report_link(bool up) noexcept {
    void *wl = vcall<void *>(g_self, kpi::kSlotGetWorkLoop);
    const uint32_t status = up ? kLinkValid | kLinkActive : kLinkValid;
    if (wl)
        kpi_IOWorkLoop_runAction(wl, gated_link, static_cast<OSObject *>(g_self),
                                 reinterpret_cast<void *>(static_cast<uintptr_t>(status)), nullptr, nullptr, nullptr);
}

bool h_configure_interface(void *self, void *iface) noexcept {
    using Fn = bool (*)(void *, void *);
    if (!base_slot<Fn>(kpi::kSlotEthCtlConfigureInterface)(self, iface)) return false;
    return kpi_IONetworkInterface_configureOutputPullModel(iface, 64u, 0u, 0u, 0u, 0u) == kIOReturnSuccess;
}
IOReturn h_enable(void *, void *iface) noexcept {
    return iface ? kpi_IONetworkInterface_startOutputThread(iface, 0u) : kIOReturnSuccess;
}
IOReturn h_disable(void *, void *iface) noexcept {
    return iface ? kpi_IONetworkInterface_stopOutputThread(iface, 0u) : kIOReturnSuccess;
}
IOReturn h_get_hw_address(void *, uint8_t *addr) noexcept {
    for (int i = 0; i < 6; ++i)
        addr[i] = g_ap ? g_ap->own[i] : g_control->link->own[i];
    return kIOReturnSuccess;
}
/* The card filters as a station does; every group frame it passes goes up. An access point passes on whatever its
 * stations send, which is what a bridge needs. */
IOReturn h_set_mode(void *, bool) noexcept {
    return kIOReturnSuccess;
}
IOReturn h_set_mc_list(void *, const void *, uint32_t) noexcept {
    return kIOReturnSuccess;
}
const OSObject *h_vendor(const void *) noexcept {
    return kpi_OSString_withCString("MediaTek");
}
const OSObject *h_model(const void *) noexcept {
    return kpi_OSString_withCString("MT7925 Wi-Fi");
}

/* ---- the user client ---- */

const OSMetaClass *c_meta(const void *) noexcept {
    return g_client_meta.as_meta();
}
void c_dtor(void *) noexcept {} /* one allocation per helper start; not worth a destructor chain */
IOReturn c_close(void *self) noexcept {
    kpi_IOService_terminate(static_cast<IOService *>(self), 0u);
    return kIOReturnSuccess;
}

void wipe_start() noexcept {
    auto *p = reinterpret_cast<volatile uint8_t *>(&g_start);
    for (uint32_t i = 0; i < sizeof(g_start); ++i)
        p[i] = 0;
}

/* Start and stop on a lent card; under the lock, which it gives up while it waits for the owner. */
mt::ControlResult request(uint32_t selector, const void *in, uint32_t in_size) noexcept {
    const bool start = selector == MWQ_AP_START;
    if (start) {
        if (!in || in_size != sizeof(g_start)) return mt::ControlResult::kBadArgument;
        if (g_ask != Ask::kNone || g_waiting || g_ap->on) return mt::ControlResult::kNotReady;
        mem_copy(&g_start, in, sizeof(g_start));
        if (!mt::ap_start_valid(g_start, g_country)) {
            wipe_start();
            return mt::ControlResult::kBadArgument;
        }
    } else if (g_ask != Ask::kNone || g_waiting || !g_ap->on) {
        return mt::ControlResult::kNotReady;
    }
    g_ask = start ? Ask::kStart : Ask::kStop;
    g_waiting = true, g_answered = false;
    for (uint32_t ms = 0; !g_answered && !g_quiesced && ms < kHandOverMs; ms += kIdleMs) {
        kpi_IOLockUnlock(g_lock);
        kpi_IOSleep(kIdleMs);
        kpi_IOLockLock(g_lock);
    }
    g_waiting = false;
    return g_answered ? g_answer
                      : mt::ControlResult::kFailed; /* without an answer the owner still finds the request */
}
void answer(mt::ControlResult r) noexcept {
    g_ask = Ask::kNone;
    g_answer = r;
    g_answered = true;
}

IOReturn c_method(void *, uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *, OSObject *,
                  void *) noexcept {
    if (!args || selector >= MWQ_SELECTORS || args->structureInputDescriptor || args->structureOutputDescriptor)
        return kIOReturnBadArgument;
    kpi_IOLockLock(g_lock);
    mt::ControlResult r = mt::ControlResult::kNotReady;
    if (!g_quiesced && g_lent && (selector == MWQ_AP_START || selector == MWQ_AP_STOP))
        r = request(selector, args->structureInput, args->structureInputSize);
    else if (!g_quiesced)
        r = g_ap ? mt::control_ap(*g_ap, selector, args->structureInput, args->structureInputSize,
                                  args->structureOutput, args->structureOutputSize)
                 : mt::control(*g_control, selector, args->structureInput, args->structureInputSize,
                               args->structureOutput, args->structureOutputSize);
    kpi_IOLockUnlock(g_lock);
    switch (r) {
    case mt::ControlResult::kOk: return kIOReturnSuccess;
    case mt::ControlResult::kBadArgument: return kIOReturnBadArgument;
    case mt::ControlResult::kNotReady: return kIOReturnNoResources;
    case mt::ControlResult::kFailed: break;
    }
    return kIOReturnError;
}

/* Root only: whoever holds a client chooses the network and installs keys. */
IOReturn h_new_client(void *self, task_t task, void *security, uint32_t type, OSDictionary *properties,
                      IOUserClient **handler) noexcept {
    if (!handler) return kIOReturnBadArgument;
    *handler = nullptr;
    if (type != 0) return kIOReturnUnsupported;
    if (kpi_IOUserClient_clientHasPrivilege(security, "root") != kIOReturnSuccess) return kIOReturnNotPrivileged;
    auto *client = static_cast<IOService *>(kpi_IOMallocData(g_client_size));
    if (!client) return kIOReturnNoMemory;
    mem_zero(client, g_client_size);
    kpi_IOUserClient_ctor(client, g_client_meta.as_meta());
    install_vptr(client, g_client_vptr);
    kpi_OSMetaClass_instanceConstructed(g_client_meta.as_meta());
    auto *provider = static_cast<IOService *>(self);
    if (kpi_IOUserClient_initWithTask4(client, task, security, type, properties) &&
        kpi_IOService_attach(client, provider)) {
        if (kpi_IOService_start(client, provider)) {
            *handler = reinterpret_cast<IOUserClient *>(client);
            return kIOReturnSuccess;
        }
        kpi_IOService_detach(client, provider);
    }
    release(client);
    return kIOReturnError;
}
IOReturn h_new_client_basic(void *self, task_t task, void *security, uint32_t type, IOUserClient **handler) noexcept {
    return h_new_client(self, task, security, type, nullptr, handler);
}

/* ---- creation ---- */

bool init_classes() noexcept {
    g_client_size = kpi_OSMetaClass_getClassSize(&kpi_gMetaClass_IOUserClient);
    if (!g_client_size) return false;
    void *mod = mod_load_begin("com.apple.driver.FairPlayIOKit");
    const bool ok = g_meta.init(MWQ_SERVICE, &kpi_gMetaClass_IOEthernetController, kInstanceSize,
                                [](const OSMetaClass *) noexcept -> OSObject * { return nullptr; }) &&
                    g_client_meta.init("MalumQ8BWiFiClient", &kpi_gMetaClass_IOUserClient, g_client_size,
                                       [](const OSMetaClass *) noexcept -> OSObject * { return nullptr; });
    mod_load_end(mod);
    if (!ok) return false;
    g_vptr = clone_vtable(kpi_vtable_IOEthernetController, kpi::kVtableSlotsIOEthernetController);
    g_client_vptr = clone_vtable(kpi_vtable_IOUserClient, kpi::kVtableSlotsIOUserClient);
    if (!g_vptr || !g_client_vptr) return false;
    set_vslot(g_client_vptr, kpi::kSlotDtorD0, c_dtor);
    set_vslot(g_client_vptr, kpi::kSlotGetMetaClass, c_meta);
    set_vslot(g_client_vptr, kpi::kSlotUCClientClose, c_close);
    set_vslot(g_client_vptr, kpi::kSlotUCExternalMethod, c_method);
    set_vslot(g_vptr, kpi::kSlotDtorD1, h_dtor);
    set_vslot(g_vptr, kpi::kSlotDtorD0, h_dtor);
    set_vslot(g_vptr, kpi::kSlotGetMetaClass, h_getMetaClass);
    set_vslot(g_vptr, kpi::kSlotEthCtlConfigureInterface, h_configure_interface);
    set_vslot(g_vptr, kpi::kSlotEthCtlOutputStart, h_output_start);
    set_vslot(g_vptr, kpi::kSlotEthCtlEnable, h_enable);
    set_vslot(g_vptr, kpi::kSlotEthCtlDisable, h_disable);
    set_vslot(g_vptr, kpi::kSlotEthCtlGetHardwareAddress, h_get_hw_address);
    set_vslot(g_vptr, kpi::kSlotEthCtlSetPromiscuousMode, h_set_mode);
    set_vslot(g_vptr, kpi::kSlotEthCtlSetMulticastMode, h_set_mode);
    set_vslot(g_vptr, kpi::kSlotEthCtlSetMulticastList, h_set_mc_list);
    set_vslot(g_vptr, kpi::kSlotEthCtlNewVendorString, h_vendor);
    set_vslot(g_vptr, kpi::kSlotEthCtlNewModelString, h_model);
    set_vslot(g_vptr, kpi::kSlotNewUserClient5, h_new_client);
    set_vslot(g_vptr, kpi::kSlotNewUserClient4, h_new_client_basic);
    return true;
}

bool publish_medium(void *self) noexcept {
    OSObject *dict = kpi_OSDictionary_withCapacity(1u);
    if (!dict) return false;
    g_medium = kpi_IONetworkMedium_medium(kIfmEtherAuto, 0u, 0u, 0u, nullptr);
    const bool ok =
        g_medium &&
        kpi_IONetworkMedium_addMedium(reinterpret_cast<malum::OSDictionary *>(dict),
                                      static_cast<const malum::IONetworkMedium *>(g_medium)) &&
        kpi_IONetworkController_publishMediumDictionary(self, reinterpret_cast<malum::OSDictionary *>(dict));
    release(dict);
    return ok;
}

/* The wired ports take their names first: a restart must not find the board's address on the Wi-Fi. */
void wait_for_ethernet() noexcept {
    for (int i = 0; i < 100; ++i) {
        OSDictionary *match = kpi_IOService_serviceMatching("MalumQ8BEthernet", nullptr);
        IOService *wired = match ? kpi_IOService_copyMatchingService(match) : nullptr;
        if (match) release(match);
        if (wired) {
            release(wired);
            kpi_IOSleep(2000); /* both ports */
            return;
        }
        kpi_IOSleep(200);
    }
}

bool create() noexcept {
    void *self = kpi_IOMallocData(kInstanceSize);
    if (!self) return false;
    kpi_bzero(self, kInstanceSize);
    kpi_IOEthernetController_ctor(self, g_meta.as_meta());
    install_vptr(self, g_vptr);
    kpi_OSMetaClass_instanceConstructed(g_meta.as_meta());
    if (!vcall<bool>(self, kpi::kSlotInitDict, static_cast<OSDictionary *>(nullptr))) return false;
    kpi_IORegistryEntry_setName(self, MWQ_SERVICE, nullptr);
    kpi_IORegistryEntry_setPropStr(self, "IOClass", MWQ_SERVICE);
    IOService *res = kpi_IOService_getResourceService();
    if (!res || !kpi_IOService_attach(static_cast<IOService *>(self), res)) return false;
    using StartFn = bool (*)(void *, IOService *);
    if (!base_slot<StartFn>(kpi::kSlotEthCtlStart)(self, res) || !publish_medium(self)) return false;
    g_self = self;
    kpi_IONetworkController_setLinkStatus(self, kLinkValid, nullptr, 0u, nullptr);
    if (!kpi_IONetworkController_attachInterface(self, &g_iface, true) || !g_iface) return false;
    kpi_IOService_registerService(static_cast<IOService *>(self), 0u);
    return true;
}

bool attach() noexcept {
    if (!g_lock) g_lock = kpi_IOLockAlloc();
    if (!g_lock || kpi_OSKextLoadKextWithIdentifier("com.apple.iokit.IONetworkingFamily") != 0 ||
        !*reinterpret_cast<const volatile uint64_t *>(&kpi_gMetaClass_IOEthernetController) || !init_classes()) {
        klog("[Q8B-WIFI] IONetworkingFamily or the classes are not available\n");
        return false;
    }
    wait_for_ethernet();
    if (!create()) {
        klog("[Q8B-WIFI] network interface not attached\n");
        return false;
    }
    klog("[Q8B-WIFI] network interface attached; waiting for %s\n", g_ap ? "malum-share" : "malum-wifid");
    return true;
}

/* What one turn of the access point leaves for the next. */
struct Turn {
    uint32_t busy, waited, since;
    bool up;
    uint32_t joined, refused, wrong, sessions; /* as last reported */
} g_turn;

/* One look at the card, and the pause after it. */
bool turn_ap(Turn &t) noexcept {
    kpi_IOLockLock(g_lock);
    if (g_quiesced) {
        kpi_IOLockUnlock(g_lock);
        return false;
    }
    g_input = false;
    const uint32_t held = g_ap->tx.in_card;
    if (mt::ap_poll(*g_ap, t.waited) || g_ap->tx.in_card) t.busy = kBusyTurns;
    const bool input = g_input, wake = g_stalled && g_ap->tx.in_card != held, on = g_ap->on;
    if (wake) g_stalled = false;
    t.since += t.waited;
    const bool news =
        t.since >= kReportMs && (g_ap->joined != t.joined || g_ap->refused != t.refused ||
                                 g_ap->rx_sessions + g_ap->tx_sessions + g_ap->ba_refused != t.sessions ||
                                 g_ap->wrong_password != t.wrong);
    const uint32_t here = mt::ap_joined(*g_ap), received = g_ap->delivered, sent = g_ap->sent,
                   raw = g_ap->raw, dropped = g_ap->dropped, status = g_ap->last_status,
                   in = g_ap->rx_sessions, out = g_ap->tx_sessions, no = g_ap->ba_refused;
    if (news)
        t.joined = g_ap->joined, t.refused = g_ap->refused, t.wrong = g_ap->wrong_password,
        t.sessions = in + out + no, t.since = 0;
    kpi_IOLockUnlock(g_lock);

    if (input) kpi_IONetworkInterface_flushInputQueue(g_iface);
    if (wake) kpi_IONetworkInterface_signalOutputThread(g_iface, 0u);
    if (on != t.up) {
        t.up = on;
        report_link(on);
        klog("[Q8B-WIFI] access point: the network is on\n");
    }
    if (news)
        klog("[Q8B-WIFI] access point: %u stations; joined %u, refused %u (last status %u), wrong "
             "password %u; "
             "received %u, sent %u, dropped %u, not translated %u; sessions in %u, out %u, refused %u\n",
             here, t.joined, t.refused, status, t.wrong, received, sent, dropped, raw, in, out, no);
    t.waited = t.busy ? kBusyMs : kIdleMs;
    if (t.busy) --t.busy;
    kpi_IOSleep(t.waited);
    return true;
}

} // namespace

bool start(mt::Link &link, wlan::ScanTable &table) noexcept {
    g_control = kheap::array<mt::Control>(1);
    g_out = kheap::array<uint8_t>(wlan::kEthMax);
    if (!g_control || !g_out) return false;
    g_control->link = &link;
    g_control->table = &table;
    link.host = {nullptr, on_eapol, on_data};
    return attach();
}

bool start(mt::Ap &ap) noexcept {
    g_out = kheap::array<uint8_t>(wlan::kEthMax);
    if (!g_out) return false;
    g_ap = &ap;
    ap.host = {nullptr, on_data, [](void *buffer, uint32_t bytes) { kpi_read_random(buffer, bytes); }};
    return attach();
}

bool offer(mt::Ap &ap, mt::Country country) noexcept {
    g_out = kheap::array<uint8_t>(wlan::kEthMax);
    if (!g_out) return false;
    g_lent = true;
    g_country = country;
    g_ap = &ap;
    ap.host = {nullptr, on_data, [](void *buffer, uint32_t bytes) { kpi_read_random(buffer, bytes); }};
    /* it waits for the wired ports: not on the owner's thread */
    return (g_lock = kpi_IOLockAlloc()) && kpi_IOCreateThread(
                                               [](void *) noexcept {
                                                   (void)attach();
                                                   kpi_IOExitThread();
                                               },
                                               nullptr);
}

Ask asked() noexcept {
    kpi_IOLockLock(g_lock);
    const Ask a = g_quiesced ? Ask::kGone : g_ask;
    kpi_IOLockUnlock(g_lock);
    return a;
}

bool begin(bool card_ready) noexcept {
    kpi_IOLockLock(g_lock);
    g_ap->tx = {};
    g_turn = {0,
              kIdleMs,
              0,
              false,
              g_ap->joined,
              g_ap->refused,
              g_ap->wrong_password,
              g_ap->rx_sessions + g_ap->tx_sessions + g_ap->ba_refused};
    mt::ControlResult r = mt::ControlResult::kFailed;
    if (card_ready && !g_quiesced)
        r = mt::control_ap(*g_ap, MWQ_AP_START, &g_start, sizeof(g_start), nullptr, 0);
    wipe_start();
    answer(r);
    kpi_IOLockUnlock(g_lock);
    return r == mt::ControlResult::kOk;
}

bool serve() noexcept {
    return asked() == Ask::kNone && turn_ap(g_turn);
}

void end() noexcept {
    kpi_IOLockLock(g_lock);
    const bool was = g_ap->on;
    if (was) mt::ap_stop(*g_ap);
    if (g_ask == Ask::kStop) answer(mt::ControlResult::kOk);
    g_stalled = false;
    kpi_IOLockUnlock(g_lock);
    if (!was) return;
    report_link(false);
    kpi_IONetworkInterface_signalOutputThread(g_iface, 0u); /* what waited is dropped */
    klog("[Q8B-WIFI] access point: the network is off\n");
}

void run() noexcept {
    if (g_ap) {
        g_turn = {0, kIdleMs, 0, false, 0, 0, 0, 0};
        while (turn_ap(g_turn)) {
        }
        return;
    }
    bool up = false;
    uint32_t up_ms = 0u, reports = 0u; /* the counters again while the link is up, a few times */
    uint32_t busy = 0, waited = kIdleMs;
    mt::LinkState last = mt::LinkState::kDown;
    for (;;) {
        kpi_IOLockLock(g_lock);
        if (g_quiesced) {
            kpi_IOLockUnlock(g_lock);
            return;
        }
        mt::Link &l = *g_control->link;
        g_input = false;
        const uint32_t held = l.tx.in_card;
        if (mt::poll(l, waited) || l.tx.in_card) busy = kBusyTurns;
        const mt::LinkState state = l.state;
        const mt::LinkFail fail = l.fail;
        const uint16_t reason = l.reason;
        const bool input = g_input, wake = g_stalled && l.tx.in_card != held;
        if (wake) g_stalled = false;
        const uint32_t replayed = l.replayed, no_pn = l.no_pn, bad = l.bad, unprotected = l.unprotected,
                       delivered = l.delivered, lost = l.beacon_loss, sent = l.tx.sent, reclaimed = l.tx.reclaimed, first1 = l.first_bad[1],
                       first2 = l.first_bad[2], first3 = l.first_bad[3];
        kpi_IOLockUnlock(g_lock);

        if (input) kpi_IONetworkInterface_flushInputQueue(g_iface);
        if (wake) kpi_IONetworkInterface_signalOutputThread(g_iface, 0u);
        if ((state == mt::LinkState::kUp) != up) {
            up = !up;
            report_link(up);
        }
        up_ms = up ? up_ms + waited : 0u;
        const bool report = up_ms >= kReportMs * (reports + 1u) && reports < kReports;
        if (report) ++reports;
        if (state != last || report) {
            klog("[Q8B-WIFI] link state %u (%s, reason %u)\n", static_cast<unsigned>(state), mt::fail_name(fail),
                 reason);
            klog("[Q8B-WIFI] dropped so far: replayed %u, no packet number %u, bad %u, unprotected %u\n", replayed,
                 no_pn, bad, unprotected);
            klog("[Q8B-WIFI] sent %u (never confirmed %u), received %u, beacon loss events %u; first bad %08x %08x %08x\n", sent, reclaimed,
                 delivered, lost, first1, first2, first3);
            last = state;
        }
        waited = busy ? kBusyMs : kIdleMs;
        if (busy) --busy;
        kpi_IOSleep(waited);
    }
}

void quiesce() noexcept {
    if (!g_lock) return;
    kpi_IOLockLock(g_lock);
    if (!g_quiesced) {
        g_quiesced = true;
        if (g_ap && g_ap->on)
            mt::ap_stop(*g_ap);
        else if (!g_ap)
            mt::leave(*g_control->link);
        if (!g_lent) q8b_wifi_hw::master_off(card().io); /* else its owner does */
    }
    kpi_IOLockUnlock(g_lock);
}

} // namespace malum::q8b_wifi_net
