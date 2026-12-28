/* Halt/restart quiesce for the Q8B (see shutdown_q8b.hpp), the Pi 5's shutdown_pi5.cpp with the Q8B's masters.
 *
 * It runs from malum_halt_hook(), which build_malum_kext.py puts in front of the PSCI call that replaces
 * halt_all_cpus(): on the shutting-down thread, with the filesystems unmounted and the drivers alive. The original
 * halt_all_cpus() ran the "IOPlatformHaltRestartAction" list there, the replacement does not; the service below
 * stays for kernels with the original. Only its callPlatformFunction() is overridden, other calls are forwarded.
 *
 * Order: Ethernet, Wi-Fi, audio (the DSP only reads; bounded at 100 ms), the USB gadget and the USB host first (quick;
 * xHCI's halt is bounded at 16 ms), the NVMe last
 * (its notification can take seconds). */

#include "shutdown_q8b.hpp"
#include "eth_q8b.hpp"
#include "nvme_core.hpp"
#include "q8b_fan_kext.hpp"
#include "q8b_audio_kext.hpp"
#include "q8b_wifi_native.hpp"
#include "q8b_wifi_net.hpp"
#include "usbdev_q8b.hpp"
#include "quiesce_policy.hpp"
#include "vma2_kpi.hpp"
#include "xhci_rp1.hpp"

namespace malum::shutdown_q8b {

namespace {

using CallPlatformFunctionFn = IOReturn (*)(void *self, const OSObject *name, bool wait, void *p1, void *p2,
                                            void *p3, void *p4);

constexpr const char kHaltRestartActionKey[] = "IOPlatformHaltRestartAction";

CallPlatformFunctionFn g_base_call = nullptr;
bool g_quiesced = false;
bool g_registered = false;

bool name_is(const OSObject *sym, const char *want) noexcept {
    const char *s = sym ? kpi_OSString_getCStringNoCopy(sym) : nullptr;
    if (!s) return false;
    while (*s && *s == *want) {
        ++s;
        ++want;
    }
    return *s == *want;
}

IOReturn svc_callPlatformFunction(void *self, const OSObject *name, bool wait, void *p1, void *p2, void *p3,
                                  void *p4) noexcept {
    if (name_is(name, kHaltRestartActionKey)) {
        uint32_t type = 0u;
        if (quiesce::decode_halt_action(reinterpret_cast<uintptr_t>(p1), reinterpret_cast<uintptr_t>(p2), &type))
            quiesce_all(type == quiesce::kPeRestartCpu ? "restart" : "halt");
        return kIOReturnSuccess;
    }
    return g_base_call ? g_base_call(self, name, wait, p1, p2, p3, p4) : kIOReturnUnsupported;
}

} // namespace

void quiesce_all(const char *why) noexcept {
    if (__atomic_exchange_n(&g_quiesced, true, __ATOMIC_ACQ_REL)) return;
    const uint64_t t0 = now_usec();
    klog("[Q8B-QUIESCE] %s: stopping DMA masters before PSCI\n", why);
    q8b_fan_kext::release(); /* the PMIC keeps the duty across a restart */
    eth_q8b::quiesce();
    q8b_wifi_net::quiesce(); /* nothing without the driver */
    q8b_wifi_native::quiesce();
    q8b_audio::quiesce();
    usbdev_q8b::quiesce();
    xhci::quiesce();
    const bool nvme_ok = nvme_core::shutdown_notify(0u);
    klog("[Q8B-QUIESCE] done in %u ms (nvme=%s)\n", static_cast<uint32_t>((now_usec() - t0) / 1000ULL),
         nvme_ok ? "shut down" : "absent or not confirmed");
}

bool register_quiesce() noexcept {
    uint32_t mode = 1u;
    (void)kpi_PE_parse_boot_argn("malum_quiesce", &mode, sizeof(mode));
    if (mode == 0u) {
        klog("[Q8B-QUIESCE] disabled by malum_quiesce=0\n");
        return false;
    }
    auto *provider = kpi_IOService_getResourceService();
    auto *svc = provider ? kpi_IOService_alloc(&kpi_gMetaClass_IOService) : nullptr;
    if (!svc) return false;
    if (!kpi_IOService_init(svc, nullptr)) {
        kpi_OSObject_release(reinterpret_cast<OSObject *>(svc));
        return false;
    }
    uint64_t *vptr = clone_vtable(kpi_vtable_IOService, kpi::kVtableSlotsIOService);
    if (!vptr) {
        kpi_OSObject_release(reinterpret_cast<OSObject *>(svc));
        return false;
    }
    g_base_call = reinterpret_cast<CallPlatformFunctionFn>(vptr[kpi::kSlotCallPlatformFunction]);
    set_vslot(vptr, kpi::kSlotCallPlatformFunction, svc_callPlatformFunction);
    install_vptr(svc, vptr);
    kpi_IORegistryEntry_setName(svc, "MalumQ8BQuiesce", nullptr);
    OSObject *prio = kpi_OSNumber_withNumber(quiesce::kActionPriority, 32u); /* read by registerService() */
    const bool prio_ok = prio && kpi_IORegistryEntry_setPropObj(svc, kHaltRestartActionKey, prio);
    if (prio) kpi_OSObject_release(prio);
    if (!prio_ok || !kpi_IOService_attach(svc, provider)) {
        klog("[Q8B-QUIESCE] could not publish the halt/restart action\n");
        return false;
    }
    kpi_IOService_registerService(svc, 0u);
    __atomic_store_n(&g_registered, true, __ATOMIC_RELEASE);
    klog("[Q8B-QUIESCE] halt/restart action registered (priority %u)\n", quiesce::kActionPriority);
    if (mode == 2u) quiesce_all("test (malum_quiesce=2)");
    return true;
}

} // namespace malum::shutdown_q8b

namespace {

/* Every step above has its own limit, but a lock held by a stuck thread has none, and nothing else would end the
 * wait: the board would stay on until somebody pulls the plug. The steps' limits add up to less than this. */
constexpr uint32_t kDeadlineMs = 25000;

void deadline(void *function) noexcept {
    kpi_IOSleep(kDeadlineMs);
    malum::klog("[Q8B-QUIESCE] not done after %u ms: going down without it\n", kDeadlineMs);
    for (;;) {
        register uint64_t x0 __asm__("x0") = reinterpret_cast<uintptr_t>(function);
        __asm__ volatile("hvc #0" : "+r"(x0) : : "x1", "x2", "x3", "memory");
        kpi_IOSleep(1000);
    }
}

} // namespace

/* Called by the patched halt_all_cpus(reboot); see hook_halt() in build_malum_kext.py. */
extern "C" void malum_halt_hook(uint32_t reboot) {
    using namespace malum;
    uint64_t daif = 0u;
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    /* With interrupts masked this is not reboot(2): no locks, the board just goes down. */
    if ((daif & 0x80u) || !__atomic_load_n(&shutdown_q8b::g_registered, __ATOMIC_ACQUIRE)) return;
    const uintptr_t psci = reboot ? 0x84000009u : 0x84000008u; /* SYSTEM_RESET, SYSTEM_OFF */
    if (!kpi_IOCreateThread(deadline, reinterpret_cast<void *>(psci)))
        klog("[Q8B-QUIESCE] no thread for the deadline\n");
    shutdown_q8b::quiesce_all(reboot ? "restart" : "halt");
}
