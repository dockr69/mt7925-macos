#pragma once
/* Host stand-ins for the KPI that mt7925_bt_usb.cpp uses (tests/bt_usb_gate_driver.cpp). */
#include <stddef.h>
#include <stdint.h>

namespace malum {
struct IOLock {};
using IOThreadFunc = void (*)(void *arg);
template <typename... Args> inline void klog(const char *, Args...) noexcept {}
inline uint64_t now_usec() noexcept {
    return 0u;
}
inline void udelay(uint32_t) noexcept {}
inline void mem_copy(void *d, const void *s, size_t n) noexcept {
    __builtin_memcpy(d, s, n);
}
inline void mem_zero(void *d, size_t n) noexcept {
    __builtin_memset(d, 0, n);
}
} // namespace malum

void kpi_IOSleep(unsigned int milliseconds);
void *kpi_IOMallocData(size_t size);
malum::IOLock *kpi_IOLockAlloc(void);
void kpi_IOLockLock(malum::IOLock *lock);
void kpi_IOLockUnlock(malum::IOLock *lock);
uintptr_t kpi_ml_static_ptovirt(uint64_t paddr);
int kpi_PE_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_len);
void *kpi_IOCreateThread(malum::IOThreadFunc fn, void *arg);
