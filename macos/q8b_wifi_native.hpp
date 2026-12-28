#pragma once
/* Q8B WLAN in macOS (docs/research/2026-12-24-q8b-wifi-native-plan.md): the IO80211 interface of
 * wifi_native_registry.cpp with the Q8B's MT7925 behind it. Boot-arg malum_q8b_wifi=2 starts it (own thread);
 * 1 starts the existing helper driver (q8b_wifi.cpp) instead, 0 or unset neither. */

namespace malum::q8b_wifi_native {

/* Returns at once. */
void start_if_requested() noexcept;
/* Halt or restart: the worker leaves the network and stops the card's DMA. Nothing without the driver. */
void quiesce() noexcept;

} // namespace malum::q8b_wifi_native
