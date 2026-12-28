#pragma once
/* The Wi-Fi link as macOS sees it: an IOEthernetController (IONetworkingFamily, as eth_q8b; not IO80211), so DHCP
 * and the network settings work, and on it the user client of the root helper (malum_wifi_q8b_abi.h). No checksum
 * offload. The default route is not this driver's business: the helper ranks the service last. */
#include "mt7925_control.hpp"

namespace malum::q8b_wifi_net {

/* Attaches the interface with the card's address. `link` must stay; false leaves no interface. */
bool start(mt7925::Link &link, wlan::ScanTable &table) noexcept;
/* The same with the card as an access point; its network starts when malum-share asks for it (MWQ_AP_START). */
bool start(mt7925::Ap &ap) noexcept;
/* The same for a card that another driver owns and lends (q8b_wifi_native_ap.cpp). The interface waits without a link
 * while a thread attaches it; malum-share's start and stop then become requests to the owner, and wait for its answer.
 * The owner asks from its own thread: asked() is kStart: it restarts the card for the access point and calls begin()
 * with the outcome; while that and serve() are true it keeps calling serve(), one turn each; then end(), after which
 * the card is its own again. */
enum class Ask : uint8_t { kNone, kStart, kStop, kGone /* the system goes down */ };
bool offer(mt7925::Ap &ap, mt7925::Country country) noexcept;
Ask asked() noexcept;
bool begin(bool card_ready) noexcept;
bool serve() noexcept;
void end() noexcept;
/* Polls the card until quiesce(): frames in and out, link state, loss of the access point. */
void run() noexcept;
/* Before restart or power off: leave the network and stop touching the card. */
void quiesce() noexcept;

} // namespace malum::q8b_wifi_net
