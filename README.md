# MT7925 Wi-Fi and Bluetooth driver core, with its macOS on ARM glue

A driver for the MediaTek MT7925 (PCIe Wi-Fi, USB Bluetooth), written in freestanding C++20 for macOS on a
non-Apple ARM64 board (Radxa Dragon Q8B, Qualcomm SC8280XP). It is extracted from
[Dragonfruit](https://github.com/dockr69/Dragonfruit), a port of
[Project Malum](https://github.com/Cam396/ProjectMalum) by cam396, for people who want to bring this card up on
macOS on ARM or on another system.

It is experimental. It is not a finished driver, and you cannot install it.

## What is here

| Directory | Content | Builds here |
|---|---|---|
| `core/` | DMA rings, firmware download, MCU commands, radio, station, link, access point, block ack, 802.11 frames, WPA2 and WPA3, Bluetooth bring-up. Reaches hardware only through small callback structures. | Yes, host tests |
| `macos/` | PCIe and USB glue, IO80211/WCL interface, Ethernet-style network interface, serial port for Bluetooth, for one macOS build (27.2.1). | **No** |
| `macos/parent/` | Three files of the source project that call into the driver: its build script, kernel entry and shutdown. One test reads them. | **No** |
| `tools/` | `malum-wifid` (root helper: WPA2 handshake), `malum-share` (LAN bridge and access point switch). | On macOS, through the tests |
| `tests/` | Host tests against fake hardware. | Yes |

`macos/` does not build standalone. It calls kernel functions and vtable slots that the source project finds in a
macOS kernel image and links in with its own build. The tests compile some of it against stubs and run it on the
host (`q8b_wifi_native*`, `wifi_native_wcl_*`, `wifi_native_scan_events`, `mt7925_bt_usb`); the other files have no
test here. Nothing here links into a kernel, and `macos/parent/build_malum_kext.py` does not build anything from
this repository.

`tools/` talks to the driver's kernel service, so it is only useful together with a running driver.

## State on real hardware

All measured by the source project on a Radxa Dragon Q8B with macOS 27.2.1, from its
[notes on this card](https://github.com/dockr69/sc8280xp-notes/blob/main/docs/wifi-bluetooth-mt7925.md). Nothing was
measured with this extracted repository. Chip ID 0x7925, revision 0x8a00. Speeds are TCP, in Mbit/s, "from / to"
the board.

| Station | Result | Date |
|---|---|---|
| Passive scan, 2.4, 5 and 6 GHz | 31 to 40 networks | 2026-12-24 |
| WPA2-PSK join, without HT | 600 of 600 pings, 3.4 ms average; about 19 / 16 | 2026-12-24 |
| 802.11ax, 40 MHz | about 245 / 280 | 2026-12-27 |
| 802.11be, one link, 40 MHz | 138-167 / 268-275 | 2026-12-27 |
| 6 GHz, 160 MHz, 802.11be | 146-174 / 295-304: not faster, the 32-buffer receive ring overflows | 2026-12-28 |
| WPA3-Personal | joined a mixed WPA2/WPA3 network | 2026-12-27 |

| Access point (WPA2-PSK, up to four stations) | Result (one phone, through a bridge) | Date |
|---|---|---|
| 2.4 GHz, 802.11n, 20 MHz | 55-59 / 64-77 | 2026-12-28 |
| 5 GHz, 802.11ac, 80 MHz, channel 36 | 291-314 / 176-200 | 2026-12-28 |

Longer use of the access point is not tested. Switching the card between station and access point takes about two
seconds, because the firmware is loaded again.

Bluetooth: a keyboard and a mouse pair and work (2026-12-24). Bluetooth failed to start in 4 of 11 boots while the
Wi-Fi firmware was loading at the same time (2026-12-25); Wi-Fi now waits for Bluetooth, and 20 later starts were
fine (2026-12-27/28). A mouse can still drop out when Wi-Fi starts.

Comments in the code such as "not yet seen on this board" are older than these measurements. Some behaviour is only
host-tested, for example WPA3 with hash-to-element, WPA3-only networks and SA Query.

**Firmware releases differ.** With the RAM code dated 2026-11-26 the card kept the access point's block-ack action
frames and sent only about one 802.11n frame per millisecond. The releases of 2025-12-10, 2026-08-13 and 2026-10-16
passed those frames to the host.

## What is missing

- Multi-link operation (802.11be runs on one link).
- A-MSDU reception: such frames are dropped.
- Interrupts, MSI included. The card is polled.
- A larger receive ring by default. The 1 MiB DMA pool with 128-entry rings is used only if the boot loader
  reserves it and says so; otherwise 256 KiB and a 32-entry data ring, which limits receive speed.
- Access point: no WPA3, no protected management frames (a forged goodbye disconnects a station), no 802.11ax/be,
  aggregation on TID 0 only.
- Access point, replay protection: message 3 of the handshake carries group RSC 0 (`kNoGroupRsc` in
  `core/mt7925_ap.cpp`), so a station that joins later accepts replayed group frames.
- Host-started transmit aggregation never got an answer on the board; the firmware appears to do it itself.
- Rate and power tables per channel are not programmed.
- Regulatory domains other than world-wide and Germany.
- Hidden networks are not found (the scan is passive). Open networks are refused by the macOS station.
- Why transmit stays slower than receive is not known.

## Architecture

```
macOS (IO80211, IONetworkingFamily, /dev/cu.BLTH)          tools/malum-wifid, malum-share (root)
        |                                                              | user client
macos/  q8b_wifi_native*  wifi_native_*      q8b_wifi, q8b_wifi_net ---+
        q8b_wifi_hw (PCIe, DMA memory, firmware)      mt7925_bt_usb (xHCI)      bt_port_q8b
        |  mt7925::Io + Pool                                 |  mt7925bt::Usb        | bt::Controller / Host
core/   mt7925_link | mt7925_ap | mt7925_control         mt7925_bt, mt7925_bt_fw
        mt7925_sta, mt7925_ba, mt7925_diag, mt7925_radio
        mt7925_mcu, mt7925_dma, mt7925_rx, mt7925_core
        wlan_frames, wlan_ap, wlan_authenticator, wifi_native_wpa2, wifi_native_sae
```

- `mt7925_core`: BAR0 register access with the remap windows, ownership handshake, parsers for the firmware files.
- `mt7925_dma`, `mt7925_mcu`: subsystem reset, DMA rings, commands and events, ROM patch and RAM code download.
- `mt7925_radio`, `mt7925_sta`: regulatory tables, interface, scan, station records, keys, transmit descriptor.
- `mt7925_link`: one station from scan to data, with replay protection and block ack (`mt7925_ba`).
- `mt7925_ap`, `wlan_ap`, `wlan_authenticator`: the access point.

The core has no threads, locks, allocation or clock of its own. The caller owns one lock around each card, calls a
`poll` function, and tells it how much time passed. Received data from the air is length-checked before use.

There are two station paths in `macos/`. With `q8b_wifi_native*` macOS's own Wi-Fi menu drives the card, and the
4-way handshake (`wifi_native_wpa2`) runs in the kernel with the key macOS hands over. With `q8b_wifi` and
`q8b_wifi_net` the card appears as an Ethernet interface, and `tools/malum-wifid` does the handshake in user space.

The `wifi_native_wpa2` and `wifi_native_sae` files were first written for another chip (CYW43455) and take a few
types from the `cyw43455_*.hpp` headers, which is why those are in `core/`.

## Run the tests

Needs Python 3.10 or later and `clang++` or `g++` with C++20, AddressSanitizer and UndefinedBehaviorSanitizer. No
Python packages. From the repository root:

```sh
python3 -m unittest discover -s tests
```

On Linux the tests that need Apple frameworks (`test_q8b_wpa.py`, building `malum-share`) are skipped. Tests with
real firmware files are skipped unless you set `MT7925_FW` to a directory with linux-firmware's `mediatek/mt7925/`
files, and `MALUM_MT7925_BT_FW` to the Bluetooth file.

The tests run against a fake card that this project wrote. They check the driver against the project's
understanding of the hardware, not against the hardware.

## Porting

The core compiles with `-std=c++20 -ffreestanding -fno-exceptions -fno-rtti` and needs `memcpy` from the
environment. It has only been run little-endian. Put `core/` on the include path.

**Wi-Fi (PCIe 14c3:7925).** The host provides:

1. `mt7925::Io` (`mt7925_core.hpp`): 32-bit `rd` and `wr` at BAR0 offsets, `sleep_us`, the BAR size, and an optional
   `note` that is called before accesses that might never return.
2. `mt7925::Pool` (`mt7925_dma.hpp`): physically contiguous DMA memory, page aligned, below 4 GiB, mapped uncached,
   256 KiB (or 1 MiB, see `pool_bytes`). Write back dirty cache lines before the card sees it.
3. `mt7925::Work`: a buffer structure for one caller, from your heap.
4. PCI setup: memory decode and bus mastering on, INTx off. Before the first BAR access, check that the root port's
   power, clocks and link are up: on SC8280XP a read that nothing answers stops the machine.
5. The two firmware files in memory.

`macos/q8b_wifi_hw.cpp`, function `bring_up`, is the worked example: ownership handshake, chip ID, subsystem reset,
`dma_start`, `load_patch`, `load_ram`, capabilities, `radio_setup`, `add_interface`, `load_clc`. Stop DMA and bus
mastering before the memory is reused.

Then, for a station: fill `Link` with a `LinkHost` (where EAPOL and data frames go), call `join`, then `poll`
regularly, `send` for outgoing Ethernet frames, `install_key` and `authorize` after the handshake. WPA3 needs a
`SaeHost` around `SaeExchange` and a random source. For an access point see `mt7925_ap.hpp`.

**Bluetooth (USB).** Provide `mt7925bt::Usb` (`mt7925_bt.hpp`): control transfers, interrupt and bulk endpoints,
sleep, time, log. The HCI side is `bt_link.hpp`. Start Wi-Fi only after Bluetooth is up (`bt_wlan_gate.hpp`).

## Firmware

Not included. Get it from
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git), directory
`mediatek/mt7925/`, and follow its licence:

- `WIFI_MT7925_PATCH_MCU_1_1_hdr.bin`
- `WIFI_RAM_CODE_MT7925_1_1.bin`
- `BT_RAM_CODE_MT7925_1_1_hdr.bin`

## Regulatory warning

Radio transmission is regulated by law. By default the driver uses the firmware's world-wide rules. The only other
setting is Germany (`DE`), which allows the access point channels 12, 13 and 36 to 48; the 5 GHz channels are for
indoor use there. Set a country only where it is true. The driver is not certified, does no radar detection and
does not program per-channel power tables. Using it lawfully is your responsibility.

## Names in the code

Namespaces, macros, boot arguments and file names that contain `malum` or `q8b` are kept as in the source project,
so that changes can move between the two. Comments that mention `docs/` or research notes refer to files of the
source project.

## Credits and licence

MIT, see [LICENSE](LICENSE). Built on [Project Malum](https://github.com/Cam396/ProjectMalum) by cam396 and its
contributors and on [Pectin](https://github.com/Cosmo/pectin) by Cosmo and its contributors. Register and command
facts come from the Linux `mt76` and `btmtk` drivers by MediaTek and others. Details:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [PROVENANCE.md](PROVENANCE.md).

MediaTek, Broadcom, Qualcomm, Radxa, Apple and macOS are names of their owners. This project is not affiliated with
any of them.
