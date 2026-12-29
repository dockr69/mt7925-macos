# Third-party notices and attribution

This repository is an extract of [dockr69/Dragonfruit](https://github.com/dockr69/Dragonfruit) (commit
`234156edea6244379c7bd4682ca7c7c42567fb11`), a port to the Radxa Dragon Q8B of
[Project Malum](https://github.com/Cam396/ProjectMalum) by cam396. It is MIT licensed, see [LICENSE](LICENSE).
[PROVENANCE.md](PROVENANCE.md) lists every file.

## Pectin

Files whose header says "Ported from Pectin" come from [Pectin](https://github.com/Cosmo/pectin) (commit `60541f9`)
by Cosmo, copyright 2026 pectin contributors, used with permission, under the
[MIT license](licenses/pectin.txt). That is the WPA2 station (`core/wifi_native_wpa2.*`), the CYW43455 headers the
code takes types and constants from, the IO80211 glue (`macos/wifi_native_*`, `macos/wifi_io80211_26b131.hpp`) and a
few helpers. `macos/parent/build_malum_kext.py` adopts a file layout from Pectin, as its header says.

## Broadcom (brcmfmac)

`cyw43455_*.hpp` (in `core/` and `macos/`) carry frame layouts and command, event and structure numbers that are
published in Linux's `brcmfmac`, copyright 2010-2014 Broadcom Corporation, under the
[ISC license](licenses/broadcom-isc.txt). The MT7925 does not use them on the air; the WPA2 and IO80211 code takes
small types and constants from these headers. Copies of a kernel image that contains this code must carry the
notice.

## Linux drivers as a source of facts

The MT7925 code states which Linux files its register numbers, command layouts and ordering were taken from:
`mt76` (`mt7925/`, `mt792x*`, `mt76_connac*`, `dma.c`), copyright MediaTek Inc., Felix Fietkau and others, under
[BSD-3-Clause-Clear](licenses/mediatek-bsd-3-clause-clear.txt) or ISC per file, and `drivers/bluetooth/btmtk.c` / `btmtk.h` (ISC). The Bluetooth code also
names `btusb`, which is GPL licensed, for protocol facts. No Linux source file is included here.

## Standards

`core/wifi_native_sae.cpp` is written from IEEE 802.11-2020, FIPS 180-4, FIPS 198-1, RFC 5869, RFC 9380 and the
addition formulas of Renes, Costello and Batina (2015). The tests use published test values from IEEE 802.11
annex J.10, RFC 4493 and RFC 3394.

## Firmware (not distributed)

The card needs MediaTek's firmware. None is in this repository. It is in
[linux-firmware](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git) under
`mediatek/mt7925/`, with its own redistribution terms (see that repository's `WHENCE` and licence files). The MIT
license here does not cover it.

## Apple

No Apple source, header, binary or kernel symbol list from an Apple file is included. The code under `macos/` talks
to private kernel interfaces of one macOS build through declarations written by the projects named above.
`tests/stubs/vma2_kpi_slots.hpp` holds placeholder vtable numbers for host compilation only.
