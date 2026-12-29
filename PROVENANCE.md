# Provenance

Source: [dockr69/Dragonfruit](https://github.com/dockr69/Dragonfruit), branch `main`, commit
`234156edea6244379c7bd4682ca7c7c42567fb11`. "Origin" comes from the file's header and the author of its first commit
(`git log --follow` in the source repository); "added" is that commit's date. The history itself is not copied.
Notices and licence texts: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Changes against the source

- `core/mt7925_link.cpp` and its test: a frame to the station alone that was sealed with the group key is dropped. Newer
  than the commit above.
- Files moved from `malum-kext/`, `malum-kext/tools/` and `tests/` into `core/`, `macos/`, `tools/`, `tests/`.
- Include paths in `tools/` and in the test programs follow the new places.
- `core/wifi_native_sae.cpp` includes `hot_memory.hpp` instead of `vma2_kpi.hpp`: it only used `mem_copy` and
  `mem_zero`, which come from there, and so the core no longer needs a generated header.
- The test scripts point at the new places and use the headers in `tests/stubs/` where the source repository runs
  its symbol generator. `test_wifi_sae.py` defines the three helpers it imported from a Raspberry Pi test.

## Upstream driver facts

Comments name the Linux files that facts came from, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Closest to
copied data are the register remap table in `core/mt7925_core.cpp` (from `mt7925/pci.c`) and the capability values in
`core/wlan_frames.cpp` (as `mt7925/init.c` sets them).

## Files

| File | Source path | Origin | Added | Licence |
|---|---|---|---|---|
| `core/bt_link.hpp` | `malum-kext/bt_link.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/bt_wlan_gate.hpp` | `malum-kext/bt_wlan_gate.hpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `core/cyw43455_control.hpp` | `malum-kext/cyw43455_control.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `core/cyw43455_scan.hpp` | `malum-kext/cyw43455_scan.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `core/cyw43455_station.hpp` | `malum-kext/cyw43455_station.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `core/hot_memory.hpp` | `malum-kext/hot_memory.hpp` | Project Malum (cam396) | 2026-12-22 | MIT |
| `core/malum_wifi_q8b_abi.h` | `malum-kext/malum_wifi_q8b_abi.h` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_ap.cpp` | `malum-kext/mt7925_ap.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/mt7925_ap.hpp` | `malum-kext/mt7925_ap.hpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/mt7925_ba.cpp` | `malum-kext/mt7925_ba.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `core/mt7925_ba.hpp` | `malum-kext/mt7925_ba.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `core/mt7925_bt.cpp` | `malum-kext/mt7925_bt.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_bt.hpp` | `malum-kext/mt7925_bt.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_bt_fw.cpp` | `malum-kext/mt7925_bt_fw.cpp` | Dragonfruit (dockr69) | 2026-12-22 | MIT |
| `core/mt7925_bt_fw.hpp` | `malum-kext/mt7925_bt_fw.hpp` | Dragonfruit (dockr69) | 2026-12-22 | MIT |
| `core/mt7925_control.cpp` | `malum-kext/mt7925_control.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_control.hpp` | `malum-kext/mt7925_control.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_core.cpp` | `malum-kext/mt7925_core.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_core.hpp` | `malum-kext/mt7925_core.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_diag.cpp` | `malum-kext/mt7925_diag.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `core/mt7925_diag.hpp` | `malum-kext/mt7925_diag.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `core/mt7925_dma.cpp` | `malum-kext/mt7925_dma.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_dma.hpp` | `malum-kext/mt7925_dma.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_link.cpp` | `malum-kext/mt7925_link.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_link.hpp` | `malum-kext/mt7925_link.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_mcu.cpp` | `malum-kext/mt7925_mcu.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_mcu.hpp` | `malum-kext/mt7925_mcu.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_radio.cpp` | `malum-kext/mt7925_radio.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_radio.hpp` | `malum-kext/mt7925_radio.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_rx.cpp` | `malum-kext/mt7925_rx.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_rx.hpp` | `malum-kext/mt7925_rx.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_sta.cpp` | `malum-kext/mt7925_sta.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/mt7925_sta.hpp` | `malum-kext/mt7925_sta.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/radio_boot_data.hpp` | `malum-kext/radio_boot_data.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `core/wifi_boot_firmware.hpp` | `malum-kext/wifi_boot_firmware.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `core/wifi_native_sae.cpp` | `malum-kext/wifi_native_sae.cpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `core/wifi_native_sae.hpp` | `malum-kext/wifi_native_sae.hpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `core/wifi_native_wpa2.cpp` | `malum-kext/wifi_native_wpa2.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `core/wifi_native_wpa2.hpp` | `malum-kext/wifi_native_wpa2.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `core/wlan_ap.cpp` | `malum-kext/wlan_ap.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/wlan_ap.hpp` | `malum-kext/wlan_ap.hpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/wlan_authenticator.cpp` | `malum-kext/wlan_authenticator.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/wlan_authenticator.hpp` | `malum-kext/wlan_authenticator.hpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `core/wlan_frames.cpp` | `malum-kext/wlan_frames.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `core/wlan_frames.hpp` | `malum-kext/wlan_frames.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_identity.hpp` | `malum-kext/bt_identity.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_phy.hpp` | `malum-kext/bt_phy.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_port_core.hpp` | `malum-kext/bt_port_core.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_port_q8b.cpp` | `malum-kext/bt_port_q8b.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_port_q8b.hpp` | `malum-kext/bt_port_q8b.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/bt_trace.hpp` | `malum-kext/bt_trace.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/cyw43455_backplane.hpp` | `malum-kext/cyw43455_backplane.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `macos/cyw43455_firmware.hpp` | `malum-kext/cyw43455_firmware.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `macos/cyw43455_link.hpp` | `malum-kext/cyw43455_link.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum; layouts and numbers as in Linux brcmfmac | 2026-12-16 | MIT; ISC notice (Broadcom) |
| `macos/device_memory.hpp` | `malum-kext/device_memory.hpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `macos/kheap.hpp` | `malum-kext/kheap.hpp` | Dragonfruit (dockr69) | 2026-12-21 | MIT |
| `macos/mt7925_bt_usb.cpp` | `malum-kext/mt7925_bt_usb.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/mt7925_bt_usb.hpp` | `malum-kext/mt7925_bt_usb.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/parent/build_malum_kext.py` | `malum-kext/build_malum_kext.py` | Project Malum contributors and Dragonfruit; layout adopted from Pectin | 2026-12-07 | MIT |
| `macos/parent/malum_q8b_entry.cpp` | `malum-kext/malum_q8b_entry.cpp` | Dragonfruit (dockr69) | 2026-12-17 | MIT |
| `macos/parent/shutdown_q8b.cpp` | `malum-kext/shutdown_q8b.cpp` | Dragonfruit (dockr69) | 2026-12-21 | MIT |
| `macos/placement_new.hpp` | `malum-kext/placement_new.hpp` | Dragonfruit (dockr69) | 2026-12-20 | MIT |
| `macos/q8b_devtree.hpp` | `malum-kext/q8b_devtree.hpp` | Dragonfruit (dockr69) | 2026-12-17 | MIT |
| `macos/q8b_pcie.hpp` | `malum-kext/q8b_pcie.hpp` | Dragonfruit (dockr69) | 2026-12-23 | MIT |
| `macos/q8b_pcie_state.hpp` | `malum-kext/q8b_pcie_state.hpp` | Dragonfruit (dockr69) | 2026-12-23 | MIT |
| `macos/q8b_wifi.cpp` | `malum-kext/q8b_wifi.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi.hpp` | `malum-kext/q8b_wifi.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_hw.cpp` | `malum-kext/q8b_wifi_hw.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_hw.hpp` | `malum-kext/q8b_wifi_hw.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_native.cpp` | `malum-kext/q8b_wifi_native.cpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `macos/q8b_wifi_native.hpp` | `malum-kext/q8b_wifi_native.hpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `macos/q8b_wifi_native_ap.cpp` | `malum-kext/q8b_wifi_native_ap.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `macos/q8b_wifi_native_join.cpp` | `malum-kext/q8b_wifi_native_join.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `macos/q8b_wifi_native_report.cpp` | `malum-kext/q8b_wifi_native_report.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `macos/q8b_wifi_native_scan.cpp` | `malum-kext/q8b_wifi_native_scan.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `macos/q8b_wifi_native_state.hpp` | `malum-kext/q8b_wifi_native_state.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `macos/q8b_wifi_net.cpp` | `malum-kext/q8b_wifi_net.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_net.hpp` | `malum-kext/q8b_wifi_net.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_probe.cpp` | `malum-kext/q8b_wifi_probe.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/q8b_wifi_probe.hpp` | `malum-kext/q8b_wifi_probe.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `macos/serial_stream.hpp` | `malum-kext/serial_stream.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/usb_mac.hpp` | `malum-kext/usb_mac.hpp` | Dragonfruit (dockr69) | 2026-12-18 | MIT |
| `macos/vma2_kpi.hpp` | `malum-kext/vma2_kpi.hpp` | Project Malum (cam396) | 2026-12-07 | MIT |
| `macos/wifi_fast.hpp` | `malum-kext/wifi_fast.hpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `macos/wifi_io80211_26b131.hpp` | `malum-kext/wifi_io80211_26b131.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_link_report.hpp` | `malum-kext/wifi_link_report.hpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `macos/wifi_native_channels.hpp` | `malum-kext/wifi_native_channels.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_registry.cpp` | `malum-kext/wifi_native_registry.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_registry.hpp` | `malum-kext/wifi_native_registry.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_scan_events.cpp` | `malum-kext/wifi_native_scan_events.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_scan_worker.hpp` | `malum-kext/wifi_native_scan_worker.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_skywalk.cpp` | `malum-kext/wifi_native_skywalk.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_skywalk.hpp` | `malum-kext/wifi_native_skywalk.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_join.cpp` | `malum-kext/wifi_native_wcl_join.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_join.hpp` | `malum-kext/wifi_native_wcl_join.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_kernel.cpp` | `malum-kext/wifi_native_wcl_kernel.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_kernel.hpp` | `malum-kext/wifi_native_wcl_kernel.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_scan.cpp` | `malum-kext/wifi_native_wcl_scan.cpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_native_wcl_scan.hpp` | `malum-kext/wifi_native_wcl_scan.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_sdio_bcm2712.hpp` | `malum-kext/wifi_sdio_bcm2712.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_sdio_dat1.hpp` | `malum-kext/wifi_sdio_dat1.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_sdio_perf.hpp` | `malum-kext/wifi_sdio_perf.hpp` | Project Malum (cam396) | 2026-12-16 | MIT |
| `macos/wifi_sdio_protocol.hpp` | `malum-kext/wifi_sdio_protocol.hpp` | Pectin (Cosmo, `60541f9`), via Project Malum | 2026-12-16 | MIT |
| `macos/wifi_tx_rings.hpp` | `malum-kext/wifi_tx_rings.hpp` | Project Malum (cam396) | 2026-12-22 | MIT |
| `macos/xhci_raw.hpp` | `malum-kext/xhci_raw.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/authenticator_driver.cpp` | `tests/authenticator_driver.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tests/bt_usb_gate_driver.cpp` | `tests/bt_usb_gate_driver.cpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/bt_usb_gate_stubs/device_memory.hpp` | `tests/bt_usb_gate_stubs/device_memory.hpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/bt_usb_gate_stubs/q8b_devtree.hpp` | `tests/bt_usb_gate_stubs/q8b_devtree.hpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/bt_usb_gate_stubs/vma2_kpi.hpp` | `tests/bt_usb_gate_stubs/vma2_kpi.hpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/bt_wlan_gate_driver.cpp` | `tests/bt_wlan_gate_driver.cpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/changed_frames.hpp` | `tests/changed_frames.hpp` | Project Malum (cam396) | 2026-12-22 | MIT |
| `tests/mt7925_ap_driver.cpp` | `tests/mt7925_ap_driver.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tests/mt7925_ba_driver.cpp` | `tests/mt7925_ba_driver.cpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `tests/mt7925_bt.cpp` | `tests/mt7925_bt.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_bt_fake.hpp` | `tests/mt7925_bt_fake.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_bt_fw.cpp` | `tests/mt7925_bt_fw.cpp` | Dragonfruit (dockr69) | 2026-12-22 | MIT |
| `tests/mt7925_core_driver.cpp` | `tests/mt7925_core_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_dma_driver.cpp` | `tests/mt7925_dma_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_fake.hpp` | `tests/mt7925_fake.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_link_driver.cpp` | `tests/mt7925_link_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/mt7925_radio_driver.cpp` | `tests/mt7925_radio_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/q8b_wifi_native_card.hpp` | `tests/q8b_wifi_native_card.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `tests/q8b_wifi_native_driver.cpp` | `tests/q8b_wifi_native_driver.cpp` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/q8b_wifi_native_ht_cases.hpp` | `tests/q8b_wifi_native_ht_cases.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `tests/q8b_wifi_native_join_cases.hpp` | `tests/q8b_wifi_native_join_cases.hpp` | Dragonfruit (dockr69) | 2026-12-27 | MIT |
| `tests/share_driver.cpp` | `tests/share_driver.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tests/test_bt_wlan_gate.py` | `tests/test_bt_wlan_gate.py` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/test_mt7925_bt.py` | `tests/test_mt7925_bt.py` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/test_mt7925_bt_fw.py` | `tests/test_mt7925_bt_fw.py` | Dragonfruit (dockr69) | 2026-12-22 | MIT |
| `tests/test_mt7925_core.py` | `tests/test_mt7925_core.py` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/test_mt7925_dma.py` | `tests/test_mt7925_dma.py` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/test_mt7925_radio.py` | `tests/test_mt7925_radio.py` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/test_q8b_wifi_native.py` | `tests/test_q8b_wifi_native.py` | Dragonfruit (dockr69) | 2026-12-26 | MIT |
| `tests/test_q8b_wpa.py` | `tests/test_q8b_wpa.py` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/test_share.py` | `tests/test_share.py` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tests/test_wifi_sae.py` | `tests/test_wifi_sae.py` | Project Malum (cam396) | 2026-12-21 | MIT |
| `tests/wifi_sae_driver.cpp` | `tests/wifi_sae_driver.cpp` | Project Malum (cam396) | 2026-12-21 | MIT |
| `tests/wlan_ap_driver.cpp` | `tests/wlan_ap_driver.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tests/wlan_driver.cpp` | `tests/wlan_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/wlan_frames_build.hpp` | `tests/wlan_frames_build.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tests/wpa2_fuzz.cpp` | `tests/wpa2_fuzz.cpp` | Project Malum (cam396) | 2026-12-22 | MIT |
| `tests/wpa_driver.cpp` | `tests/wpa_driver.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tools/malum-share.cpp` | `malum-kext/tools/malum-share.cpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tools/malum-wifid.cpp` | `malum-kext/tools/malum-wifid.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tools/malum_share_plan.hpp` | `malum-kext/tools/malum_share_plan.hpp` | Dragonfruit (dockr69) | 2026-12-28 | MIT |
| `tools/malum_wifi_conf.hpp` | `malum-kext/tools/malum_wifi_conf.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tools/malum_wpa.cpp` | `malum-kext/tools/malum_wpa.cpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |
| `tools/malum_wpa.hpp` | `malum-kext/tools/malum_wpa.hpp` | Dragonfruit (dockr69) | 2026-12-24 | MIT |

## Written for this repository or generated

| File | What |
|---|---|
| `README.md`, `PROVENANCE.md`, `THIRD_PARTY_NOTICES.md`, `.gitignore`, `.github/workflows/tests.yml` | documentation and CI, MIT |
| `tests/test_wpa2_fuzz.py` | the WPA2 case of the source's `tests/test_changed_frames.py`, MIT |
| `tests/stubs/q8b_layout.h` | the one constant the DMA test reads from the source's loader header, MIT |
| `tests/stubs/vma2_kpi_slots.hpp` | unedited output of the source's `malum-kext/gen_vma2_kpi.py --synthetic`: placeholder numbers, MIT |
| `LICENSE`, `licenses/pectin.txt`, `licenses/broadcom-isc.txt` | copied unchanged |
