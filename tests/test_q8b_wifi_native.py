"""Host tests for the Q8B native Wi-Fi worker (register the interface, answer radio and status, scan).
The worker is compiled against stubbed KPIs, a fake IO80211 registration path and the fake MT7925 with
beacons on its air; the card driver, ScanEvents and the WCL beacon writer are linked in unchanged."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parent / "core"
MACOS = TESTS.parent / "macos"
PARENT = MACOS / "parent"  # parent project files these tests read; nothing here builds them
STUBS = TESTS / "stubs"


def source(name):
    return (CORE if (CORE / name).exists() else MACOS) / name

# The worker, the card driver under it and the shared, chip-independent pieces it links against.
WORKER_SOURCES = ("q8b_wifi_native.cpp", "q8b_wifi_native_scan.cpp", "q8b_wifi_native_join.cpp",
                  "q8b_wifi_native_report.cpp", "q8b_wifi_native_ap.cpp",
                  "wifi_native_wpa2.cpp", "wifi_native_sae.cpp", "wifi_native_scan_events.cpp",
                  "wifi_native_wcl_scan.cpp", "wifi_native_wcl_join.cpp", "mt7925_core.cpp", "mt7925_dma.cpp",
                  "mt7925_mcu.cpp", "mt7925_radio.cpp", "mt7925_sta.cpp", "mt7925_link.cpp", "mt7925_rx.cpp", "mt7925_ba.cpp",
                  "mt7925_diag.cpp",
                  "wlan_frames.cpp")
# Added to the Q8B build for the registration path; already part of the Pi 5 build (unchanged there).
SHARED_SOURCES = ("wifi_native_registry.cpp", "wifi_native_wcl_scan.cpp", "wifi_native_wcl_join.cpp",
                  "wifi_native_wcl_kernel.cpp", "wifi_native_scan_events.cpp", "wifi_sdio_dat1.cpp",
                  "wifi_native_skywalk.cpp", "wifi_native_wpa2.cpp", "wifi_native_sae.cpp")
# Chip-bound to the Pi 5 (BCM2712/CYW43455); must stay out of the Q8B build.
PI_ONLY_SOURCES = ("wifi_native.cpp", "wifi_native_boot.cpp", "wifi_native_join_worker.cpp",
                   "wifi_native_sae_join.cpp", "wifi_native_scan_worker.cpp",
                   "wifi_native_skywalk_radio.cpp")


class TestQ8BWifiNativeWorker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cxx = shutil.which("clang++") or shutil.which("g++")
        if not cxx:
            raise unittest.SkipTest("no host C++ compiler")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = Path(tmp.name) / "q8b_wifi_native_driver"
        subprocess.run(
            [cxx, "-std=c++20", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-Wall", "-Wextra", "-Werror", "-DMALUM_Q8B", "-I", CORE, "-I", MACOS, "-I", STUBS,
             TESTS / "q8b_wifi_native_driver.cpp",
             *(source(name) for name in WORKER_SOURCES), "-o", cls.exe],
            check=True,
        )

    def test_cases(self):
        for case in ("lend", "lend_quiesce", "order", "off", "scan", "join", "keys", "tx", "address", "bootarg1", "bootarg0", "absent",
                     "notboard", "errlock", "errthread", "errreg", "channels", "six", "scan_results", "scan_filter",
                     "scan_broken", "elements", "scan_abort", "scan_off", "scan_dropped", "quiesce", "nocard", "announce", "ht", "ht_no_own_tx", "ht_own_tx", "ht_off", "ht_old_ap", "connect", "wpa3", "wpa3_mixed", "password_wpa2", "wpa3_no_downgrade", "forged_beacon", "wpa3_wrong_password", "wrong_password", "handshake_timeout", "no_answer", "unsupported", "leave", "deauthenticated", "power_off_connected", "scan_connected", "private_address", "abort_join"):
            with self.subTest(case):
                r = subprocess.run([self.exe, case], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestQ8BWifiNativeBuild(unittest.TestCase):
    def test_sources(self):
        sys.path.insert(0, str(PARENT))
        self.addCleanup(sys.path.remove, str(PARENT))
        import build_malum_kext as b

        # the new worker is Q8B-only
        self.assertIn("q8b_wifi_native.cpp", b.SOURCES_Q8B)
        self.assertNotIn("q8b_wifi_native.cpp", b.SOURCES)
        # the shared registration path is in the Q8B build (and stays in the Pi 5 build, unchanged)
        for name in SHARED_SOURCES:
            self.assertIn(name, b.SOURCES_Q8B, name)
            self.assertIn(name, b.SOURCES, name)
        # the chip-bound Pi 5 pieces stay out of the Q8B build
        for name in PI_ONLY_SOURCES:
            self.assertNotIn(name, b.SOURCES_Q8B, name)

    def test_registry_names_the_chip_it_runs_on(self):
        source = (MACOS / "wifi_native_registry.cpp").read_text()
        for name in ("driver_version", "hardware_version"):
            body = source.split(f"IOReturn {name}(")[1].split("\n}\n")[0]
            q8b, pi5 = body.split("#ifdef MALUM_Q8B")[1].split("#else")
            self.assertIn("MediaTek MT7925", q8b, name)
            self.assertIn("Broadcom CYW43455", pi5.split("#endif")[0], name)

    def test_entry_hook(self):
        source = (PARENT / "malum_q8b_entry.cpp").read_text()
        self.assertIn("q8b_wifi_native::start_if_requested()", source)

    def test_registry_counts_the_scans_it_cancels(self):
        source = (MACOS / "wifi_native_registry.cpp").read_text()
        for name in ("power_requested", "queue_scan_abort"):
            body = source.split(f"IOReturn {name}(")[1].split("\n}\n")[0]
            self.assertIn("#ifdef MALUM_Q8B", body, name)
            self.assertIn("++station.scans_dropped", body, name)

    def test_registry_asks_for_the_availability_event_again(self):
        source = (MACOS / "wifi_native_registry.cpp").read_text()
        body = source.split("IOReturn power_requested(")[1].split("\n}\n")[0]
        self.assertIn("station.announce_pending = true;", body)

    def test_shutdown_stops_the_card(self):
        self.assertIn("q8b_wifi_native::quiesce()", (PARENT / "shutdown_q8b.cpp").read_text())

    def test_only_answers_to_value_two(self):
        worker = (MACOS / "q8b_wifi_native.cpp").read_text()
        self.assertIn('"malum_q8b_wifi"', worker)
        self.assertIn("!= 2", worker)


if __name__ == "__main__":
    unittest.main()
