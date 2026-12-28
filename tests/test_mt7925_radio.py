"""MT7925 radio setup, scan and the parsers of what comes from the air, on the fake card and under a fuzzer
(tests/mt7925_radio_driver.cpp, tests/wlan_driver.cpp)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PARSERS = ["core/wlan_frames.cpp", "core/mt7925_rx.cpp"]
CARD = ["core/mt7925_core.cpp", "core/mt7925_dma.cpp", "core/mt7925_mcu.cpp",
        "core/mt7925_radio.cpp", *PARSERS]
LINK = [*CARD, "core/mt7925_sta.cpp", "core/mt7925_link.cpp", "core/mt7925_ba.cpp", "core/mt7925_diag.cpp", "core/mt7925_control.cpp", "core/mt7925_ap.cpp",
        "core/wlan_ap.cpp", "core/wlan_authenticator.cpp", "core/wifi_native_wpa2.cpp",
        "core/wifi_native_sae.cpp"]
FLAGS = ["-std=c++20", "-g", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all"]


def build(out, driver, sources, extra=()):
    cxx = shutil.which("clang++") or shutil.which("g++")
    subprocess.run([cxx, *FLAGS, *extra, *[str(ROOT / s) for s in [driver, *sources]], "-o", out], check=True)


class Drivers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.radio = str(Path(cls.tmp.name) / "radio")
        cls.parsers = str(Path(cls.tmp.name) / "parsers")
        build(cls.radio, "tests/mt7925_radio_driver.cpp", CARD)
        build(cls.parsers, "tests/wlan_driver.cpp", PARSERS)
        cls.link = str(Path(cls.tmp.name) / "link")
        build(cls.link, "tests/mt7925_link_driver.cpp", LINK)
        cls.ba = str(Path(cls.tmp.name) / "ba")
        build(cls.ba, "tests/mt7925_ba_driver.cpp", ["core/mt7925_ba.cpp", "core/wlan_frames.cpp"])

        cls.ap = str(Path(cls.tmp.name) / "ap")
        build(cls.ap, "tests/wlan_ap_driver.cpp", [*CARD, "core/mt7925_sta.cpp", "core/mt7925_diag.cpp",
                                                  "core/wlan_ap.cpp"])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_scenario(self, exe, name):
        r = subprocess.run([exe, name], capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.endswith("OK\n"), r.stdout)

    def test_receive_reorder_and_block_ack_frames(self):
        r = subprocess.run([self.ba], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_access_point_beacon_and_commands(self) -> None:
        r = subprocess.run([self.ap], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "ap: OK\n"), r.stderr)

    def test_access_point_handshake(self) -> None:
        exe = str(Path(self.tmp.name) / "authenticator")
        build(exe, "tests/authenticator_driver.cpp",
              ["core/wlan_authenticator.cpp", "core/wifi_native_wpa2.cpp", "core/wifi_native_sae.cpp"])
        r = subprocess.run([exe], capture_output=True, text=True, timeout=120)
        self.assertEqual((r.returncode, r.stdout), (0, "authenticator: OK\n"), r.stderr)

    def test_access_point(self) -> None:
        exe = str(Path(self.tmp.name) / "access_point")
        build(exe, "tests/mt7925_ap_driver.cpp",
              LINK)
        r = subprocess.run([exe], capture_output=True, text=True, timeout=120)
        self.assertEqual((r.returncode, r.stdout), (0, "access point: OK\n"), r.stderr)

    def test_beacons_and_security_types(self):
        self.run_scenario(self.parsers, "beacons")

    def test_scan_table(self):
        self.run_scenario(self.parsers, "table")

    def test_full_data_ring_holds_no_answer_up(self) -> None:
        self.run_scenario(self.link, "clogged")

    def test_six_ghz(self) -> None:
        self.run_scenario(self.parsers, "six")
        self.run_scenario(self.link, "six")

    def test_access_point_holds_frames_back(self) -> None:
        self.run_scenario(self.link, "held")

    def test_eht(self) -> None:
        self.run_scenario(self.parsers, "eht")

    def test_wide_channel_commands(self) -> None:
        self.run_scenario(self.link, "wide")

    def test_protected_management_frames(self) -> None:
        self.run_scenario(self.link, "protected")

    def test_channel_widths(self) -> None:
        self.run_scenario(self.parsers, "widths")

    def test_he_elements(self) -> None:
        self.run_scenario(self.parsers, "he")

    def test_two_rsn_elements(self) -> None:
        self.run_scenario(self.parsers, "two_rsn")

    def test_join_frames(self):
        self.run_scenario(self.parsers, "join")

    def test_data_frames_to_ethernet(self):
        self.run_scenario(self.parsers, "ethernet")

    def test_receive_descriptor(self):
        self.run_scenario(self.parsers, "descriptor")

    def test_fuzz_parsers(self):
        self.run_scenario(self.parsers, "fuzz")

    def test_setup_and_interface(self):
        self.run_scenario(self.radio, "setup")

    def test_regulatory_tables(self):
        self.run_scenario(self.radio, "clc")

    def test_domain_and_channels(self):
        self.run_scenario(self.radio, "domain")

    def test_scan(self):
        self.run_scenario(self.radio, "scan")

    def test_join(self):
        self.run_scenario(self.link, "join")

    def test_user_client_requests(self):
        self.run_scenario(self.link, "control")

    def test_join_failures(self):
        self.run_scenario(self.link, "failures")

    def test_keys_data_and_replay(self):
        self.run_scenario(self.link, "keys_and_data")

    def test_transmit_buffers(self):
        self.run_scenario(self.link, "buffers")

    def test_deauth_and_lost_signal(self):
        self.run_scenario(self.link, "loss")

    def test_receive_counters(self):
        self.run_scenario(self.link, "counters")

    def test_receive_diagnosis(self):
        self.run_scenario(self.link, "diag")

    def test_block_ack_request_during_the_join(self):
        self.run_scenario(self.link, "early_addba")

    def test_ht_station_sends_qos_data(self):
        self.run_scenario(self.link, "qos_data")

    def test_commands_around_the_association(self):
        self.run_scenario(self.link, "assoc_commands")

    def test_block_acks_the_firmware_reports(self):
        self.run_scenario(self.link, "fw_ba")

    def test_repeated_frames_are_counted(self):
        self.run_scenario(self.link, "repeats")

    def test_own_block_ack_session(self):
        self.run_scenario(self.link, "tx_ba")

    def test_own_block_ack_refused_or_unanswered(self):
        self.run_scenario(self.link, "tx_ba_refused")

    def test_large_rings_of_a_newer_loader(self):
        self.run_scenario(self.link, "large_ring")

    def test_transmit_status_and_times(self):
        self.run_scenario(self.link, "tx_status")

    def test_rates_and_events_are_counted(self):
        self.run_scenario(self.link, "measure")

    def test_amsdu_is_dropped(self):
        self.run_scenario(self.link, "amsdu")

    def test_packet_number_counts_before_the_address_filter(self):
        self.run_scenario(self.link, "number_before_address")

    def test_no_old_key_frame_meets_fresh_counters(self):
        self.run_scenario(self.link, "rekey")

    def test_only_deliverable_frames_move_the_reorder_window(self):
        self.run_scenario(self.link, "window")


if __name__ == "__main__":
    unittest.main()
