"""Host tests for the Bluetooth/WLAN bring-up gate (core/bt_wlan_gate.hpp). The gate decides when the
WLAN bring-up may start relative to the Bluetooth bring-up on the shared MT7925 chip; it is pure logic, so the
driver runs on the host with no kernel. A second driver builds mt7925_bt_usb.cpp against stand-ins and checks
what the Bluetooth thread publishes."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
KEXT = TESTS.parent / "core"
MACOS = TESTS.parent / "macos"


def build(cls, sources, include) -> None:
    cxx = shutil.which("clang++") or shutil.which("g++")
    if not cxx:
        raise unittest.SkipTest("no host C++ compiler")
    cls.exe = cls.tmp / "driver"
    flags = [arg for d in include for arg in ("-I", d)]
    subprocess.run([cxx, "-std=c++20", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", *flags, *sources, "-o", cls.exe], check=True)


class Scenarios(unittest.TestCase):
    @classmethod
    def temporary(cls) -> None:
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)

    def scenario(self, name: str) -> None:
        r = subprocess.run([self.exe, name], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn(f"{name} PASS", r.stdout)


class TestBtWlanGate(Scenarios):
    @classmethod
    def setUpClass(cls):
        cls.temporary()
        build(cls, [TESTS / "bt_wlan_gate_driver.cpp"], [KEXT])

    def test_bt_off_starts_now(self) -> None:
        self.scenario("bt_off_starts_now")

    def test_no_device_waits_then_starts(self) -> None:
        self.scenario("no_device_waits_then_starts")

    def test_bringing_up_waits_then_starts(self) -> None:
        self.scenario("bringing_up_waits_then_starts")

    def test_failed_starts_now(self) -> None:
        self.scenario("failed_starts_now")

    def test_up_rests_then_starts(self) -> None:
        self.scenario("up_rests_then_starts")

    def test_limits_are_justified(self) -> None:
        self.scenario("limits_are_justified")

    def test_why_names_every_phase(self) -> None:
        self.scenario("why_names_every_phase")

    def test_wait_passes_when_bluetooth_is_off(self) -> None:
        self.scenario("wait_passes_when_bluetooth_is_off")

    def test_wait_rests_after_up(self) -> None:
        self.scenario("wait_rests_after_up")

    def test_wait_covers_a_second_bring_up(self) -> None:
        self.scenario("wait_covers_a_second_bring_up")

    def test_wait_times_each_phase_on_its_own(self) -> None:
        self.scenario("wait_times_each_phase_on_its_own")

    def test_wait_is_bounded_overall(self) -> None:
        self.scenario("wait_is_bounded_overall")


class TestBtUsbGatePhase(Scenarios):
    @classmethod
    def setUpClass(cls):
        cls.temporary()
        # Copies, so that the stand-in headers next to them take the place of the kernel's.
        for name in ("mt7925_bt_usb.cpp", "mt7925_bt_usb.hpp", "xhci_raw.hpp", "bt_port_q8b.hpp"):
            shutil.copy(MACOS / name, cls.tmp / name)
        for stub in (TESTS / "bt_usb_gate_stubs").iterdir():
            shutil.copy(stub, cls.tmp / stub.name)
        build(cls, [TESTS / "bt_usb_gate_driver.cpp", cls.tmp / "mt7925_bt_usb.cpp"], [cls.tmp, KEXT])

    def test_off_without_a_thread(self) -> None:
        self.scenario("off_without_a_thread")

    def test_no_device_yet(self) -> None:
        self.scenario("no_device_yet")

    def test_up_is_not_overwritten(self) -> None:
        self.scenario("up_is_not_overwritten")

    def test_failed_is_not_overwritten(self) -> None:
        self.scenario("failed_is_not_overwritten")


if __name__ == "__main__":
    unittest.main()
