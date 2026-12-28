"""Changed and random input for the WPA2 and WPA3 key handshake (wpa2_fuzz.cpp), under AddressSanitizer and
UndefinedBehaviorSanitizer."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
KEXT = TESTS.parent / "core"
CXX = shutil.which("clang++") or shutil.which("g++")


@unittest.skipUnless(CXX, "no C++ compiler (clang++ or g++)")
class TestChangedFrames(unittest.TestCase):
    def check(self, name: str, rounds: int, *sources: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / name
            built = subprocess.run(
                [CXX, "-std=c++20", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                 "-fno-sanitize-recover=all", "-I", KEXT, TESTS / f"{name}.cpp",
                 *(KEXT / s for s in sources), "-o", exe], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([exe, str(rounds)], capture_output=True, text=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn(f"PASS: {rounds} rounds", ran.stdout)

    def test_wifi_key_handshake(self) -> None:
        self.check("wpa2_fuzz", 20_000, "wifi_native_wpa2.cpp", "wifi_native_sae.cpp")


if __name__ == "__main__":
    unittest.main()
