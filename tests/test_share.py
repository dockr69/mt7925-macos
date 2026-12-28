"""malum-share (tools/): the plan for the bridge, with a failure at every step, and the program's build."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAGS = [shutil.which("clang++") or "c++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-O1"]


class Share(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.exe = str(Path(self.tmp.name) / "share")

    def test_plan(self):
        subprocess.run([*FLAGS, "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        str(ROOT / "tests/share_driver.cpp"), "-o", self.exe], check=True)
        r = subprocess.run([self.exe], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "share: OK\n"), r.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "needs macOS frameworks")
    def test_program(self):
        subprocess.run([*FLAGS, str(ROOT / "tools/malum-share.cpp"),
                        str(ROOT / "tools/malum_wpa.cpp"), "-framework", "IOKit", "-framework",
                        "CoreFoundation", "-framework", "SystemConfiguration", "-o", self.exe], check=True)
        for args in ([], ["bridge"], ["bridge", "on", "5"], ["bridge", "on", "20x"], ["bridge", "off", "20"],
                     ["bridge", "on", "20", "x"], ["status", "x"]):
            self.assertEqual(subprocess.run([self.exe, *args], capture_output=True).returncode, 64, args)
        r = subprocess.run([self.exe, "status"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.endswith("bridge off\n"), r.stdout)


if __name__ == "__main__":
    unittest.main()
