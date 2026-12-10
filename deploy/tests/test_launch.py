from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest


DEPLOY = Path(__file__).resolve().parents[1]


class LauncherTest(unittest.TestCase):
    def test_program_override_only_applies_to_dataplane(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for directory in ("bin", "libexec", "lib/pmds"):
                (root / directory).mkdir(parents=True)
            (root / "lib/pmds/librte_net_pcap.so.25").touch()
            script = (DEPLOY / "rpm/launch.sh").read_text().replace(
                "/opt/probe", str(root)).replace("/var/lib/probe", str(root))
            script = script.replace('export LD_PRELOAD="${LD_PRELOAD%:}"', ':')
            (root / "program-current").symlink_to("/bin/false")
            for name, status in (("probe-dp", 1), ("probe-offline-replay", 0)):
                launcher = root / "bin" / name
                launcher.write_text(script)
                (root / "libexec" / name).symlink_to("/bin/true")
                self.assertEqual(subprocess.run(["bash", launcher], check=False).returncode, status)

    def test_private_pmds_are_loaded_only_for_dpdk_consumers(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for directory in ("bin", "libexec", "lib/pmds"):
                (root / directory).mkdir(parents=True)
            driver = root / "lib/pmds/librte_net_pcap.so.25"
            subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-o", str(driver), "-"],
                           input=b"int probe_test_pmd(void) { return 42; }", check=True)
            for name in ("probe-dp", "probe-offline-replay", "probe-offline", "probe-ctl"):
                with self.subTest(name=name):
                    launcher = root / "bin" / name
                    shutil.copyfile(DEPLOY / "rpm/launch.sh", launcher)
                    launcher.chmod(0o755)
                    target = root / "libexec" / name
                    target.write_text("#!/usr/bin/python3\n"
                                      "import ctypes\n"
                                      "print(hasattr(ctypes.CDLL(None), 'probe_test_pmd'))\n")
                    target.chmod(0o755)
                    output = subprocess.check_output([launcher], text=True,
                                                     env=dict(os.environ, LD_PRELOAD=""))
                    self.assertEqual(output.strip(), str(name in ("probe-dp", "probe-offline-replay")))


if __name__ == "__main__":
    unittest.main()
