import configparser
from pathlib import Path
import unittest


DEPLOY = Path(__file__).resolve().parents[1]
CLI = DEPLOY.parent / "tools/probe-cli/probe-cli"


def read_unit(path):
    unit = configparser.ConfigParser(interpolation=None)
    with path.open() as source:
        unit.read_file(source)
    return unit


class UnitTest(unittest.TestCase):
    def test_monitor_notification_and_restart_contract(self):
        service = read_unit(DEPLOY / "systemd/probe-ctl.service")["Service"]
        self.assertEqual(service["Type"], "notify")
        self.assertEqual(service["NotifyAccess"], "main")
        self.assertEqual(service["WatchdogSec"], "10s")
        self.assertEqual(service["Restart"], "always")

    def test_default_cli_socket_matches_instance_zero_and_prepared_directory(self):
        config = (DEPLOY / "profiles/kunpeng-920-dp0.example").read_text()
        socket = Path(next(line.partition("=")[2].strip() for line in config.splitlines()
                           if line.startswith("run.ctl_socket")))
        self.assertIn(f'DEFAULT_SOCKET = "{socket}"', CLI.read_text())
        service = read_unit(DEPLOY / "systemd/probe-dp@.service")["Service"]
        command, operation, config_file = service["ExecStartPre"].split()
        self.assertEqual((Path(command).name, operation), ("systemd-tmpfiles", "--create"))
        self.assertEqual(Path(config_file).parent, Path("/opt/probe/share"))
        runtime = (DEPLOY / "profiles" / Path(config_file).name).read_text().split()
        self.assertEqual(runtime[:2], ["d", str(socket.parent)])


if __name__ == "__main__":
    unittest.main()
