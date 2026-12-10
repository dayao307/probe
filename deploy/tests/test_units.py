import configparser
from pathlib import Path
import unittest


DEPLOY = Path(__file__).resolve().parents[1]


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


if __name__ == "__main__":
    unittest.main()
