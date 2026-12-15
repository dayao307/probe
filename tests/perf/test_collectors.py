import csv
import io
import unittest

from run_probe import CORE, NIC_COUNTS, PORT, TOTAL, differences, write_sample
from run_testpmd import samples, write_xstats


class Collectors(unittest.TestCase):
    def test_testpmd_stats(self):
        lines = [
            "NIC statistics for port 1 ############",
            "RX-packets: 123 RX-missed: 3 RX-bytes: 7872",
            "RX-errors: 5",
            "RX-nombuf: 7",
            "Rx-pps: 100 Rx-bps: 51200",
        ]
        self.assertEqual(list(samples(enumerate(lines))), [
            {"epoch_ns": 4, "port": 1, "ipackets": 123, "imissed": 3, "ibytes": 7872,
             "ierrors": 5, "rx_nombuf": 7, "rx_pps": 100, "rx_bps": 51200}
        ])
        self.assertEqual(list(samples(enumerate(lines[:-1]))), [])

    def test_testpmd_xstats(self):
        lines = ["###### NIC extended statistics for port 1",
                 "mac_rx_send_app_good_pkt_num: 6547", "rx_q30_packets: 42",
                 "testpmd> show port stats all", "not_a_counter: 123",
                 "###### NIC extended statistics for port 0", "mac_rx_good_pkt_num: 80"]
        output = io.StringIO()
        source = list(enumerate(lines))
        self.assertEqual(list(write_xstats(source, csv.writer(output))), source)
        self.assertEqual(list(csv.reader(output.getvalue().splitlines())),
                         [["1", "1", "mac_rx_send_app_good_pkt_num", "6547"],
                          ["2", "1", "rx_q30_packets", "42"],
                          ["6", "0", "mac_rx_good_pkt_num", "80"]])

    def test_probe_interval(self):
        def counters(scale):
            return {
                **dict.fromkeys(TOTAL, 2 * scale), "tsc_hz": 1000,
                "ports": [{**dict.fromkeys(PORT, 10 * scale), "index": 1,
                           "ibytes": 640 * scale, "link": True, "link_speed": 100000,
                           NIC_COUNTS[0]: 100 * scale}],
                "cores": [{**dict.fromkeys(CORE, 5 * scale), "lcore": 66,
                           "busy_tsc": 500 * scale, "role": "rtc_worker"}],
            }

        files = {key: io.StringIO() for key in ("ports", "cores", "totals")}
        write_sample({key: csv.writer(file) for key, file in files.items()},
                     (4, 3_000_000_000, counters(2)), (3, 1_000_000_000, counters(1)))
        self.assertEqual(next(csv.reader(files["ports"].getvalue().splitlines()))[-5:],
                         ["5.0", "2560.0", "200", "", ""])
        self.assertEqual(next(csv.reader(files["cores"].getvalue().splitlines()))[-1], "25.0")
        with self.assertRaises(ValueError):
            differences({"packets": 1}, {"packets": 2}, ("packets",))


if __name__ == "__main__":
    unittest.main()
