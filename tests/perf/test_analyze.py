import csv
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from analyze import NIC_RX, NS, active_window, analyze, nic_packet_totals


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header.split())
        writer.writerows(rows)


class Analysis(unittest.TestCase):
    def test_probe_and_testpmd_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, ports in (("probe-r1", (0, 1)), ("testpmd-r1", (1,))):
                run = root / name
                tx = root / (name + "-tx")
                run.mkdir()
                tx.mkdir()
                write_csv(tx / "tx.csv",
                          "epoch_ns elapsed_ns trex_port tx_bdf rx_bdf opackets tx_bps_l1",
                          [((t + 18) * NS, t * NS, 4 - p, f"7d:00.{p}", f"bd:00.{p}",
                            t * NS // 1000,
                            1e9 if 4 <= t <= 9 else 9e9)
                           for t in range(13) for p in ports])
                probe = name.startswith("probe")
                write_csv(run / ("ports.csv" if probe else "rx.csv"),
                          f"{'monotonic_ns port_index' if probe else 'epoch_ns port'}"
                          " ipackets ibytes imissed ierrors rx_nombuf",
                          [((t + 100) * NS, i, 900_000 * min(t, 12),
                            64 * 900_000 * min(t, 12), min(t, 12), 2 * min(t, 12), 3 * min(t, 12))
                           for t in range(14) for i, _ in enumerate(ports)])
                if probe:
                    (run / "flow.json").write_text(
                        '{"created": 100, "evicted": 30, "expired": 20, "active": 50}',
                        encoding="utf-8")
                    write_csv(run / "totals.csv", "monotonic_ns ring_full drops processing_drops",
                              [((t + 100) * NS, 2 * t, 5 * t, 3 * t) for t in range(13)])
                    write_csv(run / "cores.csv", "monotonic_ns lcore role busy_percent delta_packets",
                              [((t + 100) * NS, core, role, busy if 4 <= t <= 9 else 99,
                                (core - 65) * t)
                               for t in range(13)
                               for core, role, busy in ((65, "rx", 20), (66, "rx", 40),
                                                        (67, "session", 75))])
                else:
                    (run / "command.json").write_text(
                        '["dpdk-testpmd", "-a", "0000:bd:00.1"]', encoding="utf-8")
            subprocess.run([sys.executable, str(Path(__file__).with_name("analyze.py")), str(root)],
                           check=True)
            with (root / "summary.csv").open(encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))

            def row(run, scope, **keys):
                return next(r for r in rows if r["run"] == run and r["scope"] == scope
                            and all(r[k] == v for k, v in keys.items()))

            tx = row("probe-r1", "tx", port="4")
            self.assertEqual((tx["tx_mpps"], tx["tx_l1_gbps"]), ("1.0", "1.0"))
            rx = row("testpmd-r1", "rx", port="0")
            self.assertEqual((rx["bdf"], rx["steady_seconds"], rx["rx_capture_ends_active"]),
                             ("bd:00.1", "6.0", "False"))
            self.assertEqual([rx[k] for k in ("imissed", "ierrors", "rx_nombuf", "loss_packets",
                                             "loss_percent", "imissed_total",
                                             "loss_excluding_imissed_packets")],
                             ["6", "12", "18", "1200000", "10.0", "12", "1199988"])
            self.assertIn("含链路中途丢失", rx["loss_note"])
            self.assertAlmostEqual(float(rx["rx_l2_gbps"]), .4608)
            total = row("probe-r1", "rx_total")
            self.assertEqual((total["rx_mpps"], total["imissed"], total["loss_packets"]),
                             ("1.8", "12", "2400000"))
            drops = row("probe-r1", "probe_totals")
            self.assertEqual((drops["ring_full"], drops["drops"], drops["processing_drops"]),
                             ("12", "30", "18"))
            flow = row("probe-r1", "flow_shutdown")
            self.assertEqual([flow[k] for k in ("flow_created", "flow_evicted", "flow_expired",
                                                 "flow_active")], ["100", "30", "20", "50"])
            self.assertEqual(drops["flow_created"], "")
            busy = row("probe-r1", "role", role="rx")
            self.assertEqual((busy["busy_mean_percent"], busy["busy_max_percent"]),
                             ("30.0", "40.0"))
            self.assertEqual([busy[k] for k in ("core_packets_min", "core_packets_median",
                                               "core_packets_max")], ["0", "19.5", "39"])
            core = row("probe-r1", "core", lcore="66")
            self.assertEqual([core[k] for k in ("busy_mean_percent", "delta_packets_min",
                                               "delta_packets_median", "delta_packets_max")],
                             ["40.0", "4", "6.5", "9"])
            self.assertIn("含链路中途丢失", (root / "summary.md").read_text(encoding="utf-8"))

    def test_short_window_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "short").mkdir()
            (root / "short-tx").mkdir()
            write_csv(root / "short" / "rx.csv", "epoch_ns port", [(0, 0)])
            write_csv(root / "short-tx" / "tx.csv",
                      "elapsed_ns trex_port rx_bdf opackets",
                      [(0, 0, "bd:00.0", 0), (6 * NS, 0, "bd:00.0", 1)])
            with self.assertRaisesRegex(ValueError, "short: .*至少两个样本"):
                analyze(root)

    def test_longest_contiguous_active_interval(self):
        counts = [0, 9, 10, 10, *range(11, 22), 21, 23]
        samples = [(t * NS, {"ipackets": count}) for t, count in enumerate(counts)]
        self.assertEqual(active_window(samples, "ipackets"), (6 * NS, 11 * NS))

    def test_nic_losses_in_both_input_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "run"
            tx = root / "run-tx"
            run.mkdir()
            tx.mkdir()
            write_csv(tx / "tx.csv", "elapsed_ns trex_port tx_bdf rx_bdf opackets tx_bps_l1",
                      [(t * NS, 0, "7d:00.0", "bd:00.0", 110 * t, 1) for t in range(11)])
            write_csv(run / "rx.csv", "epoch_ns port ipackets ibytes imissed ierrors rx_nombuf",
                      [(t * NS, 0, 80 * t, 6400 * t, 2 * t, 0, 0) for t in range(11)])
            write_csv(run / "xstats.csv", "epoch_ns port name value",
                      [(0, 0, NIC_RX, 25), (10 * NS, 0, NIC_RX, 1025)])
            row = next(row for row in analyze(root) if row["scope"] == "rx_total")
            self.assertEqual([row[k] for k in ("loss_packets", "imissed_total", "nic_rx_packets_total",
                                               "nic_to_app_loss_packets", "nic_to_app_loss_percent")],
                             [300, 20, 1000, 200, 20.0])
            probe = {"0": [(0, {NIC_RX: "25"}), (10 * NS, {NIC_RX: "1025"})],
                     "1": [(0, {}), (10 * NS, {})]}
            self.assertEqual(nic_packet_totals(run, False, probe), {"0": 1000})


if __name__ == "__main__":
    unittest.main()
