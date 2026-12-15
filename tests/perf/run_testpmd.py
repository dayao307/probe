import argparse
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import time


PORTS = ("bd:00.0", "bd:00.1")
HEADER = re.compile(r"NIC statistics for port\s+(\d+)")
TOTALS = re.compile(r"RX-packets:\s*(\d+)\s+RX-missed:\s*(\d+)\s+RX-bytes:\s*(\d+)")
ERRORS = re.compile(r"RX-errors:\s*(\d+)")
NOMBUF = re.compile(r"RX-nombuf:\s*(\d+)")
RATES = re.compile(r"Rx-pps:\s*(\d+)\s+Rx-bps:\s*(\d+)")


def samples(lines):
    record = None
    for epoch_ns, line in lines:
        if match := HEADER.search(line):
            record = {"port": int(match[1])}
        elif record is not None:
            for pattern, keys in ((TOTALS, ("ipackets", "imissed", "ibytes")),
                                  (ERRORS, ("ierrors",)), (NOMBUF, ("rx_nombuf",)),
                                  (RATES, ("rx_pps", "rx_bps"))):
                if match := pattern.search(line):
                    record.update(zip(keys, map(int, match.groups())))
            if len(record) == 8:
                yield {"epoch_ns": epoch_ns, **record}
                record = None


def main():
    parser = argparse.ArgumentParser(description="T02：NUMA1 hns3 testpmd 线速核验")
    parser.add_argument("out", type=Path)
    parser.add_argument("--testpmd", default="dpdk-testpmd")
    parser.add_argument("--rx-bdf", choices=PORTS, action="append")
    parser.add_argument("--seconds", type=int, default=45)
    parser.add_argument("--interval", type=int, default=1)
    parser.add_argument("--lcores", default="58,65-95")
    parser.add_argument("--workers", type=int, default=31)
    parser.add_argument("--rxq", type=int, default=31)
    parser.add_argument("--rx-desc", type=int, default=4096)
    parser.add_argument("--mbufs", type=int, default=2097151)
    args = parser.parse_args()
    if args.interval < 1 or args.seconds < 2 * args.interval:
        parser.error("采样周期须为正，且时长至少为两个周期")

    ports = sorted(set(args.rx_bdf or PORTS))
    cmd = ["stdbuf", "-oL", "-eL", args.testpmd, "-l", args.lcores, "--main-lcore", "58",
           "--file-prefix", f"t71test{os.getpid()}"]
    for bdf in ports:
        cmd += ["-a", "0000:" + bdf]
    cmd += ["--", "--auto-start", "--forward-mode=rxonly", f"--nb-cores={args.workers}",
            f"--rxq={args.rxq}", f"--txq={args.rxq}", f"--rxd={args.rx_desc}",
            f"--total-num-mbufs={args.mbufs}", f"--stats-period={args.interval}"]
    args.out.mkdir()
    (args.out / "command.json").write_text(json.dumps(cmd) + "\n", encoding="utf-8")
    fields = ("epoch_ns", "port", "ipackets", "imissed", "ibytes", "ierrors",
              "rx_nombuf", "rx_pps", "rx_bps")
    deadline = ["timeout", "--preserve-status", "--signal=INT", "--kill-after=15s",
                str(args.seconds)]
    with (args.out / "testpmd.log").open("w") as log, (args.out / "rx.csv").open("w") as out:
        writer = csv.DictWriter(out, fields)
        writer.writeheader()
        with subprocess.Popen(deadline + cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              errors="replace") as process:
            def lines():
                for line in process.stdout:
                    log.write(line)
                    log.flush()
                    yield time.time_ns(), line

            count = 0
            for row in samples(lines()):
                count += 1
                writer.writerow(row)
                out.flush()
            rc = process.wait()
    if rc != 0 or count < 2 * len(ports):
        raise SystemExit(f"testpmd 退出码 {rc}，仅采到 {count} 个端口样本；见 testpmd.log")


if __name__ == "__main__":
    main()
