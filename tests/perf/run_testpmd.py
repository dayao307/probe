import argparse
import csv
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time


PORTS = ("bd:00.0", "bd:00.1")
HEADER = re.compile(r"NIC statistics for port\s+(\d+)")
TOTALS = re.compile(r"RX-packets:\s*(\d+)\s+RX-missed:\s*(\d+)\s+RX-bytes:\s*(\d+)")
ERRORS = re.compile(r"RX-errors:\s*(\d+)")
NOMBUF = re.compile(r"RX-nombuf:\s*(\d+)")
RATES = re.compile(r"Rx-pps:\s*(\d+)\s+Rx-bps:\s*(\d+)")
XHEADER = re.compile(r"NIC extended statistics for port\s+(\d+)")
XSTAT = re.compile(r"^([\w]+):\s*(\d+)\s*$")


def write_xstats(lines, writer):
    port = None
    for epoch_ns, line in lines:
        if match := XHEADER.search(line):
            port = int(match[1])
        elif port is not None:
            if match := XSTAT.match(line):
                writer.writerow((epoch_ns, port, match[1], match[2]))
            else:
                port = None
        yield epoch_ns, line


def capture_lines(process, log, seconds, interval):
    start = None
    deadline = time.monotonic() + 60
    tick = 1
    final = False
    pending = b""

    def send(commands):
        process.stdin.write(commands)
        process.stdin.flush()

    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            now = time.monotonic()
            if start is not None and not final and now >= start + seconds:
                send(b"stop\nshow port stats all\nshow port xstats all\nquit\n")
                final = True
                deadline = now + 30
            elif start is not None and not final and now >= start + tick * interval:
                send(b"show port stats all\n")
                tick = int((now - start) // interval) + 1
            timeout = deadline if start is None or final else start + min(seconds, tick * interval)
            if not selector.select(max(0, timeout - now)):
                if start is None or final:
                    raise TimeoutError("等待 testpmd 启动或退出超时")
                continue
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                if not final:
                    raise RuntimeError("testpmd 在最终采样前退出")
                return
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()
            for raw in lines:
                line = raw.decode(errors="replace") + "\n"
                log.write(line)
                if start is None and "Start automatic packet forwarding" in line:
                    start = time.monotonic()
                    send(b"show port xstats all\nshow port stats all\n")
                yield time.time_ns(), line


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
    cmd += ["--", "-i", "--auto-start", "--forward-mode=rxonly", "--rss-udp",
            f"--nb-cores={args.workers}",
            f"--rxq={args.rxq}", f"--txq={args.rxq}", f"--rxd={args.rx_desc}",
            f"--total-num-mbufs={args.mbufs}"]
    args.out.mkdir()
    (args.out / "command.json").write_text(json.dumps(cmd) + "\n", encoding="utf-8")
    fields = ("epoch_ns", "port", "ipackets", "imissed", "ibytes", "ierrors",
              "rx_nombuf", "rx_pps", "rx_bps")
    with (args.out / "testpmd.log").open("w", buffering=1) as log, (
        args.out / "rx.csv"
    ).open("w", newline="") as out, (args.out / "xstats.csv").open("w", newline="") as xstats:
        writer = csv.DictWriter(out, fields)
        writer.writeheader()
        xwriter = csv.writer(xstats)
        xwriter.writerow(("epoch_ns", "port", "name", "value"))
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as process:
            count = 0
            try:
                lines = capture_lines(process, log, args.seconds, args.interval)
                for row in samples(write_xstats(lines, xwriter)):
                    count += 1
                    writer.writerow(row)
                    out.flush()
                    xstats.flush()
                    if count == len(ports):
                        print(f"READY: testpmd，采集 {args.seconds} 秒", flush=True)
            except BaseException:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                raise
            rc = process.wait()
    if rc != 0 or count < 2 * len(ports):
        raise SystemExit(f"testpmd 退出码 {rc}，仅采到 {count} 个端口样本；见 testpmd.log")


if __name__ == "__main__":
    main()
