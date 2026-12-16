import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PORT = ("ipackets", "ibytes", "imissed", "ierrors", "rx_nombuf")
CORE = ("packets", "drops", "ring_full", "busy_tsc")
TOTAL = ("packets", "drops", "ring_full", "processing_drops", "mempool_exhausted", "events")
TIME = ("epoch_ns", "monotonic_ns", "interval_s")
NIC_COUNTS = ("mac_rx_send_app_good_pkt_num", "mac_rx_good_pkt_num",
              "mac_rx_send_app_bad_pkt_num")


def differences(current, previous, keys):
    if previous is None:
        return (None,) * len(keys)
    values = tuple(current[k] - previous[k] for k in keys)
    if any(value < 0 for value in values):
        raise ValueError("运行中计数器回退，不可计算差值")
    return values


def write_sample(writers, current, previous):
    epoch, mono, stats = current
    delta = None if previous is None else (mono - previous[1]) / 1e9
    old = {} if previous is None else previous[2]
    stamp = (epoch, mono, delta)
    hz = stats["tsc_hz"]
    if hz <= 0 or (previous is not None and old["tsc_hz"] != hz):
        raise ValueError("缺少有效 TSC 频率")
    for group, id_key, keys, writer in (("ports", "index", PORT, writers["ports"]),
                                        ("cores", "lcore", CORE, writers["cores"])):
        rows = stats[group]
        old_rows = {row[id_key]: row for row in old.get(group, [])}
        if previous is not None and old_rows.keys() != {row[id_key] for row in rows}:
            raise ValueError(f"运行中 {group} 集合发生变化")
        for row in rows:
            counts = differences(row, old_rows.get(row[id_key]), keys)
            base = (*stamp, row[id_key], *(row[k] for k in keys), *counts)
            if group == "ports":
                writer.writerow((*base, row["link"], row["link_speed"],
                                 counts[0] / delta if delta else None,
                                 counts[1] * 8 / delta if delta else None,
                                 *(row.get(key) for key in NIC_COUNTS)))
            else:
                writer.writerow((*base, row["role"], hz,
                                 counts[-1] * 100 / (delta * hz) if delta else None))
    writers["totals"].writerow((*stamp, *(stats[k] for k in TOTAL),
                               *differences(stats, old if previous is not None else None, TOTAL)))


def sample(command):
    before = time.monotonic_ns()
    response = subprocess.check_output(command, text=True, timeout=20)
    after = time.monotonic_ns()
    return time.time_ns() - (after - before) // 2, (after + before) // 2, json.loads(response)


def collect(args, child, socket):
    command = [str(ROOT / "tools/probe-cli/probe-cli"), "--socket", str(socket),
               "stats", "--per-core"]
    until = time.monotonic() + args.ready_timeout
    while time.monotonic() < until and child.poll() is None:
        if socket.is_socket():
            first = sample(command)
            ports = first[2]["ports"]
            if len(ports) == 2 and all(row["link"] and row["link_speed"] == 100000 for row in ports):
                break
        time.sleep(0.25)
    else:
        raise RuntimeError("probe-dp 未在限时内就绪，或两个指定端口未均达到 100 Gb/s；见 probe.log")
    with (args.out / "ports.csv").open("w") as ports, (args.out / "cores.csv").open("w") as cores, (
        args.out / "totals.csv"
    ).open("w") as totals, (args.out / "stats.jsonl").open("w") as raw:
        writers = {key: csv.writer(file) for key, file in
                   (("ports", ports), ("cores", cores), ("totals", totals))}
        for key, names, identifier, extra in (
            ("ports", PORT, ("port_index",),
             ("link", "link_mbps", "rx_pps", "rx_bps_l2", *NIC_COUNTS)),
            ("cores", CORE, ("lcore",), ("role", "tsc_hz", "busy_percent")),
            ("totals", TOTAL, (), ()),
        ):
            writers[key].writerow((*TIME, *identifier, *names, *(f"delta_{s}" for s in names), *extra))
        print(f"READY: {args.mode}，采集 {args.seconds} 秒", flush=True)
        previous = None
        for i in range(args.seconds // args.interval + 1):
            if i:
                time.sleep(max(0, (first[1] - time.monotonic_ns()) / 1e9 + i * args.interval))
            current = sample(command) if i else first
            raw.write(json.dumps(current, separators=(",", ":")) + "\n")
            raw.flush()
            write_sample(writers, current, previous)
            for file in (ports, cores, totals):
                file.flush()
            previous = current


def probe_command(binary, template, rules, out, socket, overrides):
    cmd = [str(binary), "-c", str(template)]
    for setting in overrides:
        cmd.extend(("-s", setting))
    return cmd + ["-s", f"detect.rules={rules}", "-s", f"output.xdr_dir={out / 'xdr'}",
                  "-s", f"run.ctl_socket={socket}", "-s", f"eal.file_prefix=t71-{os.getpid()}"]


def read_shutdown_flow(log):
    summary = None
    with log.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            if line.startswith("{"):
                summary = line
    if summary is None:
        raise ValueError("probe.log 缺少停机汇总")
    return json.loads(summary).get("flow")


def main():
    parser = argparse.ArgumentParser(description="采集鲲鹏 NUMA1 双口 probe-dp 实测原始统计")
    parser.add_argument("mode", choices=("rtc", "pipeline2", "pipeline3"))
    parser.add_argument("out", type=Path)
    parser.add_argument("--binary", type=Path, default=ROOT / "build/native/dp/probe-dp")
    parser.add_argument("--rules", type=Path, required=True, help="三模式共用的规则文件")
    parser.add_argument("-s", "--set", action="append", default=[], metavar="KEY=VALUE",
                        help="覆盖 probe-dp 启动配置，可重复；不得更改接收端口映射")
    parser.add_argument("--seconds", type=int, default=45)
    parser.add_argument("--interval", type=int, default=1)
    parser.add_argument("--ready-timeout", type=int, default=120)
    args = parser.parse_args()
    for setting in args.set:
        key = setting.partition("=")[0].strip()
        if re.fullmatch(r"port\.[0-9]\.(pci|pcap)", key):
            parser.error(f"-s/--set 不得更改接收端口映射：{key}")
    if (args.interval < 1 or args.seconds < 2 * args.interval or
            args.seconds % args.interval or args.ready_timeout < 1):
        parser.error("采集时长须为采样周期的整数倍且至少两个周期，就绪等待须为正")

    rules = args.rules.resolve(strict=True)
    binary = args.binary.resolve(strict=True)
    args.out = args.out.resolve()
    args.out.mkdir()
    template = args.out / "probe.cfg"
    template.write_bytes((HERE / (args.mode + ".cfg")).read_bytes())
    (args.out / "xdr").mkdir()
    (args.out / "rules.sha256").write_text(
        f"{hashlib.sha256(rules.read_bytes()).hexdigest()}  {rules}\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="t71-") as tmp:
        socket = Path(tmp) / "ctl.sock"
        cmd = probe_command(binary, template, rules, args.out, socket, args.set)
        (args.out / "command.json").write_text(json.dumps(cmd) + "\n", encoding="utf-8")
        log_path = args.out / "probe.log"
        with log_path.open("w") as log:
            child = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                     env={**os.environ, "PROBE_PERF_BUSY": "1"})
            try:
                collect(args, child, socket)
            finally:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                try:
                    rc = child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise RuntimeError("probe-dp 超过停机时限，已终止；见 probe.log")
            if rc != 0:
                raise SystemExit(f"probe-dp 退出码 {rc}；见 probe.log")
        flow = read_shutdown_flow(log_path)
        if flow is not None:
            (args.out / "flow.json").write_text(json.dumps(flow) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
