import argparse
from bisect import bisect_left
from collections import defaultdict
import csv
from fractions import Fraction
import json
import math
from pathlib import Path
import re


NS = 10**9
TRIM_NS = 3 * NS
RX_COUNTS = ("ipackets", "ibytes", "imissed", "ierrors", "rx_nombuf")
PROBE_COUNTS = ("ring_full", "drops", "processing_drops")
FIELDS = ("run", "receiver", "scope", "port", "bdf", "role",
          "start_epoch_ns", "end_epoch_ns", "tx_mpps", "tx_l1_gbps",
          "rx_mpps", "rx_l2_gbps", "imissed", "ierrors", "rx_nombuf",
          "loss_packets", "loss_percent", "loss_note", "busy_mean_percent", "busy_max_percent",
          *PROBE_COUNTS)
LOSS_NOTE = "相对 TX 的丢失含链路中途丢失，不等同于接收端丢包；负值保留。"


def read_series(path, key=None):
    groups = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            groups[row[key] if key else None].append((int(row["epoch_ns"]), row))
    if not groups:
        raise ValueError(f"{path} 无样本")
    for samples in groups.values():
        samples.sort(key=lambda sample: sample[0])
        if any(a[0] == b[0] for a, b in zip(samples, samples[1:])):
            raise ValueError(f"{path} 同组样本时间戳重复")
    return groups


def window(samples, start, end):
    return [sample for sample in samples if start <= sample[0] <= end]


def bounds(samples):
    if len(samples) < 2:
        raise ValueError("稳态窗口内需要至少两个样本")
    return {"start_epoch_ns": samples[0][0], "end_epoch_ns": samples[-1][0]}


def increments(samples, fields):
    values = {field: [int(row[field]) for _, row in samples] for field in fields}
    for field, counts in values.items():
        if any(b < a for a, b in zip(counts, counts[1:])):
            raise ValueError(f"{field} 计数器回退")
    return {field: counts[-1] - counts[0] for field, counts in values.items()}


def weighted_rate(samples, field):
    weighted = []
    for (start, _), (end, row) in zip(samples, samples[1:]):
        if not row[field]:
            return None
        value = float(row[field])
        if not math.isfinite(value):
            raise ValueError(f"{field} 不是有限数值")
        weighted.append((value, end - start))
    return sum(value * dt for value, dt in weighted) / sum(dt for _, dt in weighted)


def counter_at(samples, stamp):
    i = bisect_left([time for time, _ in samples], stamp)
    hi, right = samples[i]
    if stamp == hi:
        return Fraction(int(right["opackets"]))
    lo, left = samples[i - 1]
    before, after = int(left["opackets"]), int(right["opackets"])
    return before + Fraction((after - before) * (stamp - lo), hi - lo)


def bdf(value):
    return value.strip().lower().removeprefix("0000:")


def rx_ports(directory, receiver, ids, targets):
    default = {i: "bd:00." + i for i in ids}
    if receiver == "testpmd":
        path = directory / "command.json"
        if path.is_file():
            command = json.loads(path.read_text(encoding="utf-8"))
            addresses = [bdf(command[i + 1]) for i, arg in enumerate(command) if arg == "-a"]
            return {str(i): address for i, address in enumerate(addresses)}
        if len(ids) == len(targets) == 1:
            return {next(iter(ids)): next(iter(targets))}
    else:
        path = directory / "probe.cfg"
        if path.is_file():
            return {i: bdf(address) for i, address in re.findall(
                r"^\s*port\.(\d+)\.pci\s*=\s*([^\s#]+)",
                path.read_text(encoding="utf-8"), re.MULTILINE)}
    return default


def loss(tx_packets, rx_packets):
    missing = tx_packets - rx_packets
    return {"loss_packets": int(missing) if missing.denominator == 1 else float(missing),
            "loss_percent": float(100 * missing / tx_packets) if tx_packets > 0 else None,
            "loss_note": LOSS_NOTE}


def busy_rows(directory, start, end):
    roles = defaultdict(list)
    for samples in read_series(directory / "cores.csv", "lcore").values():
        for (lo, _), (hi, row) in zip(samples, samples[1:]):
            if start <= lo and hi <= end and row["busy_percent"]:
                value = float(row["busy_percent"])
                if not math.isfinite(value):
                    raise ValueError("busy_percent 不是有限数值")
                roles[row["role"]].append((lo, hi, value))
    for role, samples in sorted(roles.items()):
        yield {"scope": "role", "role": role,
               "start_epoch_ns": min(lo for lo, _, _ in samples),
               "end_epoch_ns": max(hi for _, hi, _ in samples),
               "busy_mean_percent": sum(value * (hi - lo) for lo, hi, value in samples)
               / sum(hi - lo for lo, hi, _ in samples),
               "busy_max_percent": max(value for _, _, value in samples)}


def analyze_run(directory, tx_path):
    is_testpmd = (directory / "rx.csv").is_file()
    receiver = "testpmd" if is_testpmd else "probe"
    base = {"run": directory.name, "receiver": receiver}
    tx = read_series(tx_path, "trex_port")
    rx = read_series(directory / ("rx.csv" if is_testpmd else "ports.csv"),
                     "port" if is_testpmd else "port_index")
    start = max(samples[0][0] for samples in tx.values()) + TRIM_NS
    end = min(samples[-1][0] for samples in tx.values()) - TRIM_NS
    by_target = {}
    result = []
    for port, samples in sorted(tx.items(), key=lambda item: int(item[0])):
        first = samples[0][1]
        target = bdf(first["rx_bdf"])
        if target in by_target or any(bdf(row["rx_bdf"]) != target for _, row in samples):
            raise ValueError("TX 到 RX 的端口映射不唯一")
        by_target[target] = samples
        increments(samples, ("opackets",))
        steady = window(samples, start, end)
        limits = bounds(steady)
        counts = increments(steady, ("opackets",))
        duration_ns = steady[-1][0] - steady[0][0]
        l1 = weighted_rate(steady, "tx_bps_l1")
        result.append({**base, "scope": "tx", "port": port, "bdf": bdf(first["tx_bdf"]),
                       **limits, "tx_mpps": counts["opackets"] * 1000 / duration_ns,
                       "tx_l1_gbps": l1 / NS if l1 is not None else None})

    addresses = rx_ports(directory, receiver, rx, by_target)
    used_addresses = {addresses[port] for port in rx if port in addresses}
    if len(used_addresses) != len(rx) or not by_target.keys() <= used_addresses:
        raise ValueError("无法匹配 TX 与 RX 端口")
    rx_rows = []
    total_tx = Fraction(0)
    total_rx = 0
    for port, samples in sorted(rx.items(), key=lambda item: int(item[0])):
        steady = window(samples, start, end)
        limits = bounds(steady)
        counts = increments(steady, RX_COUNTS)
        lo, hi = steady[0][0], steady[-1][0]
        address = addresses[port]
        tx_samples = by_target.get(address)
        row = {**base, "scope": "rx", "port": port, "bdf": address, **limits,
               "rx_mpps": counts["ipackets"] * 1000 / (hi - lo),
               "rx_l2_gbps": counts["ibytes"] * 8 / (hi - lo),
               **{field: counts[field] for field in RX_COUNTS[2:]}}
        if tx_samples:
            sent = counter_at(tx_samples, hi) - counter_at(tx_samples, lo)
            row.update(loss(sent, counts["ipackets"]))
            total_tx += sent
        total_rx += counts["ipackets"]
        rx_rows.append(row)
    total = {**base, "scope": "rx_total",
             **{field: sum(row[field] for row in rx_rows)
                for field in ("rx_mpps", "rx_l2_gbps", *RX_COUNTS[2:])},
             **loss(total_tx, total_rx)}
    result.extend(rx_rows)
    result.append(total)
    if not is_testpmd:
        steady = window(read_series(directory / "totals.csv")[None], start, end)
        result.append({**base, "scope": "probe_totals", **bounds(steady),
                       **increments(steady, PROBE_COUNTS)})
        result.extend({**base, **row} for row in busy_rows(directory, start, end))
    return result


def analyze(root):
    runs = [path for path in sorted(root.iterdir()) if path.is_dir() and
            any((path / name).is_file() for name in ("rx.csv", "ports.csv"))]
    if not runs:
        raise ValueError(f"{root} 未找到接收运行目录")
    rows = []
    for run in runs:
        try:
            rows.extend(analyze_run(run, root / (run.name + "-tx") / "tx.csv"))
        except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
            raise ValueError(f"{run.name}: {error}") from error
    return rows


def write_markdown(output, rows):
    output.write("# T71 稳态汇总\n\n" + LOSS_NOTE + "\n\n")
    sections = (
        ("TX", ("tx",), ("port", "bdf", "tx_mpps", "tx_l1_gbps")),
        ("RX", ("rx", "rx_total"),
         ("scope", "port", "bdf", "rx_mpps", "rx_l2_gbps", *RX_COUNTS[2:],
          "loss_packets", "loss_percent")),
        ("Probe 丢包计数增量", ("probe_totals",), PROBE_COUNTS),
        ("按角色统计核忙碌度", ("role",), ("role", "busy_mean_percent", "busy_max_percent")),
    )
    for title, scopes, metrics in sections:
        selected = [row for row in rows if row["scope"] in scopes]
        if not selected:
            continue
        columns = ("run", "receiver", *metrics)
        output.write(f"## {title}\n\n| " + " | ".join(columns) + " |\n")
        output.write("| " + " | ".join("---" for _ in columns) + " |\n")
        for row in selected:
            values = [row.get(col) for col in columns]
            output.write("| " + " | ".join(
                "—" if value is None else f"{value:.6g}" if isinstance(value, float)
                else str(value).replace("|", "\\|") for value in values) + " |\n")
        output.write("\n")


def main():
    parser = argparse.ArgumentParser(description="汇总 T71 运行目录的稳态吞吐、丢包与忙碌度")
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    try:
        rows = analyze(args.results)
        with (args.results / "summary.csv").open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        with (args.results / "summary.md").open("w", encoding="utf-8") as output:
            write_markdown(output, rows)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
