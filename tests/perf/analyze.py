import argparse
from collections import defaultdict
import csv
from itertools import groupby
import json
import math
from pathlib import Path
import re
from statistics import median


NS = 10**9
TRIM_NS = 3 * NS
RX_COUNTS = ("ipackets", "ibytes", "imissed", "ierrors", "rx_nombuf")
PROBE_COUNTS = ("ring_full", "drops", "processing_drops")
FLOW_FIELDS = ("created", "evicted", "expired", "active")
FLOW_COUNTS = tuple(f"flow_{key}" for key in FLOW_FIELDS)
NIC_RX = "mac_rx_send_app_good_pkt_num"
NIC_LOSS = ("nic_rx_packets_total", "nic_to_app_loss_packets", "nic_to_app_loss_percent")
FIELDS = ("run", "receiver", "scope", "port", "bdf", "role",
          "lcore", "steady_seconds", "tx_mpps", "tx_l1_gbps",
          "rx_mpps", "rx_l2_gbps", "imissed", "ierrors", "rx_nombuf",
          "tx_opackets_total", "rx_ipackets_total", "imissed_total",
          "loss_packets", "loss_percent", "loss_excluding_imissed_packets", "loss_note",
          "rx_capture_ends_active", *NIC_LOSS, "busy_mean_percent", "busy_max_percent",
          "delta_packets_min", "delta_packets_median", "delta_packets_max",
          "steady_packets", "core_packets_min", "core_packets_median", "core_packets_max",
          *PROBE_COUNTS, *FLOW_COUNTS)
LOSS_NOTE = ("全程丢失 = TX 包数 − RX 包数，含链路中途丢失；另列 imissed 和扣除它的差值，"
             "负值保留。RX 最后一个采样间隔仍在收包时，全程计数可能不完整。")


def read_series(path, key=None, clock="epoch_ns"):
    groups = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            groups[row[key] if key else None].append((int(row[clock]), row))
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
    return {"steady_seconds": (samples[-1][0] - samples[0][0]) / NS}


def active_window(samples, field):
    intervals = zip(samples, samples[1:])
    runs = []
    for active, group in groupby(intervals,
                                 key=lambda pair: int(pair[1][1][field]) > int(pair[0][1][field])):
        if active:
            streak = list(group)
            runs.append((streak[0][0][0], streak[-1][1][0]))
    if not runs:
        raise ValueError(f"{field} 无活跃区间")
    start, end = max(runs, key=lambda times: times[1] - times[0])
    return start + TRIM_NS, end - TRIM_NS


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


def loss(tx_packets, rx_packets, imissed):
    missing = tx_packets - rx_packets
    return {"tx_opackets_total": tx_packets, "rx_ipackets_total": rx_packets,
            "imissed_total": imissed, "loss_packets": missing,
            "loss_percent": float(100 * missing / tx_packets) if tx_packets > 0 else None,
            "loss_excluding_imissed_packets": missing - imissed,
            "loss_note": LOSS_NOTE}


def nic_packet_totals(directory, is_testpmd, rx):
    if is_testpmd:
        path = directory / "xstats.csv"
        if not path.is_file():
            return {}
        counts = defaultdict(list)
        with path.open(encoding="utf-8", newline="") as file:
            for row in csv.DictReader(file):
                if row["name"] == NIC_RX:
                    counts[row["port"]].append((int(row["epoch_ns"]), {"value": row["value"]}))
        return {port: increments(sorted(samples, key=lambda sample: sample[0]),
                                 ("value",))["value"]
                for port, samples in counts.items() if len(samples) >= 2}
    return {port: increments(samples, (NIC_RX,))[NIC_RX]
            for port, samples in rx.items()
            if samples[0][1].get(NIC_RX) and samples[-1][1].get(NIC_RX) and
            all(row.get(NIC_RX) for _, row in samples)}


def nic_loss(nic_packets, rx_packets):
    missing = nic_packets - rx_packets
    return {"nic_rx_packets_total": nic_packets, "nic_to_app_loss_packets": missing,
            "nic_to_app_loss_percent": 100 * missing / nic_packets if nic_packets > 0 else None}


def busy_stats(samples):
    busy = [(value, duration) for value, duration, _ in samples if value is not None]
    return {"busy_mean_percent": sum(value * duration for value, duration in busy)
            / sum(duration for _, duration in busy) if busy else None,
            "busy_max_percent": max((value for value, _ in busy), default=None)}


def distribution(values, prefix):
    return {prefix + "_min": min(values), prefix + "_median": median(values),
            prefix + "_max": max(values)}


def busy_rows(directory, start, end):
    roles = defaultdict(list)
    core_totals = defaultdict(list)
    cores = read_series(directory / "cores.csv", "lcore", "monotonic_ns")
    for core, samples in sorted(cores.items(), key=lambda item: int(item[0])):
        selected = []
        role = samples[0][1]["role"]
        for (lo, _), (hi, row) in zip(samples, samples[1:]):
            if start <= lo and hi <= end:
                value = float(row["busy_percent"]) if row["busy_percent"] else None
                if value is not None and not math.isfinite(value):
                    raise ValueError("busy_percent 不是有限数值")
                selected.append((value, hi - lo, int(row["delta_packets"])))
        if not selected:
            continue
        counts = [count for _, _, count in selected]
        roles[role].extend(selected)
        core_totals[role].append(sum(counts))
        yield {"scope": "core", "lcore": core, "role": role, **busy_stats(selected),
               "steady_seconds": sum(duration for _, duration, _ in selected) / NS,
               "steady_packets": sum(counts), **distribution(counts, "delta_packets")}
    for role, samples in sorted(roles.items()):
        yield {"scope": "role", "role": role, **busy_stats(samples),
               **distribution(core_totals[role], "core_packets")}


def analyze_run(directory, tx_path):
    is_testpmd = (directory / "rx.csv").is_file()
    receiver = "testpmd" if is_testpmd else "probe"
    base = {"run": directory.name, "receiver": receiver}
    tx = read_series(tx_path, "trex_port", "elapsed_ns")
    rx = read_series(directory / ("rx.csv" if is_testpmd else "ports.csv"),
                     "port" if is_testpmd else "port_index",
                     "epoch_ns" if is_testpmd else "monotonic_ns")
    nic_totals = nic_packet_totals(directory, is_testpmd, rx)
    by_target = {}
    result = []
    for port, samples in sorted(tx.items(), key=lambda item: int(item[0])):
        first = samples[0][1]
        target = bdf(first["rx_bdf"])
        if target in by_target or any(bdf(row["rx_bdf"]) != target for _, row in samples):
            raise ValueError("TX 到 RX 的端口映射不唯一")
        by_target[target] = increments(samples, ("opackets",))["opackets"]
        steady = window(samples, *active_window(samples, "opackets"))
        limits = bounds(steady)
        counts = increments(steady, ("opackets",))
        duration_ns = steady[-1][0] - steady[0][0]
        l1 = weighted_rate(steady, "tx_bps_l1")
        result.append({**base, "scope": "tx", "port": port, "bdf": bdf(first["tx_bdf"]),
                       **limits, "tx_mpps": counts["opackets"] * 1000 / duration_ns,
                       "tx_l1_gbps": l1 / NS if l1 is not None else None,
                       "tx_opackets_total": by_target[target]})

    addresses = rx_ports(directory, receiver, rx, by_target)
    used_addresses = {addresses[port] for port in rx if port in addresses}
    if len(used_addresses) != len(rx) or not by_target.keys() <= used_addresses:
        raise ValueError("无法匹配 TX 与 RX 端口")
    rx_rows = []
    rx_windows = []
    for port, samples in sorted(rx.items(), key=lambda item: int(item[0])):
        address = addresses[port]
        full = increments(samples, RX_COUNTS)
        start, end = active_window(samples, "ipackets")
        rx_windows.append((start, end))
        steady = window(samples, start, end)
        limits = bounds(steady)
        counts = increments(steady, RX_COUNTS)
        lo, hi = steady[0][0], steady[-1][0]
        ends_active = int(samples[-1][1]["ipackets"]) > int(samples[-2][1]["ipackets"])
        row = {**base, "scope": "rx", "port": port, "bdf": address, **limits,
               "rx_mpps": counts["ipackets"] * 1000 / (hi - lo),
               "rx_l2_gbps": counts["ibytes"] * 8 / (hi - lo),
               **{field: counts[field] for field in RX_COUNTS[2:]},
               **loss(by_target.get(address, 0), full["ipackets"], full["imissed"]),
               "rx_capture_ends_active": ends_active}
        if port in nic_totals:
            row.update(nic_loss(nic_totals[port], full["ipackets"]))
        rx_rows.append(row)
    total = {**base, "scope": "rx_total",
             **{field: sum(row[field] for row in rx_rows)
                for field in ("rx_mpps", "rx_l2_gbps", *RX_COUNTS[2:])},
             **loss(sum(by_target.values()), sum(row["rx_ipackets_total"] for row in rx_rows),
                    sum(row["imissed_total"] for row in rx_rows)),
             "rx_capture_ends_active": any(row["rx_capture_ends_active"] for row in rx_rows)}
    if rx.keys() <= nic_totals.keys():
        total.update(nic_loss(sum(nic_totals[port] for port in rx), total["rx_ipackets_total"]))
    result.extend(rx_rows)
    result.append(total)
    if not is_testpmd:
        start = max(lo for lo, _ in rx_windows)
        end = min(hi for _, hi in rx_windows)
        steady = window(read_series(directory / "totals.csv", clock="monotonic_ns")[None],
                        start, end)
        result.append({**base, "scope": "probe_totals", **bounds(steady),
                       **increments(steady, PROBE_COUNTS)})
        flow_path = directory / "flow.json"
        if flow_path.is_file():
            flow = json.loads(flow_path.read_text(encoding="utf-8"))
            result.append({**base, "scope": "flow_shutdown",
                           **{f"flow_{key}": flow[key] for key in FLOW_FIELDS}})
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
    output.write(f"NIC 到应用差值 = `{NIC_RX}` 增量 − `ipackets` 增量；"
                 "无硬件计数时留空，不用 `imissed` 替代。\n\n")
    sections = (
        ("稳态 TX", ("tx",), ("port", "bdf", "tx_mpps", "tx_l1_gbps")),
        ("稳态 RX", ("rx", "rx_total"),
         ("scope", "port", "bdf", "rx_mpps", "rx_l2_gbps", *RX_COUNTS[2:])),
        ("全程收发包差值", ("rx", "rx_total"),
         ("scope", "port", "tx_opackets_total", "rx_ipackets_total", "imissed_total",
          "loss_packets", "loss_percent", "loss_excluding_imissed_packets",
          "rx_capture_ends_active")),
        ("NIC 到应用差值", ("rx", "rx_total"), ("scope", "port", "rx_ipackets_total", *NIC_LOSS)),
        ("Probe 丢包计数增量", ("probe_totals",), PROBE_COUNTS),
        ("流表停机汇总（全程计数，active 为清表前）", ("flow_shutdown",), FLOW_COUNTS),
        ("按角色统计忙碌度及各核稳态包数", ("role",),
         ("role", "busy_mean_percent", "busy_max_percent",
          "core_packets_min", "core_packets_median", "core_packets_max")),
        ("逐核稳态忙碌度及每采样区间包数", ("core",),
         ("role", "lcore", "busy_mean_percent", "busy_max_percent", "steady_packets",
          "delta_packets_min", "delta_packets_median", "delta_packets_max")),
    )
    for title, scopes, metrics in sections:
        selected = [row for row in rows if row["scope"] in scopes]
        if metrics[-1] == NIC_LOSS[-1]:
            selected = [row for row in selected if NIC_LOSS[0] in row]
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
