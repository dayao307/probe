#!/usr/bin/env python3
"""net_pcap 端到端回归：probe-dp 收包→计数→退出，与 PCAP 文件独立解析结果逐项比对。

比对项：包数、字节数、CRC32C 摘要（与 dp_rtc_packet_digest 同算法）、端口 ipackets/ibytes、
无丢包与阶段错误；另覆盖双口（同 RSS key/RETA 校验路径）与 9000 B Jumbo 多段 mbuf。
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

CRC32C_POLY = 0x82F63B78
MAX_FRAME = 9600
CRC_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ CRC32C_POLY if _c & 1 else _c >> 1
    CRC_TABLE.append(_c)


def crc32c(data, crc=0xFFFFFFFF):
    for byte in data:
        crc = CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def read_pcap(path):
    """返回 [(caplen, data)]；仅支持经典 PCAP（tests/pcap 全部为此格式）。"""
    raw = path.read_bytes()
    if len(raw) < 24:
        raise ValueError(f"{path}: 文件头过短")
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"{path}: 非经典 PCAP")
    packets = []
    offset = 24
    while offset + 16 <= len(raw):
        _, _, caplen, _ = struct.unpack(endian + "IIII", raw[offset : offset + 16])
        offset += 16
        if offset + caplen > len(raw):
            break
        packets.append(raw[offset : offset + caplen])
        offset += caplen
    return packets


def expected(packets, copies=1):
    digest = 0
    for data in packets:
        digest = (digest + ((crc32c(data) ^ len(data)) & 0xFFFFFFFF)) % (1 << 64)
    return {
        "packets": len(packets) * copies,
        "bytes": sum(len(p) for p in packets) * copies,
        "digest": f"0x{(digest * copies) % (1 << 64):016x}",
    }


def write_pcap(path, frames):
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", index, 0, len(frame), len(frame)))
            handle.write(frame)


def jumbo_frames():
    eth = bytes.fromhex("020000000002020000000001") + b"\x08\x00"
    frames = []
    for size in (60, 1514, 4000, 9000, MAX_FRAME):
        payload = bytes((i * 7 + size) & 0xFF for i in range(size - len(eth)))
        frames.append(eth + payload)
    return frames


def run_probe(binary, pcaps, workdir, instance):
    conf = workdir / f"probe-{instance}.conf"
    lines = [
        f"instance.id = {instance}",
        "eal.main_lcore = 0",
        "eal.lcores = 1",
        "eal.no_huge = 1",
        "eal.in_memory = 1",
        "eal.memory_mb = 256",
        "port.mbufs = 8191",
        "port.rx_desc = 512",
        "run.offline_idle_ms = 200",
        "run.duration_s = 60",
    ]
    lines += [f"port.{i}.pcap = {p}" for i, p in enumerate(pcaps)]
    conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
    result = subprocess.run(
        [str(binary), "-c", str(conf)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(f"probe-dp 退出码 {result.returncode}: {result.stderr.strip()[-800:]}")
    return json.loads(result.stdout.strip().splitlines()[-1])


def check(summary, want, port_count, name):
    errors = []
    for key in ("packets", "bytes", "digest"):
        if summary[key] != want[key]:
            errors.append(f"{key}: 期望 {want[key]} 实际 {summary[key]}")
    for key in ("drops", "stage_errors", "truncated"):
        if summary[key] != 0:
            errors.append(f"{key} 非 0: {summary[key]}")
    if summary["mode"] != "rtc" or len(summary["ports"]) != port_count:
        errors.append("调度模式或端口数不符")
    if not summary["reta_equal"]:
        errors.append("双口 RETA 不一致")
    port_packets = sum(p["ipackets"] for p in summary["ports"])
    port_bytes = sum(p["ibytes"] for p in summary["ports"])
    if port_packets != want["packets"] or port_bytes != want["bytes"]:
        errors.append(f"端口计数 {port_packets}/{port_bytes} 与期望不符")
    if errors:
        print(f"FAIL: {name}: " + "；".join(errors), flush=True)
        return False
    print(f"PASS: {name} packets={summary['packets']} bytes={summary['bytes']}", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--pcap-dir", default=Path("tests/pcap"), type=Path)
    parser.add_argument("--limit", default=0, type=int, help="最多运行的样本数，0 表示全部")
    args = parser.parse_args()
    pcaps = sorted(p for p in args.pcap_dir.rglob("*.pcap") if p.stat().st_size > 24)
    if args.limit > 0:
        pcaps = pcaps[: args.limit]
    if not pcaps:
        print("没有 PCAP 样本", file=sys.stderr)
        return 1
    failures = 0
    with tempfile.TemporaryDirectory(prefix="probe-netpcap-") as tmp:
        workdir = Path(tmp)
        for index, pcap in enumerate(pcaps):
            packets = read_pcap(pcap)
            if any(len(p) > MAX_FRAME for p in packets):
                print(f"SKIP: {pcap}（含超过 {MAX_FRAME} B 的帧）")
                continue
            try:
                summary = run_probe(args.binary, [pcap.resolve()], workdir, index % 4)
            except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
                print(f"FAIL: {pcap}: {error}", flush=True)
                failures += 1
                continue
            failures += 0 if check(summary, expected(packets), 1, str(pcap)) else 1

        dual = pcaps[0].resolve()
        try:
            summary = run_probe(args.binary, [dual, dual], workdir, 1)
            failures += 0 if check(summary, expected(read_pcap(dual), 2), 2, "双口同源") else 1
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            print(f"FAIL: 双口同源: {error}", flush=True)
            failures += 1

        jumbo = workdir / "jumbo.pcap"
        frames = jumbo_frames()
        write_pcap(jumbo, frames)
        try:
            summary = run_probe(args.binary, [jumbo], workdir, 2)
            ok = check(summary, expected(frames), 1, "Jumbo 9600 多段 mbuf")
            if ok and summary["segments"] <= summary["packets"]:
                print("FAIL: Jumbo 帧未形成多段 mbuf", flush=True)
                ok = False
            failures += 0 if ok else 1
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            print(f"FAIL: Jumbo: {error}", flush=True)
            failures += 1

        truncated = workdir / "truncated.pcap"
        write_pcap(truncated, frames[:2])
        data = truncated.read_bytes()
        truncated.write_bytes(data[: len(data) - 100])
        try:
            run_probe(args.binary, [truncated], workdir, 3)
            print("FAIL: 截断 PCAP 未报告读取错误", flush=True)
            failures += 1
        except RuntimeError as error:
            if "回放不完整" in str(error):
                print("PASS: 截断 PCAP 读取错误导致非零退出", flush=True)
            else:
                print(f"FAIL: 截断 PCAP: {error}", flush=True)
                failures += 1
        except (ValueError, subprocess.TimeoutExpired) as error:
            print(f"FAIL: 截断 PCAP: {error}", flush=True)
            failures += 1
    print(f"net_pcap 回归汇总: {len(pcaps) + 3} 项，{failures} 个失败")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
