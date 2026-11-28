import bisect
import ipaddress
import json
import math
import struct
import subprocess
import sys
from pathlib import Path


def volume():
    return {"packets": 0, "bytes": 0, "sessions": 0}


def latency():
    return {"count": 0, "sum_us": 0, "max_us": 0}


def empty(start):
    return {
        "version": 1, "start_unix_s": start, "duration_s": 60,
        "total": volume(), "ports": {}, "other_port": volume(),
        "l2": {"other": volume(), "keys": {}}, "l3": {}, "l4": {},
        "app": {"other": volume(), "keys": {}},
        "lengths": {}, "tcp_flags": {}, "missing_tcp_flags": 0,
        "tcp": {
            "attempts": 0, "success": 0, "packets": 0, "retransmits": 0,
            "zero_windows": 0, "delta_records": 0,
            "client_rtt": latency(), "server_rtt": latency(),
        },
        "http": {"latency": latency(), "status": {}},
        "dns": {"latency": latency(), "failures": 0},
    }


MASK = (1 << 64) - 1
SEED = 0x50524F4245543237
HLL_P = 8
CMS_DEPTH = 4
CMS_WIDTH = 1024


def fmix(k):
    k ^= k >> 33
    k = (k * 0xFF51AFD7ED558CCD) & MASK
    k ^= k >> 33
    k = (k * 0xC4CEB9FE1A85EC53) & MASK
    return k ^ (k >> 33)


def digest(data):
    h = SEED ^ ((len(data) * 0x9E3779B97F4A7C15) & MASK)
    for off in range(0, len(data), 8):
        h = fmix(h ^ int.from_bytes(data[off:off + 8], "little"))
    return h


def ip_key(version, text):
    return bytes([version]) + ipaddress.ip_address(text).packed


def port_key(proto, port):
    return bytes([proto]) + port.to_bytes(2, "big")


def hll_add(registers, h):
    rest = (h << HLL_P) & MASK
    rank = 65 - HLL_P if rest == 0 else 64 - rest.bit_length() + 1
    registers[h >> (64 - HLL_P)] = max(registers[h >> (64 - HLL_P)], rank)


def hll_estimate(registers):
    m = len(registers)
    raw = 0.7213 / (1 + 1.079 / m) * m * m / sum(2.0 ** -r for r in registers)
    zeros = registers.count(0)
    if raw <= 2.5 * m and zeros:
        raw = m * math.log(m / zeros)
    return int(math.floor(raw + 0.5))


def cms_rows(h):
    a, b = h & 0xFFFFFFFF, (h >> 32) | 1
    return [((a + i * b) & 0xFFFFFFFF) & (CMS_WIDTH - 1) for i in range(CMS_DEPTH)]


def ranked(table, render, unit_bytes=True):
    order = sorted(table.items(), key=lambda kv: (-kv[1][0], kv[0], digest(kv[0])))
    return [dict(render(k), weight=w, error=0, packets=p) for k, (w, p) in order][:100]


def render_ip(key):
    return {"ip": str(ipaddress.ip_address(key[1:]))}


def render_port(key):
    return {"proto": key[0], "port": int.from_bytes(key[1:3], "big")}


def topn(tables, app):
    out = {"limit": 100, "capacity": 256}
    for name, render in (("src_ip", render_ip), ("dst_ip", render_ip),
                         ("src_port", render_port), ("dst_port", render_port),
                         ("session", None), ("domain", None)):
        table = tables.get(name, {})
        out[name] = {
            "unit": "names" if name == "domain" else "bytes",
            "total": sum(w for w, _ in table.values()),
            "replaced": 0, "min_bound": 0,
            "items": ranked(table, render) if table else [],
        }
    apps = sorted(app["keys"].items(), key=lambda kv: (-kv[1]["bytes"], int(kv[0])))
    out["app"] = {"unit": "bytes", "items": [
        {"app": int(k), "bytes": v["bytes"], "packets": v["packets"], "sessions": v["sessions"]}
        for k, v in apps[:100]]}
    return out


def sketch(start, sources, cms):
    items = []
    for key in sorted(sources, key=lambda k: (k, digest(k))):
        src = sources[key]
        items.append({
            "src_ip": str(ipaddress.ip_address(key[1:])), "packets": src["packets"],
            "failures": 0, "partial": False,
            "dst_ips": hll_estimate(src["ip"]), "dst_ports": hll_estimate(src["port"]),
            "dst_ip_hll": bytes(src["ip"]).hex(), "dst_port_hll": bytes(src["port"]).hex(),
        })
    out = {
        "version": 1, "kind": "traffic_sketch", "start_unix_s": start, "duration_s": 60,
        "hash": {"name": "fmix64-chain", "seed": SEED},
        "hll": {"precision": HLL_P, "sources": len(sources), "emitted": len(items),
                "evicted": 0, "packets": sum(s["packets"] for s in sources.values()),
                "min_spread": 0, "items": items},
        "cms": {"key": "dst_ip", "depth": CMS_DEPTH, "width": CMS_WIDTH},
    }
    for name in ("packets", "bytes", "syn"):
        cells = cms[name]
        out["cms"][name] = {"total": cms[name + "_total"], "rows": [
            {str(w): v for w, v in sorted(row.items()) if v} for row in cells]}
    return out


def frames(path):
    data = path.read_bytes()
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[data[:4]]
    pos = 24
    while pos < len(data):
        _, _, length, _ = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        yield data[pos:pos + length]
        pos += length


def ethertype(frame):
    for offset in range(12, 45, 4):
        if offset + 2 > len(frame):
            break
        value = int.from_bytes(frame[offset:offset + 2], "big")
        if value not in (0x8100, 0x88A8, 0x9100):
            return value
    return 65536


def expected(pcap, annotations):
    windows = [empty(0), empty(60)]
    tables = [{}, {}]
    sources = [{}, {}]
    sketches = [{n: [{} for _ in range(CMS_DEPTH)] for n in ("packets", "bytes", "syn")}
                for _ in range(2)]
    for cms in sketches:
        cms.update(packets_total=0, bytes_total=0, syn_total=0)
    metas = [json.loads(line) for line in annotations.read_text().splitlines()]
    for i, (frame, meta) in enumerate(zip(frames(pcap), metas, strict=True)):
        if meta["drop_reason"]:
            continue
        m = windows[i >= 8]
        length = len(frame)
        l3, l4 = meta["ip_version"], meta["l4_proto"]
        for mapping, key in (
            (m["ports"], i % 2),
            (m["l2"]["keys"], ethertype(frame)),
            (m["l3"], {0: 0, 4: 1, 6: 2}[l3]),
            (m["l4"], l4),
            (m["app"]["keys"], {6: 11, 17: 12}.get(l4, 0)),
        ):
            values = mapping.setdefault(str(key), volume())
            values["packets"] += 1
            values["bytes"] += length
        m["total"]["packets"] += 1
        m["total"]["bytes"] += length
        size = str(bisect.bisect_left((64, 127, 255, 511, 1023, 1518), length))
        m["lengths"][size] = m["lengths"].get(size, 0) + 1
        if l4 == 6 and meta["l4"] and len(frame) >= meta["l4"] + 20:
            flag = str(frame[meta["l4"] + 13])
            m["tcp_flags"][flag] = m["tcp_flags"].get(flag, 0) + 1
        elif l4 == 6:
            m["missing_tcp_flags"] += 1
        if l3 not in (4, 6):
            continue
        w = i >= 8
        src, dst = ip_key(l3, meta["src"]), ip_key(l3, meta["dst"])
        keys = [("src_ip", src), ("dst_ip", dst)]
        port = None
        if l4 in (6, 17, 132) and meta["l4"]:
            port = port_key(l4, meta["dst_port"])
            keys += [("src_port", port_key(l4, meta["src_port"])), ("dst_port", port)]
        for name, key in keys:
            entry = tables[w].setdefault(name, {}).setdefault(key, [0, 0])
            entry[0] += length
            entry[1] += 1
        source = sources[w].setdefault(src, {"packets": 0, "ip": [0] * 256, "port": [0] * 256})
        source["packets"] += 1
        hll_add(source["ip"], digest(dst))
        if port is not None:
            hll_add(source["port"], digest(port))
        flags = frame[meta["l4"] + 13] if l4 == 6 and meta["l4"] else 0
        syn = (flags & 0x12) == 0x02
        cms = sketches[w]
        cms["packets_total"] += 1
        cms["bytes_total"] += length
        cms["syn_total"] += syn
        for row, col in enumerate(cms_rows(digest(dst))):
            for name, add in (("packets", 1), ("bytes", length), ("syn", syn)):
                if add:
                    cms[name][row][col] = cms[name][row].get(col, 0) + add
    for w, m in enumerate(windows):
        m["version"] = 2
        m["topn"] = topn(tables[w], m["app"])
    return windows + [sketch(w * 60, sources[w], sketches[w]) for w in range(2)]


def main():
    binary, pcap, annotations = sys.argv[1:]
    want = expected(Path(pcap), Path(annotations))
    for mode in ("rtc", "pipeline"):
        lines = subprocess.check_output([binary, pcap, mode], text=True).splitlines()
        got = [json.loads(line) for line in lines]
        if got != want:
            raise AssertionError(
                f"{mode}:\nexpected {json.dumps(want, sort_keys=True)}"
                f"\nreceived {json.dumps(got, sort_keys=True)}"
            )
    print("Traffic stats PCAP: both modes match the minute, TopN, HLL and CMS oracle")


if __name__ == "__main__":
    main()
