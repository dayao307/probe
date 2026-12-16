import argparse
from contextlib import redirect_stdout
import csv
import json
import re
import sys
import time

try:
    from trex.stl.api import STLClient
    from trex.common.trex_exceptions import TRexTimeoutError
except ImportError:
    from trex_stl_lib.api import STLClient
    from trex_stl_lib.trex_stl_exceptions import STLTimeoutError as TRexTimeoutError
from trex_profile import PROFILES, streams


PORTS = {
    "7d:00.0": "bd:00.0",
    "7d:00.1": "bd:00.1",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("rate", help="每个端口速率，例如 25gbpsl1、10mpps、100%%")
    parser.add_argument("seconds", type=int)
    parser.add_argument("--tx-bdf", action="append", choices=PORTS)
    parser.add_argument("--latency-pps", type=int, default=0)
    args = parser.parse_args()
    if args.seconds < 2 or args.latency_pps < 0 or not re.fullmatch(
        r"(?:\d+(?:\.\d+)?)(?:[kmg]?(?:pps|bps(?:l1)?)|%)", args.rate
    ) or float(re.match(r"[0-9.]+", args.rate).group()) == 0:
        parser.error("时长须至少 2 秒，速率和时延流速率须有效")
    expected = list(dict.fromkeys(args.tx_bdf or list(PORTS)))

    output = sys.stdout
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("epoch_ns", "elapsed_ns", "trex_port", "tx_bdf", "rx_bdf",
                     "opackets", "obytes", "tx_pps", "tx_bps", "tx_bps_l1", "oerrors"))
    with redirect_stdout(sys.stderr):
        client = STLClient(server="127.0.0.1")
        client.connect()
        started = False
        acquired = False
        ports = []
        try:
            port_ids = client.get_all_ports()
            info = client.get_port_info(port_ids)
            mapping = {str(row.get("pci_addr", "")).lower().removeprefix("0000:"): port
                       for port, row in zip(port_ids, info) if row.get("pci_addr")}
            if any(bdf not in mapping for bdf in expected):
                raise RuntimeError(f"TRex 端口 PCI 映射不符: {info!r}")
            ports = [mapping[bdf] for bdf in expected]
            print(json.dumps({"profile": args.profile, "rate_per_port": args.rate,
                              "duration_s": args.seconds, "ports": dict(zip(expected, ports)),
                              "latency_pps_per_port": args.latency_pps}))
            client.acquire(ports=ports)
            acquired = True
            if set(ports) & set(client.get_active_ports()):
                raise RuntimeError("选定端口已在发流")
            client.remove_all_streams(ports=ports)
            for bdf, port in zip(expected, ports):
                slot = list(PORTS).index(bdf)
                client.add_streams(streams(args.profile, slot, args.latency_pps), ports=[port])
            client.clear_stats(ports=ports)
            start = time.monotonic_ns()

            def sample():
                stats = client.get_stats(ports=ports)
                epoch, elapsed = time.time_ns(), time.monotonic_ns() - start
                for bdf, port in zip(expected, ports):
                    row = stats[port]
                    writer.writerow((epoch, elapsed, port, bdf, PORTS[bdf], row["opackets"],
                                     row["obytes"], row["tx_pps"], row["tx_bps"],
                                     row.get("tx_bps_L1"), row.get("oerrors")))
                output.flush()

            sample()
            client.start(ports=ports, mult=args.rate, duration=args.seconds, total=False)
            started = True
            for tick in range(1, args.seconds):
                time.sleep(max(0, (start + tick * 10**9 - time.monotonic_ns()) / 10**9))
                sample()
            try:
                client.wait_on_traffic(ports=ports, timeout=10)
            except TRexTimeoutError:
                # 64B 满速时 TRex 发包核过载，duration 到期后端口不会自行停止，这里显式停流
                print("wait_on_traffic timeout, stopping ports explicitly", file=sys.stderr)
                client.stop(ports=ports)
            started = False
            sample()
            if args.latency_pps:
                print(json.dumps({"latency": client.get_stats(ports=ports).get("latency", {})}))
        finally:
            try:
                if started:
                    client.stop(ports=ports)
                if acquired:
                    client.release(ports=ports)
            finally:
                client.disconnect()


if __name__ == "__main__":
    main()
