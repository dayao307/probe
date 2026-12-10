# author : devin_ai

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

WEEK_HOURS = 168
# Unix epoch is Thursday. / Unix 纪元起点是周四。
MONDAY_OFFSET = 72
UINT64_MAX = (1 << 64) - 1
MAX_TIME = 253402300799
FORMAT = "probe-traffic-v1"
MINUTE_FIELDS = {"start_unix_s", "scope", "key", "bytes"}
SESSION_FIELDS = {"start_unix_s", "asset", "peer", "transport", "service_port"}


def scope_key(value):
    """匹配近线流量键的字节上限。 / Match the nearline traffic key byte limit."""
    if not isinstance(value, str):
        return False
    try:
        return 0 < len(value.encode("utf-8")) <= 256
    except UnicodeEncodeError:
        return False


def peer_id(value):
    return isinstance(value, str) and 0 < len(value) <= 128 and all(
        33 <= ord(char) <= 126 for char in value
    )


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def hour_of_week(timestamp):
    return (timestamp // 3600 + MONDAY_OFFSET) % WEEK_HOURS


def summarize(values):
    values.sort()
    count = len(values)
    return {
        "samples": count, "mean_bytes": sum(values) / count,
        "p05_bytes": values[(5 * count + 99) // 100 - 1],
        "p95_bytes": values[(95 * count + 99) // 100 - 1],
    }


def ranked(counts):
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:20]


def build_traffic(minutes, sessions, start, end, minimum=3):
    """从已封口的历史训练快照。 / Fit a snapshot from sealed history."""
    if not integer(start, 0, MAX_TIME) or not integer(end, start + 1, MAX_TIME) or start % 60 or end % 60:
        raise ValueError("invalid minute-aligned training window")
    if not integer(minimum, 1, UINT64_MAX):
        raise ValueError("invalid minimum sample count")
    groups = defaultdict(list)
    seen = set()
    for index, row in enumerate(minutes, 1):
        if not isinstance(row, dict) or row.keys() != MINUTE_FIELDS:
            raise ValueError(f"invalid minute row {index}")
        ts, scope, key, count = (row[name] for name in ("start_unix_s", "scope", "key", "bytes"))
        if (not integer(ts, start, end - 1) or ts % 60 or scope not in ("link", "asset")
                or not scope_key(key) or not integer(count, 0, UINT64_MAX)):
            raise ValueError(f"invalid minute row {index}")
        observation = (ts, scope, key)
        if observation in seen:
            raise ValueError(f"duplicate minute row {index}")
        seen.add(observation)
        groups[scope, key, hour_of_week(ts)].append(count)

    assets = defaultdict(lambda: (Counter(), Counter(), Counter()))
    for index, row in enumerate(sessions, 1):
        if not isinstance(row, dict) or row.keys() != SESSION_FIELDS:
            raise ValueError(f"invalid session row {index}")
        ts, asset, peer, transport, port = (
            row[name] for name in ("start_unix_s", "asset", "peer", "transport", "service_port")
        )
        if (not integer(ts, start, end - 1) or not scope_key(asset) or not peer_id(peer)
                or transport not in ("tcp", "udp") or not integer(port, 1, 65535)):
            raise ValueError(f"invalid session row {index}")
        services, peers, hours = assets[asset]
        services[transport, port] += 1
        peers[peer] += 1
        hours[hour_of_week(ts)] += 1

    return {
        "format": FORMAT, "start_unix_s": start, "end_unix_s": end, "min_samples": minimum,
        "baselines": [
            {"scope": scope, "key": key, "hour_of_week": hour, **summarize(values)}
            for (scope, key, hour), values in sorted(groups.items()) if len(values) >= minimum
        ],
        "assets": [
            {
                "asset": asset, "sessions": sum(hours.values()),
                "services": [
                    {"transport": transport, "port": port, "sessions": count}
                    for (transport, port), count in ranked(services)
                ],
                "peers": [{"peer": peer, "sessions": count} for peer, count in ranked(peers)],
                "hours": [{"hour_of_week": hour, "sessions": count} for hour, count in sorted(hours.items())],
            }
            for asset, (services, peers, hours) in sorted(assets.items())
        ],
    }


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def read_jsonl(path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line, object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description="Train traffic baselines and asset profiles from a reference window")
    parser.add_argument("--minutes", type=Path, required=True)
    parser.add_argument("--sessions", type=Path, required=True)
    parser.add_argument("--start", type=int, required=True)
    parser.add_argument("--end", type=int, required=True)
    parser.add_argument("--min-samples", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        snapshot = build_traffic(read_jsonl(args.minutes), read_jsonl(args.sessions),
                                 args.start, args.end, args.min_samples)
        args.output.write_text(json.dumps(snapshot, allow_nan=False, separators=(",", ":")) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"traffic training failed: {exc}\n")


if __name__ == "__main__":
    main()
