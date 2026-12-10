# author : devin_ai

import argparse
import hashlib
import json
import math
import os
import tempfile
from pathlib import Path

from features import DGA_FEATURES, TLS_BASE_FEATURES, TLS_FEATURES
from traffic import FORMAT as TRAFFIC_FORMAT
from traffic import MAX_TIME, UINT64_MAX, WEEK_HOURS, integer, peer_id, scope_key, unique_object

BUNDLE_FORMAT = "probe-model-bundle-v1"
CONTROL_FORMAT = "probe-model-control-v1"
MAX_BYTES = 64 * 1024 * 1024
CONTRACTS = {
    ("tls", "tls-v1"): TLS_BASE_FEATURES,
    ("tls", "tls-v2"): TLS_FEATURES,
    ("dga", "dga-v1"): DGA_FEATURES,
}


def fields(value, *names):
    return isinstance(value, dict) and value.keys() == set(names)


def number(value, low, high):
    return type(value) in (int, float) and low <= value <= high


def validate_forest(model, task):
    """校验特征合同与整棵树结构。 / Validate feature contract and complete tree structure."""
    if (not fields(model, "format", "task", "feature_schema", "features", "positive_threshold",
                   "threshold_selection", "trees")
            or model["format"] != "probe-rf-v1" or model["task"] != task
            or not isinstance(model["feature_schema"], str)
            or (names := CONTRACTS.get((task, model["feature_schema"]))) is None
            or model["features"] != list(names)
            or not number(model["positive_threshold"], 0, math.nextafter(1, 2))):
        raise ValueError(f"invalid {task} model contract")
    selection = model["threshold_selection"]
    method = "capture_group_oof" if task == "tls" else "upstream_known_val"
    if (not fields(selection, "validation", "target_false_positive_rate") or selection["validation"] != method
            or not number(selection["target_false_positive_rate"], 0, 1)):
        raise ValueError(f"invalid {task} threshold selection")

    trees = model["trees"]
    if not isinstance(trees, list) or not 1 <= len(trees) <= 96:
        raise ValueError(f"invalid {task} tree count")
    for tree in trees:
        if not isinstance(tree, list) or not 1 <= len(tree) <= (1 << 15) - 1:
            raise ValueError(f"invalid {task} tree size")
        visited = set()
        todo = [(0, 0)]
        while todo:
            index, depth = todo.pop()
            if index in visited or depth > 14:
                raise ValueError(f"invalid {task} tree topology")
            visited.add(index)
            node = tree[index]
            if fields(node, "positive_probability") and number(node["positive_probability"], 0, 1):
                continue
            if (not fields(node, "feature", "threshold", "left", "right")
                    or not integer(node["feature"], 0, len(names) - 1)
                    or not number(node["threshold"], -3.4028234663852886e38, 3.4028234663852886e38)
                    or not all(integer(node[key], 0, len(tree) - 1) for key in ("left", "right"))):
                raise ValueError(f"invalid {task} tree node")
            todo.extend((node[key], depth + 1) for key in ("right", "left"))
        if len(visited) != len(tree):
            raise ValueError(f"invalid {task} unreachable node")


def validate_counts(rows, total, kind, validate_key):
    if not isinstance(rows, list) or not 1 <= len(rows) <= (WEEK_HOURS if kind == "hours" else 20):
        raise ValueError(f"invalid traffic {kind}")
    keys = set()
    count = 0
    for row in rows:
        key = validate_key(row)
        if key is None or key in keys or not integer(row["sessions"], 1, total):
            raise ValueError(f"invalid traffic {kind} row")
        keys.add(key)
        count += row["sessions"]
    if count > total or (kind == "hours" and count != total):
        raise ValueError(f"invalid traffic {kind} totals")


def service_key(row):
    if (fields(row, "transport", "port", "sessions") and row["transport"] in ("tcp", "udp")
            and integer(row["port"], 1, 65535)):
        return row["transport"], row["port"]
    return None


def peer_key(row):
    return row["peer"] if fields(row, "peer", "sessions") and peer_id(row["peer"]) else None


def hour_key(row):
    if fields(row, "hour_of_week", "sessions") and integer(row["hour_of_week"], 0, WEEK_HOURS - 1):
        return row["hour_of_week"]
    return None


def validate_traffic(snapshot):
    if (not fields(snapshot, "format", "start_unix_s", "end_unix_s", "min_samples", "baselines", "assets")
            or snapshot["format"] != TRAFFIC_FORMAT):
        raise ValueError("invalid traffic contract")
    first, last, minimum = (snapshot[key] for key in ("start_unix_s", "end_unix_s", "min_samples"))
    if (not integer(first, 0, MAX_TIME) or not integer(last, first + 1, MAX_TIME) or first % 60 or last % 60
            or not integer(minimum, 1, UINT64_MAX)
            or not isinstance(snapshot["baselines"], list) or not isinstance(snapshot["assets"], list)):
        raise ValueError("invalid traffic metadata")
    baselines = set()
    for row in snapshot["baselines"]:
        if (not fields(row, "scope", "key", "hour_of_week", "samples", "mean_bytes", "p05_bytes", "p95_bytes")
                or row["scope"] not in ("link", "asset") or not scope_key(row["key"])
                or not integer(row["hour_of_week"], 0, WEEK_HOURS - 1)
                or not integer(row["samples"], minimum, (last - first) // 60)
                or not number(row["mean_bytes"], 0, float(UINT64_MAX))
                or not integer(row["p05_bytes"], 0, UINT64_MAX)
                or not integer(row["p95_bytes"], row["p05_bytes"], UINT64_MAX)):
            raise ValueError("invalid traffic baseline")
        key = row["scope"], row["key"], row["hour_of_week"]
        if key in baselines:
            raise ValueError("duplicate traffic baseline")
        baselines.add(key)
    assets = set()
    for row in snapshot["assets"]:
        if (not fields(row, "asset", "sessions", "services", "peers", "hours") or not scope_key(row["asset"])
                or row["asset"] in assets or not integer(row["sessions"], 1, UINT64_MAX)):
            raise ValueError("invalid traffic asset")
        assets.add(row["asset"])
        for kind, validate_key in (("services", service_key), ("peers", peer_key), ("hours", hour_key)):
            validate_counts(row[kind], row["sessions"], kind, validate_key)


def load_artifact(path):
    with path.open("rb") as src:
        raw = src.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("input exceeds maximum artifact size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def export_bundle(directory, tls, dga, traffic):
    """发布不可变制品并返回激活请求。 / Stage an immutable artifact and return its activation request."""
    validate_forest(tls, "tls")
    validate_forest(dga, "dga")
    validate_traffic(traffic)
    data = (json.dumps({"format": BUNDLE_FORMAT, "tls": tls, "dga": dga, "traffic": traffic},
                       allow_nan=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise ValueError("bundle exceeds maximum artifact size")
    digest = hashlib.sha256(data).hexdigest()
    target = directory / f"{digest}.json"
    with tempfile.NamedTemporaryFile(dir=directory) as pending:
        pending.write(data)
        pending.flush()
        os.fsync(pending.fileno())
        os.fchmod(pending.fileno(), 0o400)
        try:
            os.link(pending.name, target)
        except FileExistsError:
            if target.is_symlink() or not target.is_file():
                raise ValueError("existing bundle is not a regular file") from None
            with target.open("rb") as existing:
                if existing.read(len(data) + 1) != data:
                    raise ValueError("existing bundle does not match digest") from None
    return {"format": CONTROL_FORMAT, "op": "activate", "sha256": digest, "bytes": len(data)}


def main():
    parser = argparse.ArgumentParser(description="Export a content-addressed model bundle and activation request")
    for name in ("tls", "dga", "traffic", "stage-dir"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        request = export_bundle(args.stage_dir, *(load_artifact(path) for path in (args.tls, args.dga, args.traffic)))
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f"bundle export failed: {exc}\n")
    print(json.dumps(request, separators=(",", ":")))


if __name__ == "__main__":
    main()
