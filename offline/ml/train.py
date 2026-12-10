import argparse
import json
from collections import Counter
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier

from datasets import SEED, SOURCES, dga_dataset, prepare, tls_dataset
from features import DGA_FEATURES, TLS_FEATURES

THRESHOLD = 0.5


def export_model(model, name, features):
    trees = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        nodes = []
        for index, left in enumerate(tree.children_left):
            if left == -1:
                benign, positive = tree.value[index, 0]
                nodes.append({"positive_probability": float(positive / (benign + positive))})
            else:
                nodes.append({
                    "feature": int(tree.feature[index]),
                    "threshold": float(tree.threshold[index]),
                    "left": int(left), "right": int(tree.children_right[index]),
                })
        trees.append(nodes)
    return {
        "format": "probe-rf-v1", "task": name, "feature_schema": f"{name}-v1",
        "features": list(features), "positive_threshold": THRESHOLD, "trees": trees,
    }


def evaluate(model, samples):
    features, expected = zip(*samples)
    probabilities = model.predict_proba(features)[:, 1]
    counts = Counter((y, int(p >= THRESHOLD)) for y, p in zip(expected, probabilities))
    tn, fp, fn, tp = (counts[key] for key in ((0, 0), (0, 1), (1, 0), (1, 1)))
    return {
        "rows": len(samples), "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "accuracy": (tn + tp) / len(samples),
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def train(samples):
    features, labels = zip(*samples)
    if set(labels) != {0, 1}:
        raise ValueError("训练集必须包含正负两类")
    model = RandomForestClassifier(
        n_estimators=96, max_depth=14, min_samples_leaf=5,
        class_weight="balanced", random_state=SEED, n_jobs=1,
    )
    return model.fit(features, labels)


def write_json(path, payload):
    with path.open("w", encoding="utf-8", newline="\n") as dst:
        json.dump(payload, dst, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        dst.write("\n")


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="使用固定版本公开数据训练 TLS 与 DGA 分类模型")
    parser.add_argument("--data-dir", type=Path, default=root / "data")
    parser.add_argument("--output-dir", type=Path, default=root / "artifacts")
    parser.add_argument("--offline", action="store_true", help="只使用已有数据文件，不联网")
    args = parser.parse_args()
    prepare(args.data_dir, allow_download=not args.offline)
    tls_train, tls_test, tls_holdout = tls_dataset(args.data_dir / "ctu50.tar.gz")
    dga, dga_drops = dga_dataset(args.data_dir)
    report = {
        "seed": SEED, "positive_threshold": THRESHOLD,
        "sources": {key: {"url": url, "sha256": digest} for key, (url, digest) in SOURCES.items()},
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for task, names, training, tests in (
        ("tls", TLS_FEATURES, tls_train, {"test": tls_test}),
        ("dga", DGA_FEATURES, dga["train"], {"test": dga["test"], "unknown": dga["unknown"]}),
    ):
        model = train(training)
        write_json(args.output_dir / f"{task}.json", export_model(model, task, names))
        counts = Counter(label for _, label in training)
        report[task] = {
            "features": names, "train_benign": counts[0], "train_positive": counts[1],
            **{name: evaluate(model, samples) for name, samples in tests.items()},
        }
    report["tls"]["test_groups"] = tls_holdout
    report["dga"]["drops"] = dga_drops
    write_json(args.output_dir / "report.json", report)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
