import argparse
import json
import random
from collections import Counter
from itertools import chain
from math import isfinite, nextafter
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_curve

from datasets import SEED, SOURCES, dga_dataset, prepare, tls_dataset, tls_validation_folds
from features import DGA_FEATURES, TLS_BASE_FEATURES, TLS_FEATURES

TARGET_FPR = 0.01
CURVE_THRESHOLDS = (0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1)
VALIDATION_METHODS = {"tls": "capture_group_oof", "dga": "upstream_known_val"}


def export_model(model, name, features, threshold):
    trees = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        nodes = []
        for index, left in enumerate(tree.children_left):
            if left == -1:
                nodes.append({"positive_probability": float(tree.value[index, 0, 1])})
            else:
                nodes.append({
                    "feature": int(tree.feature[index]),
                    "threshold": float(tree.threshold[index]),
                    "left": int(left), "right": int(tree.children_right[index]),
                })
        trees.append(nodes)
    return {
        "format": "probe-rf-v1", "task": name,
        "feature_schema": "tls-v2" if name == "tls" and features == TLS_FEATURES else f"{name}-v1",
        "features": list(features), "positive_threshold": threshold, "trees": trees,
        "threshold_selection": {
            "validation": VALIDATION_METHODS[name], "target_false_positive_rate": TARGET_FPR,
        },
    }


def predictions(model, samples):
    features, expected = zip(*samples)
    return expected, model.predict_proba(features)[:, 1]


def metrics(expected, probabilities, threshold):
    counts = Counter((y, int(p >= threshold)) for y, p in zip(expected, probabilities))
    tn, fp, fn, tp = (counts[key] for key in ((0, 0), (0, 1), (1, 0), (1, 1)))
    return {
        "rows": len(expected), "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "accuracy": (tn + tp) / len(expected),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def evaluate(model, samples, threshold):
    return metrics(*predictions(model, samples), threshold)


def select_threshold(expected, probabilities):
    if set(expected) != {0, 1}:
        raise ValueError("验证集必须包含正负两类")
    fpr, recall, thresholds = roc_curve(expected, probabilities, drop_intermediate=False)
    feasible = (i for i, rate in enumerate(fpr) if rate <= TARGET_FPR)
    index = max(feasible, key=lambda i: (recall[i], -fpr[i], thresholds[i]))
    return float(thresholds[index]) if isfinite(thresholds[index]) else nextafter(max(probabilities), 2)


def train(samples, balance="weighted"):
    features, labels = zip(*samples)
    if set(labels) != {0, 1}:
        raise ValueError("训练集必须包含正负两类")
    if balance == "oversampled":
        classes = [[i for i, y in enumerate(labels) if y == label] for label in (0, 1)]
        rng = random.Random(SEED)
        size = max(map(len, classes))
        indices = [i for group in classes for i in group + rng.choices(group, k=size - len(group))]
        rng.shuffle(indices)
        features, labels = zip(*(samples[i] for i in indices))
    model = RandomForestClassifier(
        n_estimators=96, max_depth=14, min_samples_leaf=5,
        class_weight="balanced" if balance == "weighted" else None, random_state=SEED, n_jobs=1,
    )
    return model.fit(features, labels)


def project(samples, names):
    return [(values[:len(names)], label) for values, label in samples]


def fit_candidates(training, folds, candidates):
    selected = None
    results = {}
    for name, features, balance in candidates:
        expected, scores = [], []
        fitted = None
        for fitting, validation in folds:
            fitted = train(project(fitting, features), balance)
            labels, probabilities = predictions(fitted, project(validation, features))
            expected.extend(labels)
            scores.extend(probabilities)
        threshold = select_threshold(expected, scores)
        result = metrics(expected, scores, threshold)
        results[name] = {"threshold": threshold, **result}
        rank = (result["recall"], -result["false_positive_rate"])
        if selected is None or rank > selected[0]:
            selected = rank, name, fitted, features, threshold, balance
    _, name, model, features, threshold, balance = selected
    if len(folds) > 1:
        model = train(project(training, features), balance)
    return (name, model, features, threshold), results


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
    tls_development, tls_groups = tls_dataset(args.data_dir / "ctu50.tar.gz")
    tls_train = list(chain.from_iterable(tls_development.values()))
    tls_folds = list(tls_validation_folds(tls_development))
    dga, dga_drops = dga_dataset(args.data_dir)
    report = {
        "seed": SEED, "validation_target_false_positive_rate": TARGET_FPR,
        "sources": {key: {"url": url, "sha256": digest} for key, (url, digest) in SOURCES.items()},
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for task, training, folds, tests, candidates in (
        ("tls", tls_train, tls_folds, {"test": list(chain.from_iterable(tls_groups.values()))}, (
            ("extended_weighted", TLS_FEATURES, "weighted"),
            ("extended_oversampled", TLS_FEATURES, "oversampled"),
            ("base_weighted", TLS_BASE_FEATURES, "weighted"),
            ("base_oversampled", TLS_BASE_FEATURES, "oversampled"),
        )),
        ("dga", dga["train"], [(dga["train"], dga["val"])], {"test": dga["test"], "unknown": dga["unknown"]}, (
            ("weighted", DGA_FEATURES, "weighted"),
        )),
    ):
        (name, model, features, threshold), comparison = fit_candidates(training, folds, candidates)
        write_json(args.output_dir / f"{task}.json", export_model(model, task, features, threshold))
        counts = Counter(label for _, label in training)
        report[task] = {
            "features": features, "train_benign": counts[0], "train_positive": counts[1],
            "selected_candidate": name, "positive_threshold": threshold,
            "validation_method": VALIDATION_METHODS[task], "validation_folds": len(folds),
            "validation": comparison,
            **{split: evaluate(model, project(samples, features), threshold) for split, samples in tests.items()},
        }
        if task == "tls":
            expected, scores = predictions(model, project(tests["test"], features))
            report[task]["test_curve"] = [
                {"threshold": t, **metrics(expected, scores, t)}
                for t in sorted({*CURVE_THRESHOLDS, threshold}, reverse=True)
            ]
            report[task]["test_groups"] = {
                group: evaluate(model, project(samples, features), threshold)
                for group, samples in tls_groups.items()
            }
    report["dga"]["drops"] = dga_drops
    write_json(args.output_dir / "report.json", report)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
