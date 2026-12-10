import csv
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

import datasets
from features import DGA_FEATURES, TLS_FEATURES, canonical_domain, dga_features, tls_features
from train import evaluate, export_model, main, train, write_json

TLS_ROW = {
    "num_flows": 1, "avg_dur": 2, "std_dev_dur": 0, "periodicity_avg": -1,
    "periodicity_stdev": -1, "tls_version_ratio": 0.5, "self_signed_ratio": 1,
    "ratio_is_same_CN_and_SNI": -1, "total_size_of_flows_orig": 1600,
    "total_size_of_flows_resp": 2100, "outbound_pckts": 4, "inbound_pckts": 3,
    "label": "Benign", "detailedlabel": "(empty)", "proto": "tcp",
}


def fixture(root):
    with tarfile.open(root / "ctu50.tar.gz", "w:gz") as archive:
        for prefix, label in (("Client", "Benign"), ("Malware/Capture", "Malicious")):
            for n in (1, 2):
                stream = io.StringIO()
                writer = csv.DictWriter(stream, fieldnames=TLS_ROW)
                writer.writeheader()
                row = TLS_ROW | {"label": label, "avg_dur": n if label == "Benign" else n + 20}
                writer.writerow(row)
                writer.writerow(row | {"proto": "udp", "avg_dur": 999})
                writer.writerow(row | {"label": "Background", "avg_dur": 999})
                if label == "Malicious":
                    writer.writerow(row | {"detailedlabel": "CC-with-MITM-from-analysts"})
                name = f"root/ctu-50-features/{prefix}{n}/Day1/comb_features.csv"
                payload = stream.getvalue().encode()
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
    for split, rows in {
        "train": [
            ("example.com", "benign"), ("xz98c0.com", "dga"),
            ("bad-.com", "dga"), ("conflict.org", "dga"),
        ],
        "test": [
            ("benign.com", "benign"), ("mnq29.net", "dga"),
            ("example.org", "benign"), ("dup.com", "dga"), ("dup.net", "dga"),
            ("conflict.com", "benign"),
        ],
        "unknown": [("vxw70.com", "dga")],
    }.items():
        with (root / f"dga-{split}.csv").open("w", newline="") as dst:
            writer = csv.writer(dst)
            writer.writerow(("domain", "label"))
            writer.writerows(rows)


def score(artifact, features):
    vector = np.float32(features)
    scores = []
    for nodes in artifact["trees"]:
        node = nodes[0]
        while "feature" in node:
            value = float(vector[node["feature"]])
            branch = "left" if value <= node["threshold"] else "right"
            node = nodes[node[branch]]
        scores.append(node["positive_probability"])
    return sum(scores) / len(scores)


class MLTests(unittest.TestCase):
    def test_features(self):
        self.assertEqual(canonical_domain("A-B9.Example."), "a-b9.example")
        self.assertEqual(dga_features("Ab-9.example")[:6], (4, 1, 0.25, 0.25, 0.25, 2.0))
        self.assertEqual(dga_features("q.test")[-2:], (0, 1))
        for bad in ("a", ".example", "é.com", "a" * 64 + ".com", "a-.com", "a.com.."):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                canonical_domain(bad)
        self.assertEqual(tls_features(TLS_ROW), (1, 2, 0, -1, -1, 0.5, 1, -1, 400, 700))
        self.assertEqual(tls_features(TLS_ROW | {"inbound_pckts": 0})[-1], -1)
        with self.assertRaisesRegex(ValueError, "avg_dur"):
            tls_features(TLS_ROW | {"avg_dur": "nan"})

    def test_datasets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture(root)
            train_set, test_set, held_out = datasets.tls_dataset(root / "ctu50.tar.gz")
            self.assertEqual(len(held_out), 2)
            self.assertEqual([y for _, y in train_set], [0, 1])
            self.assertEqual([y for _, y in test_set], [0, 1])
            self.assertTrue(set(train_set).isdisjoint(test_set))
            dga, drops = datasets.dga_dataset(root)
            self.assertEqual(drops, {"invalid": 1, "conflict": 2, "duplicate_stem": 2})
            self.assertEqual([len(dga[s]) for s in ("train", "test", "unknown")], [2, 3, 1])

    def test_download_and_checksum(self):
        payload = b"public fixture"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.dict(datasets.SOURCES, {"file": ("https://example.test/data", digest)}, clear=True):
                with patch.object(datasets, "urlopen", return_value=io.BytesIO(b"invalid")):
                    with self.assertRaisesRegex(ValueError, "SHA-256"):
                        datasets.prepare(root, allow_download=True)
                    self.assertFalse(list(root.iterdir()))
                with patch.object(datasets, "urlopen", return_value=io.BytesIO(payload)):
                    datasets.prepare(root, allow_download=True)
                datasets.prepare(root, allow_download=False)
                (root / "file").write_bytes(b"corrupt")
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    datasets.prepare(root, allow_download=False)

    def test_model_export_and_scores(self):
        for task, names, positive, negative in (
            ("tls", TLS_FEATURES, tls_features(TLS_ROW), tls_features(TLS_ROW | {"avg_dur": 12})),
            ("dga", DGA_FEATURES, dga_features("xxj902.test"), dga_features("music.test")),
        ):
            with self.subTest(task=task):
                samples = [(positive, 1), (negative, 0)] * 30
                model = train(samples)
                exported = export_model(model, task, names)
                self.assertEqual(exported, export_model(train(samples), task, names))
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "model.json"
                    write_json(path, exported)
                    artifact = json.loads(path.read_bytes())
                self.assertEqual(artifact["features"], list(names))
                self.assertTrue(any(len(tree) > 1 for tree in artifact["trees"]))
                for x, prob in zip((positive, negative), model.predict_proba([positive, negative])[:, 1]):
                    self.assertAlmostEqual(score(artifact, x), prob, places=15)
                metrics = evaluate(model, samples)
                self.assertEqual((metrics["tn"], metrics["fp"], metrics["fn"], metrics["tp"]), (30, 0, 0, 30))
                self.assertIsNone(evaluate(model, [(positive, 1)])["false_positive_rate"])
                self.assertIsNone(evaluate(model, [(negative, 0)])["recall"])
        with self.assertRaisesRegex(ValueError, "训练集"):
            train([(positive, 1)])

    def test_main_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "artifacts"
            fixture(root)
            sources = {
                path.name: ("https://example.test/data", hashlib.sha256(path.read_bytes()).hexdigest())
                for path in root.iterdir()
            }
            args = ["train.py", "--data-dir", str(root), "--output-dir", str(out), "--offline"]
            with (
                patch.dict(datasets.SOURCES, sources, clear=True),
                patch("sys.argv", args),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(datasets, "urlopen", side_effect=AssertionError("unexpected download")),
            ):
                main()
            self.assertEqual(sorted(p.name for p in out.iterdir()), ["dga.json", "report.json", "tls.json"])
            report = json.loads((out / "report.json").read_bytes())
            self.assertEqual(report["tls"]["test"]["rows"], 2)
            self.assertEqual(report["dga"]["test"]["rows"], 3)
            self.assertEqual(report["dga"]["unknown"]["rows"], 1)
