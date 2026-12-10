# author : devin_ai

import copy
import hashlib
import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from release import export_bundle, main, validate_forest, validate_traffic
from test_traffic import MONDAY, minute, session
from traffic import build_traffic
from train import export_model, train
from features import DGA_FEATURES, TLS_FEATURES


class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = {}
        for task, names in (("tls", TLS_FEATURES), ("dga", DGA_FEATURES)):
            pairs = [((0,) * len(names), 0), ((1,) * len(names), 1)] * 20
            cls.models[task] = export_model(train(pairs), task, names, 0.5)
        asset = "研发服务器 A"
        cls.traffic = build_traffic([minute(MONDAY, 42, "asset", asset)],
                                    [session(MONDAY, "peer") | {"asset": asset}],
                                    MONDAY, MONDAY + 60, 1)

    def test_cli_stages_complete_snapshot_deterministically(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage = root / "stage"
            stage.mkdir()
            args = ["release.py", "--stage-dir", str(stage)]
            for name, payload in (self.models | {"traffic": self.traffic}).items():
                path = root / name
                path.write_text(json.dumps(payload))
                args += [f"--{name}", str(path)]
            with patch("sys.argv", args), redirect_stdout(io.StringIO()) as dst:
                main()
            request = json.loads(dst.getvalue())
            (path,) = stage.iterdir()
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(request, {"format": "probe-model-control-v1", "op": "activate",
                                       "sha256": digest, "bytes": len(data)})
            self.assertEqual(path.name, f"{digest}.json")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
            self.assertEqual(json.loads(data), {"format": "probe-model-bundle-v1", **self.models,
                                                "traffic": self.traffic})
            self.assertEqual(export_bundle(stage, self.models["tls"], self.models["dga"], self.traffic), request)
            path.chmod(0o600)
            path.write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "does not match digest"):
                export_bundle(stage, self.models["tls"], self.models["dga"], self.traffic)
            self.assertEqual(path.read_bytes(), b"corrupt")

    def test_model_validation_rejects_invalid_tree_and_contract(self):
        original = self.models["tls"]
        for replacement, message in (
            ({"features": ["unknown"]}, "contract"),
            ({"positive_threshold": float("inf")}, "contract"),
            ({"threshold_selection": {}}, "threshold selection"),
            ({"trees": []}, "tree count"),
            ({"trees": [[]]}, "tree size"),
            ({"trees": [[{"positive_probability": 1}, {"positive_probability": 0}]]}, "unreachable"),
            ({"trees": [[{"feature": 0, "threshold": 0, "left": 0, "right": 0}]]}, "topology"),
            ({"trees": [[{"feature": 0, "threshold": 0, "left": 1, "right": 0}]]}, "tree node"),
            ({"trees": [[{"positive_probability": True}]]}, "tree node"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                validate_forest(original | replacement, "tls")

    def test_invalid_traffic_does_not_publish(self):
        for key, mutate in (
            ("baselines", lambda rows: rows.append(rows[0])),
            ("baselines", lambda rows: rows[0].update(p05_bytes=43)),
            ("assets", lambda rows: rows.append(rows[0])),
            ("assets", lambda rows: rows[0]["hours"].clear()),
            ("assets", lambda rows: rows[0]["peers"][0].update(sessions=True)),
            ("assets", lambda rows: rows[0].update(sessions=3)),
        ):
            bad = copy.deepcopy(self.traffic)
            mutate(bad[key])
            with self.subTest(snapshot=bad), self.assertRaisesRegex(ValueError, "traffic"):
                validate_traffic(bad)
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            with self.assertRaisesRegex(ValueError, "traffic"):
                export_bundle(stage, self.models["tls"], self.models["dga"], {})
            self.assertEqual(list(stage.iterdir()), [])
