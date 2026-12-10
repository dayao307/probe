import csv
import hashlib
import io
import random
import shutil
import tarfile
from collections import Counter
from urllib.request import urlopen

from features import canonical_domain, dga_features, tls_features

SEED = 53
CTU_URL = (
    "https://codeload.github.com/stratosphereips/ml-detectors-ctu-50/tar.gz/"
    "376cc7c8aaa66ae7a3e38ea5aae526695a286154"
)
DGA_URL = (
    "https://huggingface.co/datasets/ThanhPhuongtphz/OpenSetDGA-Detection/resolve/"
    "bf071dd42a4a2bbf2f6ba6931ee855ba61ec8141/"
)
SOURCES = {
    "ctu50.tar.gz": (CTU_URL, "6bac2be90f5261c2577e57d718f45b3c699efc92674777183f0c42f38d18bf7f"),
    "dga-train.csv": (
        DGA_URL + "known/train.csv",
        "b001a5959709b48535fc18eeb934f0a3c10339a79d254f0b52955940634c1573",
    ),
    "dga-test.csv": (
        DGA_URL + "known/test_known.csv",
        "a641c5aa2ff03028c020c7b11683a70f9cc82a1053648d93db67694de939d053",
    ),
    "dga-val.csv": (
        DGA_URL + "known/val.csv",
        "735ca2c76ec008dd6f199542160717cb68c33d82cc002dfb7f92b4802f31a730",
    ),
    "dga-unknown.csv": (
        DGA_URL + "unknown_family/test_unknown_family.csv",
        "266e73c0c984eaf21cbec4403ddd44523d4d5614edd031173565ef245b4ca873",
    ),
}


def verify(path, expected):
    with path.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != expected:
            raise ValueError(f"SHA-256 不匹配：{path}")


def prepare(directory, allow_download):
    directory.mkdir(parents=True, exist_ok=True)
    for name, (url, digest) in SOURCES.items():
        path = directory / name
        if path.exists() or not allow_download:
            verify(path, digest)
        else:
            pending = path.with_suffix(path.suffix + ".part")
            try:
                with urlopen(url, timeout=60) as src, pending.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                verify(pending, digest)
                pending.replace(path)
            finally:
                pending.unlink(missing_ok=True)


def tls_dataset(path):
    groups = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if not member.isfile() or len(parts) < 5 or (
                parts[1] != "ctu-50-features" or parts[-1] != "comb_features.csv"
            ):
                continue
            category = parts[2]
            group = parts[3] if category == "Malware" else category
            with io.TextIOWrapper(archive.extractfile(member), encoding="utf-8", newline="") as src:
                for row in csv.DictReader(src):
                    if row["proto"] != "tcp":
                        continue
                    if row["label"] == "Benign" and category != "Malware":
                        label = 0
                    elif (
                        row["label"] == "Malicious" and category == "Malware"
                        and row["detailedlabel"] != "CC-with-MITM-from-analysts"
                    ):
                        label = 1
                    else:
                        continue
                    groups.setdefault((label, group), []).append((tls_features(row), label))

    rng = random.Random(SEED)
    held_out = set()
    for label in (0, 1):
        candidates = sorted(key for key in groups if key[0] == label)
        test_count = max(1, round(len(candidates) * 0.3))
        if len(candidates) - test_count < 2:
            raise ValueError("TLS 每类需要至少两个开发组和一个测试组")
        held_out.update(rng.sample(candidates, test_count))
    development = {key: groups[key] for key in sorted(groups) if key not in held_out}
    test = {key[1]: groups[key] for key in sorted(held_out)}
    return development, test


def tls_validation_folds(groups):
    rng = random.Random(SEED)
    strata = [sorted(key for key in groups if key[0] == label) for label in (0, 1)]
    folds = min(4, *map(len, strata))
    for keys in strata:
        rng.shuffle(keys)
    for n in range(folds):
        held_out = {key for keys in strata for key in keys[n::folds]}
        train, validation = [], []
        for key, samples in sorted(groups.items()):
            (validation if key in held_out else train).extend(samples)
        yield train, validation


def dga_dataset(directory):
    drops = Counter()
    development, stems = dga_splits(directory, ("train", "val"), drops)
    evaluation, _ = dga_splits(directory, ("test", "unknown"), drops, stems)
    return development | evaluation, dict(drops)


def dga_splits(directory, splits, drops, excluded_stems=()):
    datasets = {}
    seen_labels = {}
    for split in splits:
        records = []
        with (directory / f"dga-{split}.csv").open(encoding="utf-8", newline="") as src:
            for row in csv.DictReader(src):
                label = {"benign": 0, "dga": 1}[row["label"]]
                try:
                    domain = canonical_domain(row["domain"])
                except ValueError:
                    drops["invalid"] += 1
                    continue
                # 不把相同词干的多后缀变体分到不同集合。
                stem = domain.split(".", 1)[0]
                if stem in excluded_stems:
                    drops["development_overlap"] += 1
                    continue
                seen_labels.setdefault(stem, set()).add(label)
                records.append((domain, stem, label))
        datasets[split] = records

    used_stems = set()
    for split, records in datasets.items():
        samples = []
        current = set()
        for domain, stem, label in records:
            if len(seen_labels[stem]) != 1:
                drops["conflict"] += 1
            elif stem in used_stems or stem in current:
                drops["duplicate_stem"] += 1
            else:
                samples.append((dga_features(domain), label))
                current.add(stem)
        used_stems.update(current)
        datasets[split] = samples
    return datasets, seen_labels.keys()
