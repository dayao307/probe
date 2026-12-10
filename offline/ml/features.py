import re
from collections import Counter
from math import isfinite, log2

DGA_FEATURES = (
    "length", "unique_ratio", "digit_ratio", "hyphen_ratio", "vowel_ratio",
    "entropy", "bigram_entropy", "longest_consonant_run",
)
TLS_COLUMNS = (
    "num_flows", "avg_dur", "std_dev_dur", "periodicity_avg", "periodicity_stdev",
    "tls_version_ratio", "self_signed_ratio", "ratio_is_same_CN_and_SNI",
)
TLS_BASE_FEATURES = TLS_COLUMNS + ("orig_bytes_per_packet", "resp_bytes_per_packet")
TLS_FEATURES = TLS_BASE_FEATURES + (
    "avg_cert_length", "stdev_cert_length", "is_valid_certificate_during_capture",
    "SNI_ssl_ratio",
)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def canonical_domain(domain):
    domain = domain.removesuffix(".").lower() if domain.isascii() else ""
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or not all(map(DNS_LABEL.fullmatch, labels)):
        raise ValueError("需要合法的 ASCII/IDNA A-label 注册域名")
    return domain


def entropy(symbols):
    counts = Counter(symbols)
    total = sum(counts.values())
    return -sum((count / total) * log2(count / total) for count in counts.values())


def dga_features(domain):
    label = canonical_domain(domain).split(".", 1)[0]
    n = len(label)
    vowels = "aeiou"
    run = longest = 0
    for char in label:
        run = run + 1 if "a" <= char <= "z" and char not in vowels else 0
        longest = max(run, longest)
    return (
        n, len(set(label)) / n, sum(c.isdigit() for c in label) / n,
        label.count("-") / n, sum(c in vowels for c in label) / n,
        entropy(label), entropy(zip(label, label[1:])), longest,
    )


def tls_features(row):
    def read(key, minimum=0, maximum=float("inf")):
        value = float(row[key])
        if not isfinite(value) or not minimum <= value <= maximum:
            raise ValueError(f"CTU-50 字段无效：{key}")
        return value

    def packet_size(byte_key, pkt_key):
        size = read(byte_key)
        count = read(pkt_key)
        return size / count if count else -1.0

    return (
        read("num_flows", 1), read("avg_dur"), read("std_dev_dur"),
        read("periodicity_avg", -1), read("periodicity_stdev", -1),
        read("tls_version_ratio", 0, 1), read("self_signed_ratio", 0, 1),
        read("ratio_is_same_CN_and_SNI", -1, 1),
        packet_size("total_size_of_flows_orig", "outbound_pckts"),
        packet_size("total_size_of_flows_resp", "inbound_pckts"),
        read("avg_cert_length", -1), read("stdev_cert_length", -1),
        read("is_valid_certificate_during_capture", -1), read("SNI_ssl_ratio", 0, 1),
    )
