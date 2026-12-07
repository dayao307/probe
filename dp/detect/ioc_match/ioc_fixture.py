"""生成 T43 的合成 IP IOC 回归样本。"""

from argparse import ArgumentParser
from ipaddress import ip_address
from pathlib import Path
from struct import pack


def frame(src, dst):
    src_ip = ip_address(src)
    addresses = src_ip.packed + ip_address(dst).packed
    udp = pack("!HHHH", 12345, 9999, 8, 0)
    ethernet = bytes.fromhex("001122334455aabbccddeeff")
    if src_ip.version == 4:
        header = pack("!BBHHHBBH", 0x45, 0, 28, 7, 0, 64, 17, 0)
        return ethernet + b"\x08\x00" + header + addresses + udp
    header = pack("!IHBB", 0x60000000, len(udp), 17, 64)
    return ethernet + b"\x86\xdd" + header + addresses + udp


def make_pcap():
    root = Path(__file__).resolve().parents[3]
    capture = root / "tests/pcap/protocols/ioc/t43-ioc.pcap"
    capture.parent.mkdir(parents=True, exist_ok=True)
    samples = (
        ("192.0.2.1", "198.51.100.14"),
        ("192.0.2.1", "198.51.100.14"),
        ("2001:db8::1", "2001:db8:1::2"),
        ("203.0.113.10", "192.0.2.99"),
    )
    with capture.open("wb") as output:
        output.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, (src, dst) in enumerate(samples):
            packet = frame(src, dst)
            output.write(pack("<IIII", 1, i, len(packet), len(packet)))
            output.write(packet)


def make_corpus(output):
    output.mkdir(parents=True, exist_ok=True)
    samples = {
        "domain": b"\x00Sub.Example.TEST.",
        "suffix": b"\x01example.test",
        "url": b"\x02HTTP://Example.test.:080/a/../index?key=%32#fragment",
        "ja3": b"\x06" + b"A0" * 16,
        "cert": b"\x08" + b"01" * 32,
    }
    for name, seed in samples.items():
        (output / name).write_bytes(seed)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus is None:
        make_pcap()
    else:
        make_corpus(args.fuzz_corpus)
