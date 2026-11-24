#!/usr/bin/env python3
"""在 Meson 单元测试入口中自动编译并运行目录内的 cmocka 测试。"""

import argparse
import shlex
import subprocess
from pathlib import Path


PACKAGES = ("libdpdk", "libpcap", "cmocka")


def pkg_config_flags(option, packages):
    output = subprocess.check_output(
        ["pkg-config", option, *packages],
        text=True,
    )
    return shlex.split(output)


def pkg_config_rpath_flags(packages):
    rpath_flags = []
    for package in packages:
        library_dir = subprocess.check_output(
            ["pkg-config", "--variable=libdir", package],
            text=True,
        ).strip()
        if library_dir:
            rpath_flags.append(f"-Wl,-rpath,{library_dir}")
    return rpath_flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--sanitize", default="none")
    args = parser.parse_args()
    source_dir = Path(__file__).resolve().parent
    sources = sorted(source_dir.glob("*.c"))
    if not sources:
        parser.error(f"没有发现 cmocka 测试源文件: {source_dir}")

    args.build_dir.mkdir(parents=True, exist_ok=True)
    cflags = pkg_config_flags("--cflags", PACKAGES)
    libraries = pkg_config_flags("--libs", PACKAGES)
    rpath_flags = pkg_config_rpath_flags(PACKAGES)
    sanitizer_flags = []
    if args.sanitize != "none":
        sanitizer_flags = [f"-fsanitize={args.sanitize}", "-fno-omit-frame-pointer"]

    failures = 0
    for source in sources:
        binary = args.build_dir / source.stem
        command = [
            args.compiler,
            "-std=c11",
            "-D_DEFAULT_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            *sanitizer_flags,
            *cflags,
            str(source),
            "-o",
            str(binary),
            *libraries,
            *rpath_flags,
        ]
        print(f"DISCOVERED: {source.name}", flush=True)
        compiled = subprocess.run(command, check=False)
        if compiled.returncode:
            failures += 1
            continue
        result = subprocess.run([str(binary)], check=False)
        if result.returncode:
            failures += 1
        else:
            print(f"PASS: {source.stem}", flush=True)

    print(f"cmocka 自动发现汇总: {len(sources)} 个文件，{failures} 个失败")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
