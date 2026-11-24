#!/usr/bin/env python3
"""在 Meson 单元测试入口中自动编译并运行目录内的 cmocka 测试。"""

import argparse
import shlex
import subprocess
from pathlib import Path


def pkg_config_flags(option, packages):
    output = subprocess.check_output(
        ["pkg-config", option, *packages],
        text=True,
    )
    return shlex.split(output)


def libhs_available():
    return subprocess.run(
        ["pkg-config", "--exists", "libhs"], check=False
    ).returncode == 0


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
    repository_dir = source_dir.parents[1]
    sources = sorted(source_dir.glob("*.c"))
    if not sources:
        parser.error(f"没有发现 cmocka 测试源文件: {source_dir}")

    core_sources = sorted(
        [
            *(repository_dir / "dp" / "core").glob("*.c"),
            *(repository_dir / "dp" / "core" / "gen").glob("*.c"),
            *(repository_dir / "dp" / "io").glob("*.c"),
        ]
    )
    packages = ["libdpdk", "libpcap", "cmocka"]
    have_libhs = libhs_available()
    if have_libhs:
        packages.append("libhs")
    args.build_dir.mkdir(parents=True, exist_ok=True)
    cflags = pkg_config_flags("--cflags", packages)
    libraries = pkg_config_flags("--libs", packages)
    rpath_flags = pkg_config_rpath_flags(packages)
    include_flags = [
        "-I",
        str(repository_dir / "dp" / "include"),
        "-I",
        str(repository_dir / "dp" / "core"),
        "-I",
        str(repository_dir / "dp" / "io"),
        *(["-DMPM_HAVE_LIBHS=1"] if have_libhs else []),
    ]
    sanitizer_flags = []
    if args.sanitize != "none":
        sanitizer_flags = [f"-fsanitize={args.sanitize}", "-fno-omit-frame-pointer"]

    core_object_dir = args.build_dir / "core-objects"
    core_object_dir.mkdir(parents=True, exist_ok=True)
    core_objects = []
    for core_source in core_sources:
        object_file = core_object_dir / f"{core_source.stem}.o"
        command = [
            args.compiler,
            "-std=c11",
            "-D_DEFAULT_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            *sanitizer_flags,
            *cflags,
            *include_flags,
            "-c",
            str(core_source),
            "-o",
            str(object_file),
        ]
        compiled = subprocess.run(command, check=False)
        if compiled.returncode:
            print(f"核心实现编译失败: {core_source.name}", flush=True)
            return 1
        core_objects.append(str(object_file))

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
            *include_flags,
            str(source),
            *core_objects,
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
