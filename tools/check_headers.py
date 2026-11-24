#!/usr/bin/env python3
"""逐个验证数据面公共头文件可以独立包含。"""

import os
import shlex
import subprocess
from pathlib import Path


def main():
    repository_dir = Path(__file__).resolve().parents[1]
    include_dir = repository_dir / "dp" / "include"
    cflags = shlex.split(
        subprocess.check_output(
            ["pkg-config", "--cflags", "libdpdk"], text=True
        )
    )
    headers = sorted(include_dir.glob("*.h"))
    if not headers:
        raise SystemExit("没有发现 dp/include/*.h")

    compiler = shlex.split(os.environ.get("CC", "cc"))
    for header in headers:
        source = (
            f'#include "{header.name}"\n'
            "int header_check(void) { return 0; }\n"
        )
        subprocess.run(
            [
                *compiler,
                "-std=c11",
                "-D_DEFAULT_SOURCE",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsyntax-only",
                "-I",
                str(include_dir),
                *cflags,
                "-x",
                "c",
                "-",
            ],
            input=source,
            text=True,
            check=True,
        )
        print(f"PASS: {header.name}")
    print(f"独立头文件编译汇总: {len(headers)} 个头文件，0 个失败")


if __name__ == "__main__":
    main()
