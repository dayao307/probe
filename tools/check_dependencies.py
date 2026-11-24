#!/usr/bin/env python3
"""Validate third-party dependency versions and license-linkage policy."""

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError as error:
    raise SystemExit(
        "缺少 PyYAML；Ubuntu 安装 python3-yaml，"
        "openEuler 安装 python3-pyyaml"
    ) from error

MANIFEST = Path(__file__).resolve().parents[1] / "DEPENDENCIES.yaml"


def main():
    data = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    policy = data["policy"]
    allowed = set(policy["allowed_licenses"])
    errors = []
    ndpi = []
    required = {
        "yyjson": ("0.10.0", "MIT", "shared"),
        "libyara": ("4.5.2", "BSD-3-Clause", "shared"),
        "Vectorscan": ("5.4.11", "BSD-3-Clause", "shared"),
    }
    found = {}

    for dependency in data["dependencies"]:
        name = dependency["name"]
        license_name = dependency["license"]
        linkage = dependency["linkage"]
        if name in required:
            found[name] = dependency
        if name == "nDPI":
            ndpi.append(dependency)
        if license_name.startswith("LGPL-"):
            if linkage != policy["lgpl_linkage"]:
                errors.append(
                    f"{name}: {license_name} 必须使用 {policy['lgpl_linkage']} 链接")
        elif license_name not in allowed:
            errors.append(f"{name}: 不允许或未确认的许可证 {license_name}")

    for name, expected in required.items():
        dependency = found.get(name)
        if dependency is None:
            errors.append(f"依赖清单缺少 {name}")
            continue
        actual = (
            str(dependency["version"]),
            dependency["license"],
            dependency["linkage"],
        )
        if actual != expected:
            errors.append(
                f"{name}: 要求版本/许可证/链接为 {expected}，"
                f"实际为 {actual}"
            )
        if not re.fullmatch(
            r"[0-9a-f]{64}", str(dependency.get("sha256", ""))
        ):
            errors.append(
                f"{name}: 源码 SHA-256 必须为 64 位小写十六进制值"
            )
        if not str(dependency.get("source_url", "")).startswith("https://"):
            errors.append(f"{name}: 缺少 HTTPS 源码来源 URL")

    if len(ndpi) != 1:
        errors.append("依赖清单必须且只能包含一个 nDPI 条目")
    else:
        dependency = ndpi[0]
        if (
            dependency["version"] != "6.0"
            or dependency.get("pkg_version") != "6.0.0"
        ):
            errors.append(
                "nDPI 版本必须为 6.0（pkg-config 版本 6.0.0）"
            )
        if dependency["linkage"] != "shared-only":
            errors.append("nDPI LGPLv3 组件必须动态链接且不得静态链接")
        if not re.fullmatch(
            r"[0-9a-f]{64}", str(dependency.get("sha256", ""))
        ):
            errors.append(
                "nDPI 源码 SHA-256 必须为 64 位小写十六进制值"
            )
        print(
            f"nDPI {dependency['version']} ({dependency['license']}): "
            f"{dependency['linkage']}"
        )

    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"依赖许可证清单汇总: {len(data['dependencies'])} 项，0 个问题")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
