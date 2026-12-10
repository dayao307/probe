"""禁用 DPDK 24.11 EAL 的 SDK 驱动目录；由探针启动器加载私有 PMD。"""

from pathlib import Path
import re
import sys


path = Path(sys.argv[1])
data = path.read_bytes()
marker = b"DPDK_PLUGIN_PATH="
entries = re.findall(re.escape(marker) + rb"(/[^\x00]+)\x00", data)
if len(entries) != 1 or not re.fullmatch(rb"/[A-Za-z0-9_./+ -]+/dpdk/pmds-25\.[0-9]+", entries[0]):
    sys.exit("DPDK 24.11 EAL 驱动目录标记不符合预期，拒绝打包")
sdk_path = entries[0] + b"\0"
# GCC/Clang 可合并字符串后缀；替换必须保持 ELF 中所有偏移不变。
if data.count(sdk_path) not in (1, 2):
    sys.exit("DPDK 24.11 EAL 驱动目录字符串数量不符合预期，拒绝打包")
path.write_bytes(data.replace(sdk_path, b"\0" * len(sdk_path)))
