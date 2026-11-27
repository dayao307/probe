"""逐字段比较 T22 会话元数据（非最终话单）。"""

import json
from pathlib import Path
import subprocess
import sys


actual = json.loads(subprocess.check_output(sys.argv[1:3], text=True))
expected = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
if actual != expected:
    sys.exit(f"会话回归错误：期望 {expected}，实际 {actual}")
