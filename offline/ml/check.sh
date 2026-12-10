#!/usr/bin/env bash
set -eu
cd "$(dirname "${BASH_SOURCE[0]}")"

python="${PROBE_ML_PYTHON:-.venv/bin/python}"
if ! "$python" -c 'import sys; assert sys.version_info[:2] == (3, 11); import coverage, sklearn' 2>/dev/null; then
    printf '%s\n' 'T53 门禁需要 Python 3.11 与固定版本的训练/测试依赖。安装命令（在 offline/ml 内执行）：' \
        '  python3.11 -m venv .venv && .venv/bin/python -m pip install -r requirements-test.txt' \
        '可通过 PROBE_ML_PYTHON 指定已准备的 Python 3.11；门禁不联网。' >&2
    exit 1
fi
"$python" -m coverage run --source=datasets,features,train,traffic,release -m unittest -v
"$python" -m coverage report --fail-under=70
