# PCAP 回归框架

回归脚本将 `tests/pcap/` 下每个 `.pcap` 交给 `probe-pcap-dump`，并与 `tests/pcap/expected/<相对路径>.pcap.jsonl` 按 JSON 字段比较。忽略字段可重复传入 `--ignore-field`，默认忽略 `record_id` 与 `timestamp_ns`。

```sh
python3 tests/regress/run.py --binary build/native/dp/probe-pcap-dump
python3 tests/regress/run.py --binary build/native/dp/probe-pcap-dump --update
```

`--update` 只应用于经人工确认的基准更新。桩程序目前输出归一化五元组和包数；T12 与解析器任务需补足正式 schema 字段。
