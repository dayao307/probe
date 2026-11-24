# 贡献指南

## 本地构建与测试

```sh
tools/setup_env.sh
tools/ci_local.sh
```

单元测试位于 `tests/unit/`，新增 `.c` 文件会由 Meson 自动发现。提交前运行 `clang-format`、`clang-tidy`、cmocka、PCAP 回归、ASan/UBSan 和 Go 检查；阶段内尚无目标的门禁会在本地汇总中说明跳过原因。

C 代码的格式基准为 `clang-format 17.0.6`。

## 依赖与数据

新增依赖须登记到 `DEPENDENCIES.yaml`，遵循 BSD、MIT、Apache、ISC 许可约束；LGPLv3 组件仅允许动态链接。PCAP 样本须在 `tests/pcap/MANIFEST.yaml` 中记录来源、许可证和 SHA-256；不确定可再分发许可的样本不得入库。
