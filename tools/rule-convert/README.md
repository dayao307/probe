# T40 rule-convert

## 使用与设计

从仓库根目录运行：

```sh
meson compile -C build/native rule-convert
build/native/dp/detect/rule-convert sample.rules > converted.jsonl
build/native/dp/detect/rule-convert --report /path/to/rules/*.rules
```

工具按给定顺序读取多个本地文件，`-` 表示标准输入。默认输出 JSON Lines：每条
通过校验的规则一个对象，含 `file`、`line`（从 1 开始的物理起始行号）、`sid`、
`rev`（未声明时为 0）、`tier`、`unsupported`（关键字出现位置列表，每项含
`keyword` 和 `line`）与 `rule_b64`（以 Base64 保存逻辑规则的原始字节，即去掉起始
缩进、换行及续行标记后的文本；不重写关键字或元数据）。JSON 中 `file` 按文件名的
字节表示，非 ASCII 字节以 `\u00XX` 转义。T3 不等于校验失败；带不支持关键字的规则
仍然输出，并强制标为 T3；其他规则按 [分级策略](../../dp/detect/README.md) 推荐。

标准错误以 `文件:行号: 原因` 报告被拒绝的记录与不支持关键字的出现位置；后续记录继续
读取。报告模式只在标准输出打印汇总 JSON；统计单位是逻辑规则记录而非 SID；支持率
`support_pct = supported / total × 100`，空输入时为 0。`supported` 意味着通过
子集语法检查且未遇到不支持关键字，并不表示规则可执行或已验证语义等价。
退出码：`0` = 无语法错误，`1` = 有记录被拒绝，`2` = 用法或 I/O/内存错误。

支持 LF/CRLF；物理行末为奇数个反斜杠时，删除最后一个反斜杠和换行后拼接下一行。
仅跳过逻辑记录外空行及整行 `#` 注释（含禁用的规则）；不展开变量、不处理全局 SID 冲突，
也不执行规则。逻辑规则缓冲上限 16 KiB；超限后丢弃至当前逻辑记录结束并继续。
工具和测试不需要访问网络或安装新的第三方库。

## ET Open 支持率（实测）

输入：ET Open 的 Suricata 7.0.3 规则包，2026-12-04 获取，
SHA-256 `a219e29777d78424ccaef30c093e2799aa881478c768b33502e6aa88e9285a4a`。
对归档中的 54 个 `rules/*.rules` 文件统计，排除空行和以 `#` 注释掉的内容。
规则不入库；仓库门禁只使用自行构造的输入。

```sh
curl -fL https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz \
    -o emerging.rules.tar.gz
mkdir -p et-open
tar -xzf emerging.rules.tar.gz -C et-open --wildcards 'rules/*.rules'
build/native/dp/detect/rule-convert --report et-open/rules/*.rules \
    > et-open.json 2> et-open.diagnostics
```

| 总记录数 | 解析成功 | 无不支持关键字 | 因不支持关键字自动标 T3 | 子集校验拒绝 | 支持率（总记录为分母） |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 53,138 | 53,018 | 12,247 | 40,771 | 120 | **23.05%** |

最常见的不支持关键字（出现次数，非规则数）：`endswith` 16,910、`bsize` 14,410、
`target` 8,607、`startswith` 8,424、`dotprefix` 5,385。拒绝原因：缺少预期的选项分号
108、无效的引号转义 7、无对应内容的修饰符 2、未闭合引号 1、无效内容位置 1、
缺少预期的带引号 PCRE 表达式 1。拒绝仅代表本解析器子集或限制，非 Suricata 有效性结论。
该数据集含被拒绝记录，报告命令按设计返回 1。

## 需求对照与进度

| 需求 | 本工具交付 |
| --- | --- |
| DP-IDS-01 / 实现方案 §3.10 | 按文件导入、语法诊断和不支持关键字报告；支持率可复算 |
| DP-IDS-05 / 实现方案 §4.2 | 输出建议 tier，并强制不支持的规则为 T3；不管理运行时规则 |

- 已完成：转换工具、离线统计和本地生成样本的门禁测试。
- 未完成（不在 T40 范围）：规则编译、产品规则管理、在线匹配和离线回扫接线。
- 下一步：本分片合入后，开始 [T41 mpm 封装与编译](../../docs/AI开发提示词.md#t41-mpm-封装与编译)。
