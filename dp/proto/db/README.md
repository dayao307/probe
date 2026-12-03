# T38：数据库协议公共层

## 设计决策

- `db_registry` 以冻结的 T11 `proto_parser` 实现 `parse/reset`，在模块内补齐探测、会话初始化、缺口、关闭和检测缓冲区描述。客户端方向为 0。应用识别先选出候选协议；不要用 TLS 报文头单独识别数据库协议。当前以 PCAP 回放的 `dp_stage` 适配器验证 RTC 和三级 pipeline，生产接线见 [接口变更申请](../../../docs/interface-change/T38-数据库解析器接线.md)。
- 会话从 Worker 预分配的 DPDK 池获得（默认 64 个会话，可配），双向各保留有界的帧前缀，超过捕获上限的载荷流式跳过。会话元数据、事务和计数由单个解析 Worker 写入；检测和话单回调同步借用视图。逐包不分配堆内存、不锁定、不打印日志。
- 请求与应答按各协议可观察的事务边界配对，SQL 批次按一个线协议请求记一条，不拆分分号。事务序号单调递增；4 个槽满时输出最老事务为 `incomplete`，保留应答债务并给 `txn_full` 计数，避免把旧应答误配给新请求。缺口停止解析并输出 `gap`，关闭以 `incomplete` 或 `timeout` 冲刷已识别且未结束的请求。请求帧尚未收齐时不创建事务。`resp_time_ms` 从完整请求解析完成到响应完成计算。
- SQL 默认和最大 4096 B；用户名、库名默认和最大 256 B；错误消息默认和最大 1024 B。上限可向下配置，UTF-8 截断不切开可见编码单元；其他编码中无效的 UTF-8 字节用 `?` 代替。TDS 将 UTF-16LE 转为 UTF-8。Redis 认证口令、MongoDB 凭据字段与 SASL 载荷、Oracle 认证键值不进入 SQL 和检测视图。适配器用 `db.user`、`db.name`、`db.sql` 对应的私有 ID 输出检测视图，不输出口令、认证响应和查询结果内容。
- 加密协商可识别时，先以 `incomplete` 输出尚未应答的明文请求，再生成一条 `db_encrypted=true` 的握手记录，然后不再解析业务数据。明文登录只提供后续话单的连接元数据，不额外制造语句记录。SQL 原文可包含应用传入的敏感字面量，部署时按 T12 的敏感字段策略控制输出。
- 话单字段由 T12 `DP_XDR_DB_FIELD_*` 定义；本模块不更改公共接口或 schema。没有新增第三方依赖。

## 验证

样本均由本项目的 Python 标准库脚本合成，来源与哈希见 `tests/pcap/MANIFEST.yaml`。普通五元组基线为 `*.pcap.jsonl`；协议字段基线为 `*.db.jsonl`，同一 PCAP 分别走 RTC 和 pipeline3，逐字段对比（不是对真实业务流量的准确率估计）。

```sh
python3 tests/pcap/gen/generate_db.py
meson test -C build/native db-unit db-pcap-regression --print-errorlogs
build/native/dp/proto/db/bench-db
CC=clang meson setup build/fuzz -Dfuzzing=true
meson compile -C build/fuzz
python3 tests/pcap/gen/generate_db.py --fuzz-corpus build/fuzz/db-corpus
for proto in mysql pgsql tds tns redis mongodb; do
    ASAN_OPTIONS=halt_on_error=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
      "build/fuzz/dp/proto/db/fuzz-$proto" -max_total_time=3600 -print_final_stats=1 "build/fuzz/db-corpus/$proto"
done
```

13 个 PCAP 的 36 条话单在两种调度中各自为 473/473 字段一致；其中第 2 部分 TNS、Redis、MongoDB 共 7 个 PCAP、24 条话单、318 个字段。cmocka 和 PCAP 回归合计命中六个协议与公共解析器代码 1771/1968 行（gcov，89.99%）。

评审修复提交 `ff33943` 的 MySQL、PostgreSQL 和 TDS 目标、提交 `b8ad0a3` 的 TNS、Redis 和 MongoDB 目标各运行 3601 秒，均正常退出，无崩溃及 ASan/UBSan 报错；执行次数见各协议 README。

x86_64 基准（Clang 14，`-O2`，提交 `b8ad0a3`）：46720 B/会话；同一连接循环解析固定请求及应答（200000 次，不计 TCP 重组、序列化或回调），MySQL 41.47、PostgreSQL 38.47、TDS 45.99、TNS 217.58、Redis 70.71、MongoDB 174.42 ns/包。

## 需求对照

| 需求 | 落点 |
|---|---|
| DP-META-01 / DP-META-03 / DP-META-04 | 双向分帧、可限长语句与身份元数据、UTF-16LE 转码 |
| DP-XDR-01 / DP-XDR-02 / DP-XDR-03 / DP-XDR-05 | DB TLV、每请求的事务序号、完成/缺口/超时/关闭冲刷 |
| DP-XDR-08 / DP-XDR-14 | 复用 schema 敏感字段标注；Worker 缺口、容量、丢弃计数 |
| T11 | 注册和检测缓冲区局部适配；仅 parser 阶段写 flow CL2 |

第 2 部分新增 [Oracle TNS](../tns/README.md)、[Redis](../redis/README.md)、[MongoDB](../mongodb/README.md)，复用本层会话池、事务和话单编码。
