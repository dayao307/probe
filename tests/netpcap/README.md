# T70 数据面端到端集成

## 设计决策

使用 T13 样本清单而非目录截取来进行全量调度对比。对每个原样本，`probe-dp` 使用 DPDK `net_pcap` 回放，测试独立从 PCAP 计算包数、字节数和 CRC32C 摘要，并比对各模式的摘要及段数。显式请求某模式但 CPU 不足时失败，不以跳过算通过。

端口 `link` / `link_speed` 仅追加到管理命令 `stats` 的 `ports[]`，不改共享内存及冻结接口。查询在管理线程响应命令时执行，Worker 不访问链路状态；查询错误不冒充已断链，单位为 Mbps。软件虚拟口数值由 PMD 提供，不代表实际物理链路。

## 复现

```sh
tools/ci_local.sh
python3 tests/netpcap/run.py --binary build/native/dp/probe-dp \
    --manifest tests/pcap/MANIFEST.yaml --modes rtc,pipeline3
meson test -C build/native xdr-pcap-completeness output-clickhouse-docker --print-errorlogs
```

`xdr-pcap-completeness` 是独立的两模式解码→流表→输出→话单文件用例；`output-clickhouse-docker` 需要本地 Docker 和 ClickHouse 镜像，是独立的真实数据库目的地用例，不是 `probe-dp` 整体入库验收。

## 需求对照与已知限制

| 需求 | 当前检查与限制 |
| --- | --- |
| DP-REL-04 / UI-SYS-02 | 回放收包与零软件丢包，管理命令含链路字段；没有界面或物理光口验收。 |
| DP-META-01 / DP-IDS-02 | T13 回放只验证输入摘要；不据此宣称协议字段及攻击命中正确。 |
| DP-XDR-06 / DP-XDR-09 / DP-XDR-10 | 独立 xDR 用例验证最终会话数、连续序号、文件记录数及 `.ok` 的 SHA-256。尚未覆盖全样本生产链。 |

## 进度

- 已完成：T13 清单回放与调度对比入口；管理线程链路查询和回归断言。
- 未完成：生产阶段装配、统一话单交付、T13 全样本的协议/检测字段与 ClickHouse 跨模式比对。
- 下一步：评审 [T70 装配申请](../../docs/interface-change/T70-生产链路装配.md) 及关联申请，接通生产链并补齐全样本验收。验收完成后才开始 [T72](../../docs/AI开发提示词.md#t72-模糊测试与稳定性)。
