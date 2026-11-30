# T30 第 2 部分：自研特征库、RCU 热更新与自定义应用测试报告

## 实现与边界

- **自研特征库（`dp/app/app_sig.h` / `dp/app/app_sig.c`）**：
  - 应用 ID 命名空间与 nDPI 隔离：`0x8000..0xBFFF` 归属自研内置特征库，`0xC000..0xFFFE` 归属用户自定义应用，可无损写入 `uint16_t pkt_meta.app_proto_id` 与 `uint32_t dp_flow.cl2.app_id`。
  - 域名/SNI 特征库：热路径无分配解析 TLS ClientHello SNI、HTTP/1.x Host、DNS 标准查询 QNAME；统一 ASCII 小写与去尾点规范化，按“精确匹配优先于最长后缀匹配”在排序数组上执行二分/边界查找。
  - IPv4/IPv6 CIDR 特征库：按前缀长度降序排序的扁平不可变表实现最长前缀匹配（LPM），支持 L4 协议限定。
  - 自定义应用：支持 IPv4/IPv6 CIDR（源/目的/任意方向）、L4 协议、端口/端口范围、域名/SNI 与有界载荷字面量/十六进制（可选大小写不敏感、偏移与深度），多条件 AND 组合并按 `priority` 排序；单包载荷扫描上限 2,048 B、模式上限 128 B。
  - 全部表项与 JSON 输入均有硬上限（`4,096` 应用、`16,384` 域名、`16,384` IP 前缀、`2,048` 自定义规则、`16 MiB` JSON），任意格式或容量越界在冷路径构建期原子拒绝，不影响当前在线快照。
- **RCU 无中断热更新**：
  - `app_sig_manager` 依托冻结的 `dp_rcu_domain`（`dp/include/rcu.h`），通过 `atomic_store_explicit(memory_order_release)` 发布新不可变快照、推进纪元并将旧快照移交有界退役槽（`16` 槽）延迟回收。
  - `app_ndpi_stage` 在 `process_batch()` 入口每批获取一次读锁与快照指针、批末释放；匹配顺序为：1) 自定义应用 → 2) 域名/SNI → 3) nDPI 6.0 前 8 载荷包 → 4) nDPI 未识别或会话收尾时按槽内缓存五元组做 IP 前缀兜底。

## 双平台回归与性能汇总

| 平台 | `tools/ci_local.sh` 汇总 | `app_ndpi classify` | `app_ndpi complete` | `app_sig sni+rcu` | `app_sig custom+rcu` | `app_sig ip_lpm+rcu` |
|---|---|---:|---:|---:|---:|---:|
| x86_64（Intel Xeon, GCC 11.4.0） | **27 PASS / 5 SKIP / 0 FAIL** | 1915.92 ns/pkt | 4.60 ns/pkt | 98.79 ns/pkt | 80.57 ns/pkt | 21.78 ns/pkt |
| aarch64（鲲鹏 920 原生, openEuler GCC 12.3.1） | **26 PASS / 4 SKIP / 0 FAIL** | 3649.99 ns/pkt | 5.55 ns/pkt | 166.58 ns/pkt | 124.88 ns/pkt | 37.08 ns/pkt |

- **单测与 PCAP 回归**：
  - `app-sig-unit`（7 组 cmocka 用例）：覆盖精确/最长后缀域名、大小写与尾点规范化、IPv4/IPv6 LPM、TLS SNI/HTTP Host/DNS QNAME 提取、自定义应用多条件与优先级、非法 JSON 拒绝、多线程 RCU 并发读写热更新与 `app_ndpi_stage` 热切换集成。
  - `app-sig-pcap-rtc` / `app-sig-pcap-pipeline`：在合成样本 `tests/pcap/protocols/http-1x/t30-sig-custom.pcap` 上对比 `tests/pcap/expected/t30-sig-custom.app.jsonl`，验证 TLS SNI 自研应用、自定义端口载荷应用优先、IP 前缀兜底及 RTC/pipeline3 输出一致。
- **安全与模糊测试**：
  - ASan + UBSan 全量单测与 PCAP 回归在 x86 与鲲鹏原生均 0 FAIL。
  - 新增 `fuzz-app-sig`（覆盖 JSON 解析、TLS/HTTP/DNS 域名提取、IPv4/IPv6 与自定义规则匹配）纳入 `tools/ci_local.sh` 1,000 次 libFuzzer 冒烟，双平台均 0 崩溃、0 泄漏。

## 尚未覆盖的范围

- 内置特征库仅含验证级国内常见应用示例，商业 2,000+ 应用库与 ≥ 95% 真实流量准确率验证依赖特征库运营数据与标准测试集。
- 生产主链装配、管理面热更新下发通道及最终话单名称/分类/识别依据接线待接口评审后在对应模块实施，见 [T30 应用识别阶段接入申请](../interface-change/T30-应用识别阶段接入.md)。
