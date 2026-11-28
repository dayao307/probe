# T30 第 1 部分：nDPI 测试与调优报告

## 实现与内存边界

- nDPI 6.0 以共享库链接，使用商用 LGPL 模式。每个识别实例独占 nDPI 模块及预分配的 NUMA 本地状态；合格的载荷包最多提交八次。分类确定后立即释放，未确定则在第八包或会话收尾时执行 `giveup` 后释放。结果写入 flow 的 `cl2.app_id`，并更新当前包的 `app_proto_id`。
- 每个实例最多 8,192 个识别槽；辅助池块大小为 256 B、1 KiB、4 KiB、16 KiB、128 KiB，各预留 `4N`、`2N`、`N`、`ceil(N/8)`、`ceil(N/64)` 块（`N` 为槽数）。上限配置约需 88 MiB 辅助池，另计槽、模块、scratch 和对齐开销。耗尽时将会话降级为未知并计数，不回退到系统分配器。

## 回归和性能

- x86 全量 `tools/ci_local.sh`：**26 通过、5 跳过、0 失败**（含 ASan/UBSan 及 1,000 次 libFuzzer 冒烟）。跳过项为未安装的 Protobuf/ClickHouse 校验工具、ARM 原生运行、尚未实现的 T71 总体基准与 Suricata 夜间对照；T30 微基准已运行。
- x86 定向 Meson 测试：`app-ndpi-unit`、`app-ndpi-pcap-rtc`、`app-ndpi-pcap-pipeline` 共 **3 通过、0 失败**。RTC 和 pipeline3 分别对比同一份 JSONL；样本为合成 TCP/8443 明文 HTTP，而非端口默认识别。
- x86 定向 gcov 行覆盖率：`app_ndpi.c` **94.05%（168 行）**，`ndpi_pool.c` **89.77%（88 行）**。
- x86（Intel Xeon）本地门禁运行 `build/native/dp/app/app-ndpi-pcap bench tests/pcap/protocols/http-1x/t30-port-8443.pcap`：识别路径 **2021.09 ns/包**（提交 200,000 包），已完成会话 **3.04 ns/包**。重复的是同一组合成样本；不含收包、会话表或生产流水线成本，不能外推 100G 容量。此前没有 T30 基线，这些数字用于后续同机对照。
- x86 模糊测试修复：首次门禁的 LSan 在退出时报告模糊测试进程未销毁 nDPI 模块。为 harness 注册退出清理，归还模块和 EAL；修复后启用泄漏检查的 1,000 次复验无报错。使用 `-max_total_time=600 -max_len=4096 -timeout=5` 运行 T30 harness，601 秒执行 172,644,332 次，退出码 0，无崩溃或 sanitizer 报错。
- aarch64：GCC 11 以 C11 严格告警选项完成 Meson 交叉构建，使用按 Kunpeng 920 配置的 DPDK 24.11.3（交叉环境未安装可选的 `libhs` 后端）。使用 qemu-user 运行 `app-ndpi-unit`，Meson **1 通过、0 失败**（其中 cmocka 3 项通过）；ARM PCAP runner 在 RTC 和 pipeline3 模式下的输出均匹配预期 JSONL。

## 尚未覆盖的范围

- 商用 LGPL 模式不启用部分双许可证解析器；未验证 ≥ 2,000 种应用和 ≥ 95% 准确率。
- 本环境未连接鲲鹏设备，未执行鲲鹏原生 `tools/ci_local.sh`、网卡测试和微基准；qemu-user 不是原生全量门禁的替代品。
- 生产主链尚未调用 app 阶段或结束回调；最终话单集成不在本次回归范围，详见 [T30 接口变更申请](../interface-change/T30-应用识别阶段接入.md)。
- 自研特征库、RCU 热更新和自定义应用归 T30 第 2 部分。
