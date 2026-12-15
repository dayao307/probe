# T71 第一轮：线速核验与三模式采集

只在确认 70 → 79 专用测试链路、双方无并发测试后运行。发端须已启动 TRex STL 服务，且 SSH 主机密钥和现有认证已配置；脚本不会启动服务、绑定网卡、分配大页或改系统配置。先在 79 只读检查 1 GiB 大页的 NUMA1 总数/空闲数、PCI NUMA 归属、绑定和链路；在 70 检查 TRex 服务端口索引、BDF、速率和配置。不要改管理口或 10G 口。

## 运行

先在 79 启动接收。每次只运行一个接收器，输出目录必须不存在，父目录须先建好。例如在两端工作目录先建 `results/`。

```sh
# 79：T02，单口；另一单口改用 bd:00.1，双口时去掉 --rx-bdf。
python3 tests/perf/run_testpmd.py results/t02-64b-p0 --rx-bdf bd:00.0 --seconds 45

# VM（或能访问 70 的控制端）：等 testpmd 打印 READY，再走对应单口。
bash tests/perf/run_trex.sh results/t02-64b-p0-tx 64B 10gbpsl1 30 --tx-bdf 7d:00.0

# 79：T71；随后换 pipeline2、pipeline3、结果目录重跑。
python3 tests/perf/run_probe.py rtc results/rtc-imix --rules /path/to/shared.rules --seconds 45

# 等 79 打印 READY，再在控制端执行（默认两口，每口单独应用指定速率）。
bash tests/perf/run_trex.sh results/rtc-imix-tx IMIX 25gbpsl1 30
```

上述速率是命令示例，不是实测。先低速确认端口映射和计数，再按固定步长提高负载、用稳定窗口核验 64B、128B、IMIX、1518B 的单/双口吞吐。T71 对照固定 TRex 条件、规则文件 SHA256、数据面构建、核总数和 NUMA、采样窗；每轮只变一个变量。

## 汇总

把同轮次的接收目录 `<n>/` 和对应的 `<n>-tx/tx.csv` 放在同一个目录下：

```sh
python3 tests/perf/analyze.py results/r1
```

生成 `results/r1/summary.csv` 和 `summary.md`。各口按自身本地时钟及连续包数增量大于零
的最长区间确定活跃期，首尾各裁 3 秒，只取完整采样间隔，不依赖两机时钟同步。
RX 合计为各口之和；TX L1 使用 TRex 的 L1 速率按间隔时长加权，缺失时留空。
全程收发包差值按两端各自首尾计数差比较，含链路中途丢失；另列全程
`imissed` 和 `TX − (RX + imissed)`。若 RX 最后一个间隔仍在收包，标记计数可能不完整。
Probe 核与总计采用各 RX 口稳态窗交集；逐核及按角色报告时长加权忙碌度均值和区间峰值；
另列逐核 `delta_packets` 区间分布、同角色各核稳态总包数分布（最小/中位/最大）。
没有对应 TX、稳态样本不足或计数器回退时不生成新汇总。

testpmd 显式启用 UDP RSS，转发起止各保存一次 `show port xstats all` 到 `xstats.csv`；
队列计数可用于核查是否实际分流。Probe 性能采集把可用 hns3 扩展计数保存在
`ports.csv` 和 `stats.jsonl`。汇总用 `mac_rx_send_app_good_pkt_num` 与 `ipackets`
的全程增量之差表示 NIC 到应用的包数差值，不与 `imissed` 相加；旧数据或不支持该计数的端口留空。

## 设计决策

- 64B/128B/1518B 指含 FCS 的帧长；IMIX 固定 64/594/1518 B，包数比例 7:4:1。流量为单向合成 IPv4/UDP，每种帧长的源 IP 在约 1.6 万个值上循环；双口源 IP 段不重叠。配置的目的 MAC 由 TRex 端口提供，不修改任何端口配置。BDF 由 TRex API 读回，不猜端口索引。支持 pps、L2 bps、L1 bps 或链路百分比；报告区分 L1 与驱动字节计数，勿直接混比。
- 硬件不支持 RX 打戳，单向旁路不返回报文，时延记为「不可测」。只有确认独立回环和对应的 TRex 收包路径才使用可选 `--latency-pps`；它会改变流量集，不能混入默认吞吐对照。时延结果留在 `trex.log`。
- 核有效处理占比以 `PROBE_PERF_BUSY=1` 开启：非空 burst 的处理/级间提交 TSC 增量除以采样间隔的 TSC 刻度。不计空轮询、取包/出队、独立定时任务和管理/输出线程；可能计入 burst 内等待、抢占和计时自身开销。默认关闭，未改变共享内存格式。采集开销需用同条件开关对照确认后再用于验收。
- 保留全部 CSV/日志；端口 RX 吞吐按包/字节差分，并列报告 `imissed/ierrors/rx_nombuf`、级间 `ring_full`、`processing_drops`，不把可能重叠的计数相加。不能用三层核的包计数求整机包数。

没新增仓库依赖。接收工具使用 Python 3.9+ 标准库及现有系统工具；发流使用现场已有的 TRex STL 和其 Scapy。
