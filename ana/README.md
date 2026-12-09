# probe-ana 行为分析

## 设计说明

本进程运行在探针的非隔离核，不参与逐包路径。T51 第 1 部分接受按事件时间封口的窗口，在标准输出逐行发出检测结果，使用 `log/slog` 在标准错误记录输入、配置及容量问题。不访问外部服务或数据库；标准输入、输出由调用方管理生命周期和背压。

| 需求编号 | 检测及阈值 |
|---|---|
| DP-ANO-01 | 按源 IP 合并 T27 的目的 IP、目的协议和端口 HLL。分别用 `host_scan`（默认 64）、`port_scan`（默认 32）判定；`scan_min_failures`（默认 0）可附加失败次数门槛。 |
| DP-ANO-02 | 合并 SYN CMS 后按候选目的 IP 点查；UDP 和 ICMP 用分类后的轻量事件，单位包/秒。`syn_pps`、`udp_pps`、`icmp_pps` 默认分别为 10000、50000、10000。DNS、NTP、Memcached 反射按受害端和服务合并请求/响应字节，同时满足 `reflection_bytes_per_second`（默认 1000000，响应字节/秒）与 `reflection_ratio`（默认 5）才判定。 |
| DP-ANO-03 | 按源 IP、目的 IP、认证服务，计算最近 `auth_window_s` 秒（默认 60）的失败次数，达到 `auth_failures`（默认 8）时告警。支持 SSH、RDP、FTP、Telnet、SMB、数据库（`db`）、HTTP、LDAP、Kerberos、NTLM、RADIUS 的本地失败事件。 |

## 设计决策

- 每行是一个本模块封口窗口，`duration_s` 为 1–60 秒，`start_unix_s` 与全部 T27 摘要一致；使用数据面实际摘要周期，有秒级摘要时可每秒分析。窗口按开始时间排序、不得重叠，可跳过无数据区间。由适配方封口前把同一监测域、同一窗口各 NUMA 实例的互不重复摘要放入 `sketches`，保留不同监测域的隔离；不合并重叠采集或重放消息。HLL 取逐寄存器最大值并重新估算基数；SYN CMS 先按行按列饱和求和，再查询各行最小值。输入片段的哈希算法和种子须相同。
- `syn_targets` 是封口前收集的目的 IP 候选列表；SYN CMS 只回答点查询，不能从行数据反推出地址。 `traffic` 元素用 `kind`、`dst_ip` 表示分类及受影响目的 IP。UDP/ICMP 使用 `packets`；反射使用 `request_bytes`（从受害端地址发往该服务）及 `response_bytes`（该服务返回受害端地址）。可分别提交任一方向，用相同计量层的字节数；缺少请求而只有响应时不虚构比率。
- 洪泛/反射使用绝对下限和按目的 IP、类型的 EWMA 动态基线。暖机时只比较绝对下限；暖机后还须达到学习速率乘以 `baseline_multiplier`。默认 `baseline_warmup_windows=3`、`baseline_alpha=0.2`、`baseline_multiplier=3`、`baseline_retention_s=600`。暖机后命中告警不更新学习值；反射类无响应字节的窗口不更新基线或计入暖机，过期状态会清理。达到 `max_baseline_keys`（默认 8192）后新键仅使用绝对阈值，记录降级计数。
- `auth_failures` 只接收最终、去重的认证失败，一次事务一条，字段为 `ts_unix_ns`、`src_ip`、`dst_ip`、`service`。窗口内按事件时间升序；检测区间为 `(事件时间 - auth_window_s, 事件时间]`，只在从低于阈值跨到达到阈值时告警。不同账号的失败合计，不记录账号，成功事务不会重置窗口。状态按批次清理过期键；达到 `max_auth_keys`（默认 8192）时忽略未跟踪键并记录降级计数，认证状态最多存储 100 万个时间戳（配置上限）。
- 行长最大 64 MiB，每窗口最多 8 个摘要，其余每种输入列表最多 65536 项。字段或窗口无效时退出并报告行号，不改变失败窗口的检测状态。输出是本地结果，并非 T12 告警话单。

### 运行与验证

在 `ana/` 下运行（Go 1.22）：

```sh
printf '%s\n' '{"start_unix_s":1700000000,"duration_s":1,"traffic":[{"kind":"udp_flood","dst_ip":"192.0.2.10","packets":50000}]}' |
  go run ./cmd/probe-ana
go test -cover ./...
go build ./...
golangci-lint run --config ../.golangci.yml ./...
```

用 `-config <路径>` 传入 JSON 对象，仅覆盖指定配置项。输出 `kind` 是检测名称；`count` 为基数、包数、响应字节数或失败次数，`rate` 单位依检测类型取包/秒或响应字节/秒，`ratio` 为响应/请求字节比，`partial` 标记扫描摘要可能截断，`ts_unix_ns` 是爆破达到阈值的事件时间。仓库 `tools/ci_local.sh` 的 Go 门禁目前仅进入 `ctl/`，请在双平台另运行以上三个 `ana/` 门禁命令。

## 已知限制

- T27 HLL 不包含扫描协议/标志分组，不能区分 TCP SYN、FIN、NULL、XMAS 和 UDP 扫描；数据面源淘汰或小于 `min_spread` 未出现在摘要时，可能漏过跨实例才达到阈值的源。CMS 碰撞会高估 SYN 计数，候选未提供时可能漏报。
- 轻量分类计数、认证失败和告警尚未接到真实生产者/消费者；不将 HTTP 错误状态、SSH 加密后的连接终止等当作认证失败。冻结接口不足及建议见 [T51 行为事件与告警接线](../docs/interface-change/T51-行为事件与告警接线.md)。T12 已在 `ctl/internal/xdr` 生成 Go 话单，但该内部包不能被 `ana/` 模块导入。本模块不手写任何 T12 话单，只有本地适配结构；生产适配应复用 T12 生成定义。
- 反射判定是按窗口的测量推断，不保证逐事务配对；纯单向监测无法计算放大比。当前洪泛动态基线不是第 2 部分的历史流量基线。

## 第三方依赖

无新增第三方依赖；只使用 Go 1.22 标准库（BSD-3-Clause）。

## 进度记录

- 已完成：第 1 部分，扫描、SYN/UDP/ICMP Flood、DNS/NTP/Memcached 反射放大、暴力破解及构造样本回归。
- 未完成：生产接线；第 2 部分的 DGA、DNS 隧道、C2 心跳、历史流量基线、IP→账号映射（10 s 增量发布、ClickHouse `ip_user`）。
- 下一步：本分片合入后按 [T51「续接提示词（第 2 个会话）」](../docs/AI开发提示词.md#t51-probe-ana-行为分析) 开工。
