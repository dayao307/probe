# probe-ana 行为分析

## 设计说明

本进程运行在探针的非隔离核，不参与逐包路径。接受按事件时间封口的窗口，在标准输出逐行发出检测结果，使用 `log/slog` 在标准错误记录输入、配置及容量问题。启用身份接线时另向 ClickHouse 和本地 Unix socket 发送映射；标准输入、输出由调用方管理生命周期和背压。

| 需求编号 | 检测及阈值 |
|---|---|
| DP-ANO-01 | 按源 IP 合并 T27 的目的 IP、目的协议和端口 HLL。分别用 `host_scan`（默认 64）、`port_scan`（默认 32）判定；`scan_min_failures`（默认 0）可附加失败次数门槛。 |
| DP-ANO-02 | 合并 SYN CMS 后按候选目的 IP 点查；UDP 和 ICMP 用分类后的轻量事件，单位包/秒。`syn_pps`、`udp_pps`、`icmp_pps` 默认分别为 10000、50000、10000。DNS、NTP、Memcached 反射按受害端和服务合并请求/响应字节，同时满足 `reflection_bytes_per_second`（默认 1000000，响应字节/秒）与 `reflection_ratio`（默认 5）才判定。 |
| DP-ANO-03 | 按源 IP、目的 IP、认证服务，计算最近 `auth_window_s` 秒（默认 60）的失败次数，达到 `auth_failures`（默认 8）时告警。支持 SSH、RDP、FTP、Telnet、SMB、数据库（`db`）、HTTP、LDAP、Kerberos、NTLM、RADIUS 的本地失败事件。 |
| DP-ANO-04 | DGA 同时检查注册域首标签的长度（`dga_min_label=12`）、Shannon 熵（`dga_min_entropy=3.2`，bit/字符）及罕见二元组比例（`dga_min_rare_bigram_ratio=0.7`）。DNS 隧道检测任一子域标签长度 ≥ `dns_tunnel_min_label=30` 且熵 ≥ `dns_tunnel_min_entropy=3.5`，或窗口 TXT 查询速率 ≥ `dns_tunnel_txt_per_second=10`。 |
| DP-ANO-05 | 按源/目的 IP 检查周期性外联。使用最近 `heartbeat_intervals=5` 个间隔，合法间隔为 `heartbeat_min_interval_s=2` 至 `heartbeat_max_interval_s=300` 秒；间隔总体标准差 / 均值 ≤ `heartbeat_max_cv=0.1` 时告警，连续命中只报一次。 |
| DP-ANO-07 | 按链路/资产的分钟字节数与上一分钟、上一周同星期同小时的分钟均值分别比较。增减须同时达到 `history_ratio=3` 倍及 `history_min_change_bytes=1048576` 字节；周基线须有 `history_min_hour_samples=10` 个完整分钟。 |

## 设计决策

- 每行是一个本模块封口窗口，`duration_s` 为 1–60 秒，`start_unix_s` 与全部 T27 摘要一致；使用数据面实际摘要周期，有秒级摘要时可每秒分析。窗口按开始时间排序、不得重叠，可跳过无数据区间。由适配方封口前把同一监测域、同一窗口各 NUMA 实例的互不重复摘要放入 `sketches`，保留不同监测域的隔离；不合并重叠采集或重放消息。HLL 取逐寄存器最大值并重新估算基数；SYN CMS 先按行按列饱和求和，再查询各行最小值。输入片段的哈希算法和种子须相同。
- `syn_targets` 是封口前收集的目的 IP 候选列表；SYN CMS 只回答点查询，不能从行数据反推出地址。 `traffic` 元素用 `kind`、`dst_ip` 表示分类及受影响目的 IP。UDP/ICMP 使用 `packets`；反射使用 `request_bytes`（从受害端地址发往该服务）及 `response_bytes`（该服务返回受害端地址）。可分别提交任一方向，用相同计量层的字节数；缺少请求而只有响应时不虚构比率。
- 洪泛/反射使用绝对下限和按目的 IP、类型的 EWMA 动态基线。暖机时只比较绝对下限；暖机后还须达到学习速率乘以 `baseline_multiplier`。默认 `baseline_warmup_windows=3`、`baseline_alpha=0.2`、`baseline_multiplier=3`、`baseline_retention_s=600`。暖机后命中告警不更新学习值；反射类无响应字节的窗口不更新基线或计入暖机，过期状态会清理。达到 `max_baseline_keys`（默认 8192）后新键仅使用绝对阈值，记录降级计数。
- `auth_failures` 只接收最终、去重的认证失败，一次事务一条，字段为 `ts_unix_ns`、`src_ip`、`dst_ip`、`service`。窗口内按事件时间升序；检测区间为 `(事件时间 - auth_window_s, 事件时间]`，只在从低于阈值跨到达到阈值时告警。不同账号的失败合计，不记录账号，成功事务不会重置窗口。状态按批次清理过期键；达到 `max_auth_keys`（默认 8192）时忽略未跟踪键并记录降级计数，认证状态最多存储 100 万个时间戳（配置上限）。
- 行长最大 64 MiB，每窗口最多 8 个摘要，其余每种输入列表最多 65536 项。字段或窗口无效时退出并报告行号，不改变失败窗口的检测状态。输出是本地结果，并非 T12 告警话单。
- `dns_queries` 接收去重查询：`src_ip`、`name`、`registrable_domain`、数字 `qtype`（TXT=16）；注册域由生产适配方依据公共后缀表计算，本模块不猜测多级后缀。使用小写 ASCII DNS 名（IDN 需转 A-label）。二元组来自内置常见英文网络标签词表；检测结果按源地址和注册域在窗口内聚合，`count` 为查询数，隧道 `rate` 为 TXT 查询数/秒。
- `outbound_sessions` 接收一次外联建连一条：`ts_unix_ns`、`src_ip`、`dst_ip`，按时间升序。相同端点对的同纳秒事件只计一次，越界间隔重置序列，超时回收；`heartbeat_max_keys=8192` 限制端点对数量，新键超限时记录降级计数。输出 `interval_cv`（含零值）和检测触发时间，周期性不是恶意外联的定论。
- `traffic_minutes` 接收 `start_unix_s`（UTC 分钟起点）、`scope`（`link` 或 `asset`）、`key`、`bytes`。完整分钟由包含该分钟最后一秒的封口窗口携带，同一作用域和键只能有一条。缺失不视为零流量；需明确发送零计数以检测流量归零。周比较使用前一周同小时的样本均值，不用同一小时当前数据；相邻分钟比较不跨缺失。单进程保留有限历史（`history_max_keys=1024`），冷启动需重新积累。

### IP→账号

- `identity_events` 是可信上游按事件时间升序发送的本地投影，不是 T12 话单。认证成功的 `source` 为 `auth`，需提供 `account` 和至少一个已验证的 `ip` 或 `client_mac`；`radius` 需要分配给终端的 IP（如 Framed-IP-Address，而非 NAS 源地址），也可带已验证的终端 MAC。DHCP 仅接收有分配地址的 ACK（`source=dhcp`、`ip`、`client_mac` 和 `lease_s`），不把主机名当账号。三类都要求 `ts_unix_ns`。只接受最终、去重、未截断且方向核实的身份；多个地址域应分别运行；接入方需要保护账号数据。
- DHCP 按客户端 MAC 连接最近的有效认证；仅有 MAC 的认证使用该 MAC 最近且有效的租约。认证过期默认 8 小时（`-ip-user-ttl-s`），有租约还受其租期约束；DHCP 换主时撤销旧账号或替换为新主的有效账号。仅 IP 的认证不能证明新租约的归属。默认分别最多跟踪 200 万个 IP 和 MAC（`-ip-user-max-keys`）。时间字段为 UTC 纳秒，IPv4 映射地址归一化。有效期由消费端检查；不为自然过期生成重复撤销记录。
- 先在 ClickHouse 的指定数据库应用 [ip_user.sql](ip_user.sql)，再同时传入 `-clickhouse-url 'https://clickhouse.example:8443/?database=probe'`、`-ip-user-socket /run/probe/ip-user.sock`。远端建议 HTTPS，认证从 `PROBE_CLICKHOUSE_USER`、`PROBE_CLICKHOUSE_PASSWORD` 读取。无双端配置时拒绝非空身份事件，检测功能仍可独立运行。
- 独立于输入的 10 秒定时器触发刷新，正常读至 EOF 时刷新尾批。ClickHouse 保留每个 IP、事件时间的最终变更，数据面只接收各 IP 最新的已落库变更。每个请求使用 5 秒超时。定时刷新失败时保留进程内队列，后续重试；队列最多 65536 条，达到上限时显式停止输入而不是静默丢弃。进程退出后未确认队列不保留；消费者需按 IP、时间幂等处理重放与撤销。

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
- 反射判定是按窗口的测量推断，不保证逐事务配对；纯单向监测无法计算放大比。DNS 的词表启发式可能误判高熵的合法标签，不检测 Fast-Flux；C2 检测仅包含周期性外联，不分析 ICMP/HTTP 隧道或非常用端口。
- 数据面的生产接收端和 T12 生产投影仍待接口评审。Unix socket 是有应答的本地过渡适配，不等于已下发到 RCU；映射不支持注销、历史持久队列、全量恢复或多个独立地址域汇合。见 [T51 近线输入与账号增量](../docs/interface-change/T51-近线输入与账号增量.md)。

## 第三方依赖

无新增第三方依赖；只使用 Go 1.22 标准库（BSD-3-Clause）。

## 进度记录

- 已完成：第 1 部分近线检测（#59）；第 2 部分的 DGA、DNS 隧道、C2 心跳、历史流量基线及构造样本回归；IP→账号聚合、10 s 定时增量发布客户端和 ClickHouse `ip_user` 落库。
- 未完成：冻结接口评审、真实生产者和数据面 RCU 接收端、告警接线。
- 下一步：本分片合入后按 [T52 probe-offline「提示词（第 1 个会话）」](../docs/AI开发提示词.md#t52-probe-offline) 开工。
