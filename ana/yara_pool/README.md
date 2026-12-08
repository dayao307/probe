# T44 YARA 扫描进程池

## 设计说明与设计决策

- 由非隔离消费线程调用 `yara_pool_create`，使用 `posix_spawn` 启动 1–16 个长驻 `probe-yara-scanner` 子进程。每个子进程绑定一个启动线程可用且不在 Linux `isolcpus` 列表中的 CPU，部署时应选定不承担数据面角色的核。Worker 不加载规则、不扫描、不提交 HTTP 请求。
- 每个子进程最多一个在途任务。父进程用有界 Unix `SOCK_SEQPACKET` 协议传递大小与 SHA256，保留任务元数据；1–1024 个待扫描槽预分配。子进程独立打开仓库目录，再以 SHA256 验证对象名，并检查普通文件、符号链接与大小。每次 `pump` 不等待子进程，扫描超时、异常退出和队列满有独立计数。失效进程退出后由装配方重建进程池；无可用进程时回退为未知结论。
- 规则由运维提供，接受不超过 4 MiB 的单一 YARA 源文件，不支持 `include`；启动时在子进程编译并在退出时释放，更新规则需重建进程池。扫描和 HTTP 超时分别设置为 1–60 秒。
- `sandbox_url` 为 NULL 时不送检。显式配置 `http://host[:port]/path[?query]` 时 POST 原始文件字节，`Content-Type: application/octet-stream`，`X-File-SHA256` 提供对象摘要。只接受 2xx 且最多 4096 字节的 JSON 响应，格式如 `{"verdict":"malicious"}`，可选值 `clean` / `suspicious` / `malicious` / `unknown`。不重定向、不重试；不支持 TLS、鉴权或第三方厂商专用协议，只应配置可信内网服务或本机协议代理。HTTP 超时或失败不覆盖已经得到的 YARA 命中。
- 每个文件至多一个检测告警：YARA 首条匹配优先；无 YARA 命中时，沙箱恶意结论也发出告警。文件话单在有界异步检测完成后输出一次：恶意或可疑结论优先；所有启用的检测均成功且无命中才记为干净。
- 使用已有依赖：YARA 4.5.2（BSD-3-Clause、动态链接）、Libevent 2.1.12（BSD-3-Clause）、yyjson 0.10.0（MIT）。未引入第三方依赖。

## 需求对照、限制与进度

- DP-FILE-03：仓库对象 YARA 扫描和命中告警；IOC 哈希生产接线未在本分片变更。
- DP-FILE-04：可选 HTTP 沙箱送检；响应进入文件话单判定和恶意告警。
- 附录 A.5：通过 `dp/file` 装配并输出文件话单；SMB 的来源关联仍需生产装配提供真实 ID，详见接口申请。
- 回归：cmocka 和本机 HTTP 模拟服务验证命中、异步判定、队列满和未完文件；合成 HTTP PCAP 验证真实来源话单关联及 YARA 命中；另提供沙箱响应 libFuzzer 入口。
- 下一步：评审生产接线申请；下一串行任务为 `docs/AI开发提示词.md` 的「T50 probe-ctl」第 1 个会话。
