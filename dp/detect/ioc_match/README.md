# T43 数据面 IOC 匹配

## 设计决策

- 管理路径按 NUMA 一次性预分配表及键区，`ioc_add()` 构建后调用 `ioc_seal()`。同一类型同一规范键覆盖旧 ID，ID 取值为 1 至 16,777,215。封存的表不再写入，读者可并行匹配；调用方在启动 Worker 前绑定表，所有读者退出后才销毁。本分片没有在线替换。
- IPv4/IPv6 分别使用 `rte_lpm`/`rte_lpm6`，输入网络序，按最长前缀命中。单独保存 DPDK 不接受的 `/0` 默认值。IPv6 LPM 的 21 位下一跳为紧凑索引，通过预分配映射返回完整的 IOC ID。
- 域名按 ASCII 小写和可选单个末尾根点归一化，存储反转标签（例如 `example.test` 存为 `test.example`）。先查精确规则，再在分隔符处从最长到最短查后缀。显式后缀规则也匹配域名本身，不匹配无标签边界的字串。域名入口仅接受 DNS 主机名（含 ASCII Punycode），不支持 Unicode、裸通配符或 HTTP 端口后缀。
- URL 输入为原始绝对 HTTP(S) URL（HTTP origin-form 由上游补协议和 authority）。协议和主机转小写，省略默认端口，去掉片段，路径和查询复用 T31 的 `http_uri_normalize()`；不对路径统一大小写或重排查询参数。当前仅支持 DNS 主机名和 IPv4 形式的 authority，不支持用户信息和 IPv6 字面量。
- 文件 MD5/SHA1/SHA256、JA3、证书 SHA1/SHA256 使用定长无分隔十六进制，解析成二进制后按类型区分。文本表使用 XXH64 及线性探测，即使哈希相同也比较完整的类型和规范键。XXH64 按[公开规格](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md)实现，未引入第三方依赖。
- 文本槽按规则上限的两倍向上取整到二次幂，每槽 16 字节。键区独立限额，每键占规范键长加 3 字节。每次最多探测 64 槽；规则数、字节区、探测或 LPM 扩展表耗尽时保留已载入项，插入返回 `-ENOSPC` 并计数，调用方可以舍弃不完整的构建。IPv6 最多 2,097,151 条前缀；IPv4 大量同掩码规则的构建时间仍须实测。
- `ioc_stage` 使用 T11 `dp_stage`。每个 Worker 有独立回调和计数器；输入回调从当前报文的 `pkt_meta`/会话读取当前事件，以新建标志触发两个 IP 端点的匹配，最多提供 8 个文本候选。超出的候选计入 `dropped_keys`，不合法的候选计入 `invalid_keys`。命中回调同步消费 ID 和位置。阶段不修改会话、不阻塞，不执行分配、锁、系统调用或日志，默认所有报文继续流转。

## 需求对照与进度

| 需求 | 状态 |
|---|---|
| DP-IOC-01 | 第 1 部分完成匹配结构、T11 阶段及本地适配点。当前主程序没有通用检测输入调度，生产接线待[接口评审](../../../docs/interface-change/T43-IOC数据面接线.md)。JA4 不在本分片范围。 |
| DP-IOC-02 | 固定容量及降级计数已完成，整表 RCU 发布、1000 万条加载时间与内存报告留至第 2 部分；微基准不代表线速。 |
| DP-IOC-03 | 控制面导入留至第 2 部分；TAXII 自动同步未实现。 |
| DP-IOC-04 | 命中回调提供匹配 ID 和位置；情报元数据及告警输出待接线。 |

## 验证

- `meson test -C build/native --print-errorlogs ioc-unit ioc-pcap-rtc ioc-pcap-pipeline`：覆盖 LPM、文本规范化及类型隔离、容量限制和阶段路由。合成 PCAP 使用局部新建会话标志，比较 IP 命中的 JSON；未模拟真实协议字段提取。
- `meson test -C build/native --benchmark ioc`：固定 PCAP，解码在计时外；阶段内包含 IP、新建标志、域名后缀和 URL 查询，后两项由测试适配器注入。
- `python3 dp/detect/ioc_match/ioc_fixture.py --fuzz-corpus build/ioc-corpus`；启用 `-Dfuzzing=true` 后运行 `build/fuzz/dp/detect/ioc_match/fuzz-ioc -max_total_time=600 build/ioc-corpus`。模糊测试覆盖外部文本的规范化和散列，不需要初始化 EAL。
