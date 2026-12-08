# 探针控制面

`ctl/` 使用 Go 1.22。本文介绍 T50 第 1、2 部分的 `probe-ctl`；源码编译复用 [rulecomp](rulecomp/)，情报快照由[情报导入工具](ioc/)生成，[话单上传工具](xdrup/)独立运行。

## 配置管理

```sh
cd ctl
go build -o /path/to/probe-ctl ./cmd/probe-ctl
# 由部署环境注入 PROBE_CTL_PG_DSN（postgres:// 或 postgresql:// URI）。
probe-ctl init
probe-ctl -socket /run/probe/probe-dp-0.sock save runtime.conf
# 从 save 的 JSON 日志读取 version，例如 1。
probe-ctl -socket /run/probe/probe-dp-0.sock apply 1
probe-ctl -socket /run/probe/probe-dp-0.sock show
# 当有两个已生效版本时，可切回上一版本。
probe-ctl -socket /run/probe/probe-dp-0.sock rollback
```

`runtime.conf` 为完整运行期快照，以下为示例（注释及空行可选）：

```ini
runtime.flow_timeout_s=300
runtime.max_parse_bytes=65536
runtime.max_event_tlvs=64
runtime.flags=0
```

## 设计决策

- 每个规范化的套接字绝对路径标识一个数据面实例；同一数据面不得经路径别名或不同数据库管理。部署时先执行一次 `init`；运行角色需要表读写及版本分配权限，数据库 TLS 由 URI 配置。
- PostgreSQL 存储不可变的原始配置快照，生成数据库版本号。每实例记录当前和上一份已确认版本，以及数据面回复的独立版本号。下发、回滚和重下发在同实例的 PostgreSQL 事务锁下执行，收到成功响应后才提交指针；拒绝不会改变生效记录。同一版本重复下发不改变上一版本。回滚时重新下发上一份完整快照，数据面版本仍递增，而不是倒退。`show` 展示数据库最后确认的状态，不直接查询当前数据面。
- T12 只定义、生成 xDR 数据字典，不包含配置控制消息。本分片复用已经合入的 T20 v2 Unix Socket 协议（`config load <N>\n` + N 字节），不复制生成的 xDR 类型。T20 的加载语义是增量变更，因此配置必须包含全部四个热更新键以保证可回滚；键值合法性由 T20 验证。T20 报告 `ok_pending` 时已经原子发布，仍在等待旧对象回收，视为成功。
- 内联配置最多 64 KiB；大对象上限 8 MiB。大对象路径不向现有 T20 发送未定义的命令。仅在显式指定 `-shm-dir` 的联调模式下，才启用[待评审适配器](../docs/interface-change/T50-配置共享内存下发.md)：内容写入私有 tmpfs 文件，通过 Unix Socket 发送长度、SHA-256 和路径，收到响应或中止后删除该文件。该模式由协议级 mock 验证，目录须为同一服务用户拥有的 0700 私有目录，双方需要共享挂载视图。
- 命令默认 10 秒超时（`-timeout` 可调整），包括事务锁、SQL 和 Socket I/O；PostgreSQL 建连额外限制为 3 秒。命令结果与错误通过 `log/slog` 输出，不记录配置正文或连接 URI。

## 已知限制

- PostgreSQL 与数据面无法跨进程原子提交：丢失应答或数据库提交失败时，数据面可能已经更新。应先查询 `show`，若应恢复最后确认的版本，执行 `reconcile`；若是首次下发且无已确认版本，重新 `apply` 预期版本。数据面重启或从其他工具写入后也可显式执行 `reconcile`。本分片不做自动重试、后台对账或跨 NUMA 原子发布。
- 大对象生产接收尚待接口评审；进程被强制终止时可能留下暂存文件，服务停止后可清理私有目录中的遗留文件。
- 本分片命令提供本地运维入口，不提供守护进程、配置审计保留策略、Web API 或配置历史清理；保存记录不代表已下发。

## 规则编译与签名升级

升级命令独立于 PostgreSQL。支持四种组件：`rules`（Suricata 规则源码）、`feature`（T33 应用特征 JSON）、`intel`（T43 PIOC v1 快照）和 `program`（单个目标架构的数据面可执行文件；不展开归档）。清单、签名及载荷可分别来自本地文件或 HTTPS；拒绝跳转。部署方在探针外用 Ed25519 对清单的**原始字节**签名，设备预置原始 32 字节公钥，签名文件为原始 64 字节。格式如下（真实 `size` 和 `sha256` 分别为载荷字节数和 64 位十六进制字符摘要）：

```json
{"schema":1,"kind":"rules","version":"2026.12.08","arch":"any","size":123,"sha256":"<hex>"}
```

程序类 `arch` 为设备 Go 架构（`amd64` 或 `arm64`），数据类为 `any`。情报载荷上限 1 GiB（与数据面 IOC 加载器一致），特征和程序上限 256 MiB，规则源上限 32 MiB。规则升级在本机子进程调度 `rulecomp.Compile`，编译块模式 MPM 镜像；源文件包含解析失败、不支持或没有 fast pattern 的规则时拒绝激活，不静默丢规则。编译超时会终止子进程，镜像随设备 libhs 和架构生成，不能跨架构分发。

```sh
# 仅对明确部署的联调适配器发送库切换请求；不指向 T20 v2 套接字。
probe-ctl -upgrade-root /var/lib/probe/upgrades -upgrade-key /etc/probe/updates.pub \
  -library-socket /run/probe/library-test.sock upgrade rules manifest.json manifest.sig local.rules
probe-ctl -upgrade-root /var/lib/probe/upgrades -library-socket /run/probe/library-test.sock upgrade-rollback rules
probe-ctl -upgrade-root /var/lib/probe/upgrades upgrade-show rules
# 程序升级示例：三个输入也可替换为独立的 HTTPS URL。
probe-ctl -upgrade-root /var/lib/probe/upgrades -upgrade-key /etc/probe/updates.pub \
  -program-hook /etc/probe/activate-probe-dp upgrade program dp.json dp.sig probe-dp.next
```

- 升级根目录的父目录必须存在并由可信部署方控制；根目录由当前服务用户独占（0700）。每个组件用独立进程间文件锁和 A/B 目录，保留不可变修订，通过原子切换 `<组件>/current/artifact` 选择候选版本。切换前持久化 pending 记录，激活确认后才推进当前和上一确认版本。`upgrade-show` 显示版本、pending 和切换历史；`upgrade-rollback` 将上一确认版本重新激活。一个根目录只能由对同一消费方负责的控制入口使用。
- 激活失败或超时时，用独立的最多 10 秒恢复窗口重放上一确认版本（首次升级则恢复部署基线）。若恢复失败、进程中断或提交结果不明，检查 `upgrade-show`，以同一适配器执行 `upgrade-reconcile <组件>` 重新激活磁盘记录的确认版本；pending 未解决前不接受其他切换。升级命令默认超时 2 分钟；可用 `-timeout` 覆盖。无自动后台恢复、跨实例事务或旧修订/历史清理。
- `-program-hook` 是部署方预置的可信绝对路径，不来自升级包。钩子接收候选文件绝对路径作为唯一参数，必须同步完成重启且确认该版本通过健康检查后才返回 0；首次升级失败时传空参数，要求恢复原安装基线。部署层负责实现具体服务重启/基线和健康检查（RPM/systemd 打包归 T54；看门狗归 T50 第 3 部分）。升级仅支持单个程序，不是整机安装器。
- T20 v2 仅支持运行期配置；特征、情报和规则的解析及 RCU 激活由消费方负责。控制面仅显式连接[待评审的库切换适配器](../docs/interface-change/T50-库切换下发.md)，目前使用 Unix Socket 协议 mock 验证，未接入生产数据面，也未测量实际热生效时间。

## 需求对照

| 需求 | 本分片 |
|---|---|
| DP-IF-01、DP-REL-06 | 配置通过 T20 RCU 下发；库激活用待评审适配器验证，失败重放确认版本 |
| DP-SEC-03、UI-SYS-05 | 签名验证、在线/离线升级、版本/历史展示与回滚；不含 Web UI |
| DP-FLT-07 | 在控制面预编译本机规则镜像；生产热切换仍待接口评审 |
| UI-SYS-04、UI-SYS-07 | 提供版本化配置基础；策略界面和专用审计不在本分片 |
| DP-IF-02、UI-SYS-01/02/06 | 统计、设备状态、告警与看门狗安排在 T50 第 3 部分 |

## 测试与依赖

```sh
cd ctl
PROBE_CTL_TEST_POSTGRES=1 go test -v -cover ./internal/ctlconfig ./cmd/probe-ctl
go test -cover ./internal/ctlupgrade ./cmd/probe-ctl ./rulecomp
```

PostgreSQL 端到端测试启动隔离的 `postgres:16-alpine` 容器（仅绑定随机本地端口），以协议级 Unix Socket mock 验证内联/共享内存下发、拒绝保留原版本及回滚。Docker 不可用时默认跳过集成测试；设为 `1` 可要求运行，设为 `0` 可只跑单元测试。

- 新增 `github.com/lib/pq` v1.10.9（MIT），作为 `database/sql` 的 PostgreSQL 驱动。
- 已有 `golang.org/x/sys` v0.27.0（BSD-3-Clause）改为直接依赖，用于检测 Linux tmpfs。

## 进度记录

- 已完成：T50 第 1 部分——配置持久化、版本管理、配置下发及回滚、协议级 mock 与 Docker 集成测试。
- 已完成：T50 第 2 部分——本机规则编译调度，特征/情报/程序签名升级，版本历史、回滚和恢复入口。
- 未完成：共享内存配置生产接收和库热切换接口待评审；未接真实部署钩子；设备管理功能留待后续分片。
- 下一步：本分片 PR 合入后，开始 T50 第 3 部分（看门狗、统计采集、Prometheus 与设备告警）。
