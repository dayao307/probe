# 探针控制面

`ctl/` 使用 Go 1.22。本文介绍 T50 第 1 部分的 `probe-ctl`；[规则相关编译代码](rulecomp/)、[情报导入工具](ioc/)及[话单上传工具](xdrup/)各自独立。

## 使用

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

## 需求对照

| 需求 | 本分片 |
|---|---|
| DP-IF-01、DP-REL-06 | 配置版本持久化、T20 RCU 下发与回滚；共享内存适配器在协议级 mock 验证 |
| UI-SYS-04、UI-SYS-05、UI-SYS-07 | 提供版本化配置基础；策略界面、库及程序升级、专用审计不在本分片 |
| DP-IF-02、UI-SYS-01/02/06 | 统计、设备状态、告警与看门狗安排在 T50 第 3 部分 |

## 测试与依赖

```sh
cd ctl
PROBE_CTL_TEST_POSTGRES=1 go test -v -cover ./internal/ctlconfig ./cmd/probe-ctl
```

PostgreSQL 端到端测试启动隔离的 `postgres:16-alpine` 容器（仅绑定随机本地端口），以协议级 Unix Socket mock 验证内联/共享内存下发、拒绝保留原版本及回滚。Docker 不可用时默认跳过集成测试；设为 `1` 可要求运行，设为 `0` 可只跑单元测试。

- 新增 `github.com/lib/pq` v1.10.9（MIT），作为 `database/sql` 的 PostgreSQL 驱动。
- 已有 `golang.org/x/sys` v0.27.0（BSD-3-Clause）改为直接依赖，用于检测 Linux tmpfs。

## 进度记录

- 已完成：T50 第 1 部分——配置持久化、版本管理、配置下发及回滚、协议级 mock 与 Docker 集成测试。
- 未完成：共享内存生产接收端待评审；规则/情报/程序升级与回滚、设备管理功能留待后续分片。
- 下一步：本分片 PR 合入后，开始 T50 第 2 部分（规则编译调度和升级回滚）。
