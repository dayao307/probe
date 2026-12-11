# 探针部署（T54）

现场运维与使用者请先阅读[部署指南](../docs/部署指南.md)和[使用指南](../docs/使用指南.md)。

## 构建 RPM

在与目标发行版及版本相同的原生构建环境构建，不要从 Ubuntu 构建生产包后安装到 openEuler 或麒麟。目标为 openEuler 24.03、麒麟 V10 的 x86_64 / aarch64；RPM 不包含构建工具。x86 需要 x86-64-v3 指令集，ARM 当前面向鲲鹏 920。x86 离线处理另出同版本 `probe-offline` 子包。

1. 准备仓库根目录 [DEPENDENCIES.yaml](../DEPENDENCIES.yaml) 中的 SDK、Meson ≥ 1.3、Ninja、Go 1.22、binutils、chrpath 与 rpm-build；Go 模块缓存须可用。按集成环境提供 `PKG_CONFIG_PATH` 与构建所需 `LD_LIBRARY_PATH`。x86 使用 Hyperscan，ARM 使用 Vectorscan。DPDK 24.11 LTS 使用共享构建，需含 PCI/vdev、ring mempool、net_pcap；生产 x86 另需 ice、mlx5，ARM 另需 hns3。建议 SDK 只编入必要的驱动，配置 `-Dcpu_instruction_set=x86-64-v3`（x86）或鲲鹏 920 对应平台（ARM），保留默认 `dpdk/pmds-<VERSION>` 驱动子目录。mlx5 需要发行版 RDMA 运行时，硬件绑定按网卡驱动要求操作。
2. 将 SDK 再分发许可文件及第三方公告放在可读目录，文件名应标识对应项目，并按 LGPLv3 提供相应源码和替换共享库的途径。生产构建拒绝缺少公告目录；请在发布审核中确认内容与实际 SDK 一致。

```sh
export PROBE_RPM_LICENSE_DIR=/path/to/approved/licenses
bash deploy/rpm/build-rpm.sh /path/to/rpms
```

源码取当前已提交的 HEAD（可用 `PROBE_RPM_REF` 指定）；不打包未跟踪配置和构建目录。加 `--smoke` 允许只含 net_pcap 的开发 SDK，产物以 `.smoke` 区别，不得部署到生产环境。打包会检查动态库解析并删除构建路径。若 RPM 查询缺失私有库或出现未预期系统依赖，不应发布。

构建机还需安装 `pcre2-devel`（提供 `libpcre2-8` 的开发文件）。ARM 构建时，`PKG_CONFIG_PATH` 必须将 Vectorscan 的 pkgconfig 目录（例如 `/opt/probe-deps/vectorscan/lib64/pkgconfig`）放在 DPDK SDK 目录前，否则可能选中旧的 `libhs` 5.4.2，被 Meson 拒绝。

## 安装与启动（仅经授权后执行）

RPM 不含 scriptlet，不修改启动参数、网卡绑定、大页、数据库，不启动、启用或重启服务。先审批、备份已有 `/etc/probe`、计划覆盖的 systemd drop-in、各单元的启用状态和原 RPM；保留回退所用版本及备份。授权后在目标机上：

1. `dnf install ./probe-<版本>.<架构>.rpm`；x86 离线节点可同时加入 `probe-offline` 的 RPM 路径。重复安装同版本不会覆盖站点配置。
2. 按 `/opt/probe/share/kunpeng-920-dp0.example` / `kunpeng-920-dp1.example` 调整实际 NUMA、核、端口、大页配置，将文件安装为 `/etc/probe/dp/<实例号>.conf`。保存正确的 socket 和统计快照路径。部署第二个实例时使用独立配置、不同实例号与网口。只有确认实际硬件拓扑一致才能使用鲲鹏示例；x86 根据本机拓扑编写配置。不要把示例 PCI 地址原样应用到未核对的主机。
3. 双路鲲鹏可将 `kunpeng-920-management.conf` 安装到 `/etc/systemd/system/probe-mgmt.slice.d/50-affinity.conf`，以及将各实例的 `kunpeng-920-dp<N>.conf` 安装到 `/etc/systemd/system/probe-dp@<N>.service.d/50-numa.conf`。x86 须自行选择不与数据面交叠的核。控制面监视采用 `/etc/probe/ctl-monitor.json`（有示例，按已启动实例填写）；可选 Redis 密码通过 root 独占的 `/etc/probe/ctl-monitor.env` 注入，不放入 JSON。数据库和 Web 单元可在各自后续部署中通过 drop-in 绑定，其 `Slice=` 分别按用途选 `probe-mgmt-db.slice`（ClickHouse）或 `probe-mgmt.slice`（其他管理服务）。
4. 检查大页和采集口配置后，`systemctl daemon-reload`，再 `systemctl start probe-dp@0.service probe-ctl.service`；需要第二实例时单独启动。确认健康前不设开机启动。近线分析当前是标准输入批处理：准备 `/etc/probe/ana.json` 和仅含待处理 JSONL 的 `/var/lib/probe-ana-input/windows.jsonl` 后，由管理员明确触发 `systemctl start probe-ana.service`；不会自动循环重放或把 EOF 当作故障。离线命令由离线节点按任务调用，不随在线探针启动。
5. 如需回退，停止本次新增单元，恢复原配置、drop-in 与启用状态，重载 systemd，再启动此前运行的单元；若曾使用大页脚本，先停用大页的服务再回退页数。不要把 RPM 原地替换当作 A/B 升级。

## 数据库初始化

准备已启动的 ClickHouse、专用的已创建 PostgreSQL 数据库、兼容的 `clickhouse-client` 和 `pg_dump`。用专用数据库账户；ClickHouse 密码写到仅管理员可读的客户端配置文件，PostgreSQL 密码用权限 0600 的 passfile。将不带密码的 PostgreSQL 连接 URI 放在 `PROBE_CTL_PG_DSN`，用环境变量 `PGPASSFILE` 指定密码文件；指定已有的受保护备份目录。获得授权后才加 `--yes`：

```sh
/opt/probe/bin/probe-db-init --clickhouse-database probe
/opt/probe/bin/probe-db-init --clickhouse-database probe \
    --clickhouse-config /etc/probe/clickhouse-client.xml --backup-dir /srv/probe-backup --yes
```

写入前保存两端的现有表结构，复用生成的 ClickHouse XDR、PCAP 索引、IP 账号 DDL 及 `probe-ctl init`。重复执行不覆盖已有表或记录，不升级已存在表的结构。两个数据库没有跨库事务：中断后可重试；如需撤销，依据备份核对本次新增对象，先保存新增业务数据，再由 DBA 手工处理，工具不自动删表或库。结构备份不包含业务数据。数据库服务器安装、认证、存储策略和服务启动由管理员配置。

- `probe-ctl` 使用的 lib/pq 默认采用 `sslmode=require`。若 PostgreSQL 未启用 TLS，初始化会失败；仅在可信本机或隔离网络内，才可在 `PROBE_CTL_PG_DSN` 中显式加 `?sslmode=disable`（已有查询参数时用 `&`）。
- `pg_dump` 主版本不得低于 PostgreSQL 服务端主版本。例如，实测 openEuler 自带的 15 版拒绝备份 16 版服务器，初始化在备份阶段安全中止，未执行建表。

## 数据面程序 A/B 升级

保留 RPM 程序作为基线。服务器已有健康运行的数据面时，保存站点配置和基线 RPM，在管理员独占的维护窗口运行；不要同时执行卸载、RPM 更新或改变实例列表。创建 root 管理的 `/var/lib/probe`，并在仅 root 可写的 `/etc/probe/program-services.json` 列出要重启且必须健康的全部实例，套接字须和各实例配置一致：

```json
{"probe-dp@0.service": "/run/probe/dp0.sock"}
```

经明确授权后，以 root 运行（签名清单格式见 [控制面升级文档](../ctl/README.md)）：

```sh
PROBE_DEPLOY_APPROVED=1 /opt/probe/bin/probe-ctl \
    -upgrade-root /var/lib/probe/upgrade -upgrade-key /etc/probe/upgrade.pub \
    -program-hook /opt/probe/bin/probe-program-hook upgrade program dp.json dp.sig probe-dp.next
```

控制面校验签名与摘要，并将候选写入 `/var/lib/probe/upgrade/program/{A,B}`。钩子原子替换启动指针并重启各实例，核对 systemd 主进程实际二进制与管理套接字响应；任一失败时，由控制面调用钩子恢复上一确认版本（首次失败则恢复 RPM 基线）。连接健康不等于流量或性能验收。候选必须兼容 RPM 内的私有库及当前配置；本流程不切换整套 RPM、共享库、数据库或配置。已安装版本再次提交会被控制面拒绝且不会再切换。掉电或恢复失败时，排查后用相同授权、升级根与钩子运行 `upgrade-reconcile program`；手工切回上一确认版本用 `upgrade-rollback program`。

## 卸载与恢复

先保留原 RPM 和数据库业务备份。默认只显示计划；授权后以 root 执行：

```sh
/opt/probe/bin/probe-uninstall
/opt/probe/bin/probe-uninstall --backup-dir /srv/probe-backup --yes
```

工具先预检 RPM 卸载，再备份站点配置、升级状态和单元状态，停止并禁用探针服务，随后移除探针 RPM。保留配置、升级档案和全部业务数据，不卸载数据库、不回收大页。卸载 RPM 失败时尽力恢复先前单元状态；需要恢复安装时，重装备份记录对应的原 RPM，核对备份中的配置和 drop-in、重载 systemd、恢复启用和运行状态。若需要恢复 A/B 版本，先核对升级状态和可执行文件，再运行 `upgrade-reconcile program`。如需重复调用已被 RPM 移除的卸载工具，预先另存一份；已无探针 RPM 时该工具不做变更。

以 root 运行 `/opt/probe/bin/probe-cli status` 默认连接实例 0 示例的 `/run/probe/dp0.sock`；服务启动前会创建父目录。其他实例或站点自定义配置须使用 `--socket` 指定实际路径。

恢复服务时先按 `services.txt` 中的 `link:` 记录从 `site.tar` 恢复原有启动目标软链接（含运行时链接），不要用默认的 `systemctl enable` 替代自定义链接。

## 内核规划与大页

`probe-host-setup` 安装在 `/opt/probe/bin/`。以下先读、后写；默认预演且不建备份。写操作只在用户明确授权后由 root 加 `--yes` 执行：

```sh
/opt/probe/bin/probe-host-setup kernel-plan
/opt/probe/bin/probe-host-setup status --node 0
/opt/probe/bin/probe-host-setup hugepages --node 0 --count 48
# 获授权后，按节点分别执行；仅修改运行时 sysfs。
/opt/probe/bin/probe-host-setup hugepages --node 0 --count 48 --yes
/opt/probe/bin/probe-host-setup restore --node 0
/opt/probe/bin/probe-host-setup restore --node 0 --yes
```

工具仅写指定 NUMA 节点的 1 GiB 大页计数，提前持久化原页数到 `/var/lib/probe/hugepages/node<N>.json`，同一回退点保留至恢复完成。相同目标页数不重复写；已有备份时拒绝另一个变更。内核部分分配或写入失败会尝试恢复原值；若恢复失败，保留备份并报错。操作前停止使用相应大页的服务，确保没有别的管理员或程序同时改该节点。启动时预留、GRUB、引导项、hugetlbfs 挂载、VFIO 与重启均不由此工具修改。运行时 1 GiB 大页可能因碎片或内核限制而不足，不能以开机参数建议替代实测。

## 设计决策

- 应用和随包共享库分别置于 `/opt/probe/libexec` 与 `/opt/probe/lib`；启动器限定进程的私有库路径、预加载打包的 DPDK PMD，不改全局链接器配置。打包时仅在 EAL 副本中清除 DPDK 24.11 默认 SDK 驱动路径字符串，防止它在构建机或装了系统 DPDK 的节点二次加载驱动；未知布局的 SDK 拒绝打包。nDPI 保持动态链接，数据面完整阶段的接线仍以后续集成为准。glibc、系统服务及动态库的系统级传递依赖由目标发行版 RPM 维护，不内置宿主系统库。
- cgroup v2 的 `AllowedCPUs` 对管理面 slice 及子 slice 一并生效，数据面不加入该 slice；不把鲲鹏核号强加在 x86 上。管理面合计 72 GiB，ClickHouse 子 slice 最多 48 GiB；RPM 不安装数据库服务器。DP 和需要调用 systemctl 的控制面监视器按现有接口运行于 root；分析批处理使用动态用户。
- 复用现有可执行文件和 T20 配置、T50 监视合同；不修改冻结接口、schema 或其他模块。暂无单独新增的第三方运行库；随包包含下列已有依赖：

| 库 | 版本 | 许可证 |
|---|---|---|
| DPDK | 24.11 LTS（基准 24.11.3） | BSD-3-Clause（所选 PMD） |
| nDPI | 6.0 | LGPL-3.0-only（仅共享） |
| Hyperscan / Vectorscan | x86 SDK 5.4 系列 / 5.4.11 | BSD-3-Clause |
| yyjson / libyara | 0.10.0 / 4.5.2 | MIT / BSD-3-Clause |
| librdkafka（x86） | 2.6.1 | BSD-2-Clause |
| libpcap / PCRE2（后者仅 x86） | 目标发行版 SDK | BSD-3-Clause |

## 需求对照与进度

| 条目 | 对应交付 |
|---|---|
| T54、非功能需求 §5 兼容性、实现方案 §8 | 双架构 RPM、共享库隔离 |
| DEP-01/02/05、实现方案 §2.4、§3.2–3.3 | 每 NUMA 数据面实例、站点 PCI 配置、内核建议和大页检查；不自动绑定网卡或采集口 IP |
| UI-PERF-04、实现方案 §5.4、§7 | systemd slice、核和内存隔离及应用目录 |
| DP-REL-06、UI-SYS-05、实现方案 §7 | 数据库初始化、签名程序 A/B 目录、健康失败自动回滚与保留数据卸载 |

- 已完成：第 1 部分 RPM 规格、systemd 单元和资源隔离、大页只读规划及有备份回退的运行时配置。使用 `bash deploy/tests/check.sh` 检验脚本、规格及 systemd 单元；模拟 sysfs 不接触宿主内核。可选校验工具缺失会报告 SKIP。
- 已完成：第 2 部分数据库表初始化和结构备份、签名数据面程序 A/B 激活钩子、保留数据的卸载工具；模拟数据库和 systemd 的测试也由 `deploy/tests/check.sh` 执行。
- 下一步：按 [进度表](../docs/PROGRESS.md) 开始 T70。

### 73 号设备实测：干净 openEuler 24.03 SP1（aarch64）

| 验证项 | 结果 |
|---|---|
| 构建与安装 | 原生构建 `probe-0.1.0-1.smoke.aarch64.rpm`（`--smoke`，net_pcap）。RPM 无 scriptlet；`dnf` 安装和 `rpm -V probe` 均通过。 |
| 启动与资源隔离 | 以 PCAP 输入及 `no_huge` 配置启动 `probe-dp@0`，并启动 `probe-ctl`。`probe-cli status` 正常，`/metrics` 中 `probe_dp_up=1`，`probe-ctl` 位于 `probe.slice/probe-mgmt.slice`。 |
| 数据库初始化 | 使用隔离容器中的 ClickHouse 23.4 和 PostgreSQL 16。预演未写入；两次 `--yes` 执行后仍为 ClickHouse 17 张表、PostgreSQL 2 张表，已有数据不变，每次均生成结构备份。 |
| A/B 升级与回滚 | 首次坏候选失败后恢复 RPM 基线；好候选 0.1.1 确认后，systemd 主进程运行 A 槽的 `artifact`；再次提交坏候选后恢复 0.1.1。重复提交同版本和没有上一确认版本时请求回滚，均被拒绝。 |
| 卸载与重装 | 服务停止、已安装单元消失、RPM 移除；保留 `/etc/probe` 和 `/var/lib/probe/upgrade`，备份包含 `packages.txt`、`services.txt`、`site.tar`。重复卸载输出「探针 RPM 已卸载」并返回 0；重装未覆盖站点配置，服务可再次启动。 |

**未覆盖**：生产（非 smoke）RPM、hns3 真网卡及大页、x86 openEuler 和麒麟实机，以及非容器的实际 ClickHouse/PostgreSQL 服务。上述容器验证不代替生产数据库验收。
