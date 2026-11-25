# tools/probe-cli — 数据面命令行工具（T20 第 4 部分）

`probe-cli` 使用 Python 3 标准库，通过单个数据面实例的管理 Unix Socket 查询状态、统计和加载配置。
在 `probe-dp` 的启动配置中设置 `run.ctl_socket`（默认不创建）；CLI 默认连接 `/run/probe/dp0.sock`，
连接其他实例时，在子命令前用 `--socket` 指定该实例的路径。

```sh
tools/probe-cli/probe-cli --socket /run/probe/dp1.sock status
tools/probe-cli/probe-cli stats --per-core
tools/probe-cli/probe-cli config load runtime.conf
```

| 命令 | 输出 |
|------|------|
| `status` | 实例、调度模式、心跳、各核角色与状态、过载等级及信号 |
| `stats [--per-core]` | 处理包数、分级丢包、端口包数/字节数；使用 `--per-core` 包含各核计数 |
| `config load <文件>` | 发送 1 字节至 64 KiB 的配置文本；只接受 `runtime.*`，由服务端校验并经 RCU 切换，拒绝时保留原版本 |

每次在 stdout 输出一行 JSON。成功为退出码 0（包括 `ok_pending`，表示已发布但仍在等待回收），
服务端拒绝时输出其 JSON 并返回 1；本地文件、连接或响应错误写入 stderr 并返回 1。服务端协议及字段见
[`dp/core/README.md`](../../dp/core/README.md)。

## 需求对照

DP-IF-01/02：热更新与运行统计；DP-IF-03：查询模块计数；DP-REL-01、UI-SYS-02：查询过载状态、核角色及端口统计。
DP-IF-04 的程序版本查询已由管理服务端提供。

## 限制与进度

- 已完成：`status`、`stats`、`config load`。net_pcap 管理回归覆盖对应命令、逐核统计和配置失败回滚。
- 未完成：在线条件抓包、会话查询、能力列表；CLI 不直接读取共享内存。
- 下一步：T21 第 1 部分（`dp/decode`）；控制面与管理接口联调在 T50。

## 新增依赖

无（使用项目已有的 Python 3）。
