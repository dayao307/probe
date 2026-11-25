# tools/probe-cli — 数据面命令行工具（T20 第 4 部分）

## 设计说明

`probe-cli` 通过数据面管理线程的 Unix Socket 查询状态、统计与加载配置。第 3 部分已实现服务端协议
（`dp/core/dp_mgmt_proto.h`，协议版本 1，详见 `dp/core/README.md`“管理线程”一节），本目录的 CLI 在第 4 部分实现。

协议摘要：

- 连接 `run.ctl_socket` 指定的 `AF_UNIX` 流套接字（权限 0600）。
- 请求一行命令（≤ 256 B，`\n` 结尾）；`config load <N>` 后紧跟 N 字节（≤ 64 KiB）配置文本，只接受 `runtime.*` 键。
- 每条请求一行 JSON 响应（≤ 32 KiB），`ok` 字段表示成败，失败带 `error`。
- 命令：`ping`、`version`、`status`、`stats`、`config show`、`config load <N>`、`stop`。
- 另可只读映射 `run.stats_shm` 快照文件，按 seqlock（`seq` 为奇数时重试）读取 `struct dp_mgmt_snapshot`，无需连接套接字。

调试时可直接用 socat：`printf 'status\n' | socat - UNIX-CONNECT:/run/probe/dp0.sock`。

## 计划命令（第 4 部分）

| 命令 | 内容 | 对应协议 |
|------|------|---------|
| `probe-cli status` | 实例、调度模式、各核角色、心跳、过载等级 | `status` + `stats.cores[]` |
| `probe-cli stats [--per-core]` | 收包/字节/各级丢包（硬件 RX、ring 满、mbuf 耗尽、处理丢包） | `stats` 或快照文件 |
| `probe-cli config load <文件>` | 经 RCU 切换配置，失败回滚 | `config load <N>` |

## 需求对照

DP-IF-03/04、UI-SYS-02（数据面运行监控）——第 4 部分实现；DP-IF-01/02 服务端在第 3 部分完成。

## 已知限制

尚无可执行文件；过载等级字段随第 4 部分加入协议（协议版本递增）。

## 进度

- 已完成：服务端协议与统计快照（T20 第 3 部分，位于 `dp/core`）。
- 未完成：全部 CLI 命令。
- 下一步：T20 第 4 部分实现 CLI。

## 新增依赖

无。
