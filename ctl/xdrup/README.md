# probe-xdr-up（ctl/xdrup）

`probe-xdr-up` 是独立运行在非隔离核上的 Go 话单文件上传进程，负责监视本地话单目录
（默认 `/data/xdr`），校验 `.ok` 清单后通过 SFTP 或 FTP 将话单文件安全上传至远端。

## 设计说明

- **清单驱动与本地校验（DP-XDR-10）**：只处理已落盘的 `*.ok` 清单文件（忽略隐藏
  临时文件），解析 JSON 清单并校验路径安全、目标数据文件大小及 SHA-256，校验通过后
  才开始上传。
- **SFTP 上传（`sftp.go`）**：基于 `golang.org/x/crypto/ssh` 与 `github.com/pkg/sftp`
  实现密码/私钥认证、自动重连、远端临时名（`.<file>.tmp`）写入、断点续传（重连后
  `Stat` 检查远端临时文件偏移并 `Seek` 续传剩余字节）、大小核验及 `PosixRename`/
  `Rename` 原子改名。数据文件改名成功后再以相同原子方式上传 `.ok` 清单。
- **FTP 上传（`ftp.go`）**：基于 Go 标准库 `net/textproto` 实现 RFC 959 被动模式
  （`PASV`、`TYPE I`、`SIZE`、`REST` 断点续传、`STOR`、`RNFR`/`RNTO` 原子改名），
  无额外第三方依赖。
- **指数退避重试与保留策略（`service.go`）**：上传或校验失败按
  `min(initialBackoff * 2^(attempt-1), maxBackoff)` 指数退避重试，支持可选最大重试
  次数；上传成功后按 `RetentionDelete`（默认，先删 `.ok` 再删数据文件）、
  `RetentionKeep` 或 `RetentionTTL` 处理本地文件。
- **Redis 状态上报（`redis.go`）**：内置轻量级 RESP2 TCP 客户端（支持 `AUTH` /
  `SELECT`），将汇总指标写入 `<prefix>:summary` 哈希键、单文件状态写入 `<prefix>:files`
  哈希键，供监控界面展示。
- **命令行入口**：`ctl/xdrup/cmd/probe-xdr-up/main.go`。

## 设计决策与已知限制

- Redis 客户端采用零外部依赖的 RESP2 实现，既可直连生产 Redis，又便于在无外部
  Redis 服务的 CI/鲲鹏环境中通过内存 RESP2 服务做完整单测。
- Docker SFTP 集成测试（`TestDockerSFTPDisconnectAndResume`）使用 `atmoz/sftp:alpine`
  容器并串联故障注入代理验证传输中断后的断连重连与断点续传；当环境无 Docker（如鲲鹏
  实机）时自动跳过 Docker 用例，同时由 `TestSFTPUploadDisconnectAndResume`（进程内真实
  SSH+SFTP 服务端 + 断连代理）在全平台强制验证。
- 主机指纹校验默认强制开启，可通过 `SFTPConfig.HostKeyCallback` 或 `-known-hosts` 指定 `known_hosts`（仅测试环境可使用 `-insecure-host-key`）；密码优先通过环境变量 `PROBE_XDR_UP_PASSWORD` / `PROBE_XDR_UP_REDIS_PASSWORD` 传入，Redis 支持 `-redis-tls`。
  生产接入可按需补充 known_hosts 参数。

## 第三方依赖

| 依赖 | 版本 | 许可证 | 用途 |
|---|---|---|---|
| `golang.org/x/crypto` | v0.29.0 | BSD-3-Clause | SSH 客户端与认证 |
| `github.com/pkg/sftp` | v1.13.7 | BSD-2-Clause | SFTP 文件传输、断点续传与改名 |
| `github.com/kr/fs` | v0.1.0 | BSD-3-Clause | `pkg/sftp` 传递依赖 |
| `golang.org/x/sys` | v0.27.0 | BSD-3-Clause | `x/crypto` 传递依赖 |

## 需求对照与进度

| 需求 | 进度 |
|---|---|
| DP-XDR-10（SFTP/FTP 上传、重试、保留策略） | 已完成 |
| DP-OUT-02（FTP/SFTP 文件上传） | 已完成 |
| 断连恢复与续传（Docker SFTP + 进程内 SFTP/FTP） | 已完成 |
| 状态写 Redis | 已完成 |

## 验证入口

```sh
cd ctl
go test -v -cover ./xdrup/...
go build ./xdrup/cmd/probe-xdr-up
golangci-lint run --config ../.golangci.yml ./...
```

进度：T28 第 2 部分已完成。
