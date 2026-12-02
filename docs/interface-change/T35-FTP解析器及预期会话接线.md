# T35：FTP/TFTP 解析器与预期会话接线

## 原因

- 冻结的 `dp/include/proto_parser.h` 只有 `parse/reset`。所需的 probe、会话生命周期、带时间的缺口通知
  及检测缓冲描述先在模块内 `ftp_parser_registry` 补齐。
- T11 `flow.h` 没有预期会话和父会话的 API，T22 两个已合入分片也未实现该服务；数据流可能在与控制流
  不同的 Worker，不能跨核引用控制流指针。当前 `ftp_expect_table` 为模块内、按 NUMA 共享的有界适配。
- T11 检测缓冲区 ID 只在模块内分配。文件还原需要明确 offset、文件身份和结束状态。

## 建议改法

1. T22 暴露带过期时间及消费权的预期会话 API，支持按协议、观测双端地址、活动/被动端口及可选 VLAN/VNI
   域建表。预期条目经发布/认领按值交换，不跨核传递 `dp_flow *`。派生流在最终会话话单中输出
   `parent_session_id`；可先用模块 `ftp_config.parent` 适配。
2. T30 按 FTP control (1)、FTP data (175)、TFTP (96) 或初始协议探测路由到模块。
   应用阶段可使用 `ftp_attach_packet` 关联派生流并处理 UDP 数据报；TCP 的连续数据使用注册表的
   `parse`，输出方向以 FTP 客户端/服务器为准，不以 TCP 发起主机为准。T23 缺口调用 `ftp_gap`，
   关闭（FIN/RST/超时/回收）调用 `ftp_session_free`；调度器需定期调用有预算的 `ftp_expect_tick`。
3. T40/T41 分配 `ftp.command`、`ftp.reply`、`ftp.filename`、`ftp.data` 及
   `tftp.command`、`tftp.filename`、`tftp.data` 全局 ID；检测回调目前同步传递临时字节。
4. T44 消费 `ftp_config.file` 的 BEGIN/DATA/END 及绝对偏移，关联父子会话并处理 REST 拼接、
   文件哈希和仓储。T28 的生产事件池负责调用 `ftp_record_event` 并向 SPSC 输出环发布。
   模块回调可在各自 Worker 上执行；`ftp_record` 的数据指向临时记录，需同步编码或有界拷贝。

## 影响范围

T20 调度及 Worker 生命周期、T22/T23 流表与 TCP 重组、T30 应用分派、T28 话单输出、
T40/T41 检测缓冲注册、T44 文件还原。未修改冻结的 `dp/include/`、`schema/`。
