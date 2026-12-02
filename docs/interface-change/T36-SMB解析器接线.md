# T36：SMB2/3 解析器接线

## 原因

- 冻结的 `dp/include/proto_parser.h` 只有 `parse/reset`，缺少 probe、会话初始化、带时间的缺口通知、
  会话释放与检测缓冲描述；本模块先用 `smb_parser_registry` 补齐（同 T35 FTP）。
- T11 检测缓冲区 ID 没有全局分配，SMB 先在模块内使用 0x3601–0x3604。
- 第 2 部分文件还原需要 T44 的文件身份（FileId）、偏移与结束状态接口。

## 建议改法

1. T30 按 nDPI `NDPI_PROTOCOL_SMBV23`（41）或 `smb_probe`（NetBIOS 头 + SMB 魔数）分派；应用阶段调用
   `smb_session_init` 或 `smb_attach_packet`，连续数据调用注册表 `parse`，方向以 SMB 客户端为 0。
2. T23 缺口调用 `smb_gap`；FIN/RST/超时/回收调用 `smb_session_free`，状态映射为
   `incomplete/timeout`。
3. T40/T41 分配 `smb.user`、`smb.domain`、`smb.host`、`smb.share` 全局 ID（第 2 部分再加
   `smb.filename`、`smb.data`）。
4. T28 生产事件池调用 `smb_record_event` 编码 TLV；`smb_record` 为临时记录，需同步编码或有界拷贝。

## 影响范围

T30 应用分派、T23 TCP 重组缺口、T28 话单输出、T40/T41 检测缓冲注册、T44 文件还原。
未修改冻结的 `dp/include/`、`schema/`。
