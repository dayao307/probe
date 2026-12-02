# T36：SMB2/3 解析器接线

## 原因

- 冻结的 `dp/include/proto_parser.h` 只有 `parse/reset`，缺少 probe、会话初始化、带时间的缺口通知、
  会话释放与检测缓冲描述；本模块先用 `smb_parser_registry` 补齐（同 T35 FTP）。
- T11 检测缓冲区 ID 没有全局分配，SMB 先在模块内使用 0x3601–0x3606。
- T44 文件还原需要按打开句柄及绝对文件偏移接收数据，并区分待确认写入、已确认写入与中止。

## 建议改法

1. T30 按 nDPI `NDPI_PROTOCOL_SMBV23`（41）或 `smb_probe`（NetBIOS 头 + SMB 魔数）分派；应用阶段调用
   `smb_session_init` 或 `smb_attach_packet`，连续数据调用注册表 `parse`，方向以 SMB 客户端为 0。
2. T23 缺口调用 `smb_gap`；FIN/RST/超时/回收调用 `smb_session_free`，状态映射为
   `incomplete/timeout`。
3. T40/T41 为 `smb.user`、`smb.domain`、`smb.host`、`smb.share`、`smb.filename`、
   `smb.data` 分配全局 ID；`smb.data` 按可用文件数据块同步提交，不包含命令头、填充或加密内容。
4. T28 生产事件池调用 `smb_record_event` 编码 TLV；`smb_record` 为临时记录，需同步编码或有界拷贝。
5. T44 适配模块内 `smb_config.file`：以探针会话、SMB SessionId、TreeId、16 字节 FileId 与
   Create MessageId 作为打开实例键。收到 BEGIN 后将读 DATA 按绝对偏移拼接；写 DATA 按
   探针会话 + MessageId 有界暂存（复合请求可能尚未分配 FileId）。仅在 WRITE_RESULT 为
   `SMB_COMPLETE` 时，把确认长度内实际捕获的字节拼入，其余丢弃。END 提供最终文件名及
   Close、gap、超时或回收状态；覆盖、缺口、资源上限及完整性判断由 T44 管理。指针只在回调返回前有效。

## 影响范围

T30 应用分派、T23 TCP 重组缺口、T28 话单输出、T40/T41 检测缓冲注册、T44 文件还原。
未修改冻结的 `dp/include/`、`schema/`。
