# 5G N11/N16 漫游信令解析与用户节点

## 范围

本目录实现一个模块内的 5G 核心网 SBI 信令解析原型，用于在 N11/N16 观察点识别漫入、漫出用户，提取用户关联信息，生成 Worker 内用户节点，并把每次信令流程编码为 TLV 日志。

参考公开规范实现，不复制任何 GPL 代码：

- 3GPP TS 29.502：`Nsmf_PDUSession` 服务；N11 上 AMF↔SMF，N16 上 V-SMF↔H-SMF。
- 3GPP TS 29.518：`Namf_Communication` 的 UE Context 与 N1/N2 消息转发。
- 3GPP TS 23.003：SUPI、GPSI、PEI、PLMN ID、GUAMI 格式。
- 3GPP TS 23.501/23.502：5GC 服务化架构、Home-routed 漫游中的 V-SMF/H-SMF 关系。

## 输入边界

`g5sbi_h2` 的输入是 **TCP 重组后且 TLS 已解密的一条 HTTP/2 连接字节流**，按客户端到服务器、服务器到客户端两个方向分别喂入。模块负责：

- HTTP/2 帧边界、DATA 重组、HEADERS/CONTINUATION 重组；
- HPACK 解码。运行时如能找到 `libnghttp2.so.14`/`libnghttp2.so`，通过 `dlopen` 使用其 HPACK inflater，支持 Huffman 与动态表；找不到时使用模块内降级解码器，只支持静态表、非 Huffman 字面量和简化的动态表；
- 同一 HTTP/2 stream 的请求/响应关联，响应中缺失的 SUPI、PLMN、DNN、PDU Session 等字段从请求侧补齐；
- 跨 stream 的 `smContextRef` 关联，后续 modify/release/retrieve 即使没有 SUPI 也能归并到原用户节点。

本模块不做 TCP 重组、TLS 解密或证书/密钥处理；这些属于 T23、TLS 接入和后续主程序装配范围。

## 信令流程识别

目前识别以下操作：

| 流程 | 判定依据 |
|---|---|
| `create-sm-context` | `POST /nsmf-pdusession/v1/sm-contexts` 或创建类 JSON 关键字段 |
| `update-sm-context` | `/sm-contexts/{ref}/modify` |
| `handover-update` | modify 中出现 `hoState` 或 `targetId` |
| `release-sm-context` | `/sm-contexts/{ref}/release` |
| `retrieve-sm-context` | `/sm-contexts/{ref}/retrieve` |
| `create-ue-context` | `POST .../ue-contexts` |
| `n1n2-message-transfer` | `.../n1-n2-messages` |

## 漫入/漫出判定

从以下字段推导用户归属 PLMN 和服务 PLMN：

- `supi`：`imsi-*` 的 MCC+MNC 前缀；
- `servingNetwork.mcc/mnc`：服务网络 PLMN；
- 配置项 `home_plmn`：本运营商 PLMN。

判定规则：

- 归属 PLMN = 服务 PLMN：`non-roaming`；
- 服务 PLMN = 本地 PLMN 且用户归属 PLMN 不同：`roam-in`（漫入）；
- 用户归属 PLMN = 本地 PLMN 且服务 PLMN 不同：`roam-out`（漫出）；
- 两个 PLMN 都不是本地 PLMN：`foreign-roaming`。

没有配置 `home_plmn` 时，可以按接口启发式推断：N11 偏向漫入、N16 偏向漫出；生产使用必须配置本地 PLMN。SUPI 的 IMSI 没有显式 MNC 长度，境外 PLMN 默认按 3 位 MNC 提取；本地 PLMN 和同 MCC 服务网络会按已知 PLMN 长度校正。

## 用户关联字段

提取并进入用户节点/TLV 的字段包括：

- 用户身份：SUPI、GPSI、PEI、用户键、用户节点 ID；
- 网络归属：home PLMN、serving PLMN、漫游方向和判定依据；
- 会话锚点：GUAMI、DNN、S-NSSAI（SST/SD）、PDU Session ID、SM Context Ref；
- 用户面关联：UE IPv4/IPv6 地址、UE IPv6 Prefix；
- 位置/接入：UE Location（PLMN/TAC/Cell）、RAT Type、Access Type；
- 网元与结果：serving NF ID、SMF/H-SMF URI、HTTP status、cause；
- NAS/N2 容器：只记录 `n1SmMsg`/`n1Info` 与 `n2SmInfo`/`n2Info` 的长度，不解析 NAS 内容。

用户键优先顺序：SUPI → GPSI → PEI → `smctx:<smContextRef>`。用户节点为固定容量（1024）Worker 内表，记录首次/末次出现时间、流程计数、最新身份和会话锚点；容量满时淘汰最久未出现的节点。

## TLV 日志格式

每条信令写为一个二进制帧，可直接追加到文件：

```text
0  4  magic       u32le  'G5LT'
4  2  version     u16le  1
6  2  payload_len u16le  TLV 区字节数
8  8  ts_ns       u64le  纳秒时间戳
16 .. payload     TLV[]  field_id:u16le | length:u16le | value
```

字段 ID 使用 `0xE000` 起的模块私有高位区间，避免占用冻结 XDR schema 的公共编号。整数字段均为小端序；字符串为无 NUL 终止符的 UTF-8。字段定义见 `g5sbi_util.h` 的 `enum g5sbi_tlv_field`。

## 可执行回归工具

`probe-g5sbi-replay` 可回放两个已解密、已重组的 HTTP/2 字节流文件：

```bash
probe-g5sbi-replay \
  --interface n16 --plmn 46000 \
  --c2s c2s.bin --s2c s2c.bin \
  --tlv signaling.tlv --users users.jsonl
```

输出：

- `signaling.tlv`：上述二进制 TLV 日志；
- `users.jsonl`：每个用户节点一行 JSON，便于回归检查；
- `decode_tlv_util.py signaling.tlv`：把二进制 TLV 日志转换为 JSON Lines 便于检查；
- stdout：`records=<TLV条数> users=<节点数>`。

## 测试

- `test-g5sbi`：JSON 字段提取、漫入/漫出、用户节点、跨 stream `smContextRef` 关联、TLV 编码与 HTTP/2/HPACK 单测。
- `g5sbi-replay`：构造双向 HTTP/2 流，端到端运行 `probe-g5sbi-replay` 并校验 TLV 与 `users.jsonl`。
- `fuzz-g5sbi`：JSON、用户节点与 HTTP/2 帧输入的 libFuzzer harness，已接入 `tools/ci_local.sh` 1000 次冒烟。

## 第三方依赖

- yyjson：项目既有依赖，用于 SBI JSON 解析。
- nghttp2（可选运行时，MIT License）：只通过 `dlopen` 使用系统已有共享库中的 HPACK inflater；缺失时自动降级，不产生构建期强制依赖。

## 已知限制

1. 未接入实时 DPDK 收包流水线、T23 TCP 重组和 TLS 解密；当前交付为协议模块与回放工具。
2. 不解码 NAS `n1SmMsg` 或 N2 `n2SmInfo` 容器内部，只输出长度。
3. 境外 IMSI 的 MNC 长度存在规范内歧义；建议配置完整本地 PLMN，并在后续接口中引入 PLMN 前缀表。
4. 模块 TLV ID 尚未进入冻结的 T12 schema；已提交接口变更申请，正式接入输出管线前需要评审分配记录类型和字段。
