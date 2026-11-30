# 接口变更申请：5G N11/N16 漫游信令记录

## 背景

当前冻结的 T12 schema 没有 5G 核心网 SBI 信令记录类型，也没有 SUPI/GPSI/PEI、PLMN、S-NSSAI、PDU Session、SM Context 等字段。`dp/proto/g5sbi` 为不阻塞协议模块开发，暂时使用 `0xE000` 起的模块私有 TLV 字段区间和独立二进制日志帧（`G5LT`），未修改 `dp/include/` 或 `schema/`。

## 建议变更

1. 在 T12 schema 中新增 `g5sbi` 或 `mobile_signal` 记录类型。
2. 正式分配以下字段或等价字段：
   - `interface_type`：N11/N16；
   - `message_type`：request/response；
   - `procedure`：create/update/release/retrieve/handover/N1N2 transfer；
   - `roaming_direction`：none/in/out/foreign；
   - `supi`、`gpsi`、`pei`；
   - `home_plmn`、`serving_plmn`；
   - `guami`、`dnn`、`snssai_sst`、`snssai_sd`；
   - `pdu_session_id`、`sm_context_ref`；
   - `ue_ip`、`ue_ipv6_prefix`、`ue_location`；
   - `rat_type`、`access_type`、`serving_nf_id`、`smf_uri`；
   - `http_status`、`cause`、`request_type`；
   - `n1_sm_msg_len`、`n2_sm_info_len`；
   - `user_key`、`user_node_id`、`roaming_basis`。
3. 明确该记录是否复用现有 `auth/basic` 类型，还是新增独立记录类型。
4. 明确用户节点表是否属于 dp/xdr 补充信息框架：节点 ID、用户身份与 UE IP 的映射需要可供会话话单关联。
5. 如需在实时链路解析 N11/N16，公共流水线还需要定义“TCP 重组后 TLS 解密字节流”的输入边界，或明确只支持核心网内明文镜像/测试回放。

## 影响

- `dp/proto/g5sbi`：将模块私有 TLV ID 替换为正式 schema 字段 ID。
- `dp/output`：正式 schema 冻结后可复用现有 JSON/syslog/Kafka 输出，不再写独立 `G5LT` 文件。
- `dp/xdr`：用户节点可作为方向、身份和 UE IP 补充信息来源。
- 控制面：需要配置本运营商 PLMN（MCC+MNC）以及 N11/N16 观察点选择。

## 当前过渡方案

模块内 `g5sbi_util.h` 固定私有 TLV 字段定义，`probe-g5sbi-replay` 输出 `G5LT` 二进制 TLV 和 `users.jsonl`。这不影响冻结接口，可独立验收、后续替换字段映射。
