#ifndef PROBE_G5SBI_H
#define PROBE_G5SBI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "event.h"

#define G5SBI_MAX_PLMN 8U
#define G5SBI_MAX_ID 96U
#define G5SBI_MAX_URI 256U
#define G5SBI_MAX_PATH 256U
#define G5SBI_MAX_TEXT 192U
#define G5SBI_MAX_USERS 1024U
#define G5SBI_TLV_BASE UINT16_C(0xE000)
#define G5SBI_TLVLOG_MAGIC UINT32_C(0x544C3547) /* bytes: G5LT */
#define G5SBI_TLVLOG_VERSION 1U
#define G5SBI_TLVLOG_HEADER_SIZE 16U
#define G5SBI_TLVLOG_MAX_PAYLOAD (DP_EVENT_MAX_BYTES - DP_EVENT_HEADER_SIZE)

/* N11/N16 观察点。 / N11/N16 observation point. */
enum g5sbi_interface {
    G5SBI_IF_UNKNOWN = 0,
    G5SBI_IF_N11 = 1,
    G5SBI_IF_N16 = 2,
};

/* SBI 报文方向。 / SBI message direction. */
enum g5sbi_message_type {
    G5SBI_MSG_UNKNOWN = 0,
    G5SBI_MSG_REQUEST = 1,
    G5SBI_MSG_RESPONSE = 2,
};

/* 识别的 Nsmf/Namf 信令流程。 / Identified Nsmf/Namf signalling procedure. */
enum g5sbi_procedure {
    G5SBI_PROC_UNKNOWN = 0,
    G5SBI_PROC_CREATE_SM_CONTEXT = 1,
    G5SBI_PROC_UPDATE_SM_CONTEXT = 2,
    G5SBI_PROC_RELEASE_SM_CONTEXT = 3,
    G5SBI_PROC_RETRIEVE_SM_CONTEXT = 4,
    G5SBI_PROC_CREATE_UE_CONTEXT = 5,
    G5SBI_PROC_N1N2_MESSAGE_TRANSFER = 6,
    G5SBI_PROC_HANDOVER_UPDATE = 7,
};

/* 漫游方向判定。 / Roaming-direction decision. */
enum g5sbi_roaming {
    G5SBI_ROAMING_UNKNOWN = 0,
    G5SBI_ROAMING_NONE = 1,
    G5SBI_ROAMING_IN = 2,
    G5SBI_ROAMING_OUT = 3,
    G5SBI_ROAMING_FOREIGN = 4,
};

/* 模块私有 TLV 字段；高位区间避免占用冻结 XDR 字段。 / Module-private TLV fields; high IDs avoid
 * frozen XDR IDs. */
enum g5sbi_tlv_field {
    G5SBI_TLV_INTERFACE = G5SBI_TLV_BASE,
    G5SBI_TLV_MESSAGE_TYPE,
    G5SBI_TLV_PROCEDURE,
    G5SBI_TLV_ROAMING,
    G5SBI_TLV_HTTP_STATUS,
    G5SBI_TLV_METHOD,
    G5SBI_TLV_PATH,
    G5SBI_TLV_SUPI,
    G5SBI_TLV_GPSI,
    G5SBI_TLV_PEI,
    G5SBI_TLV_HOME_PLMN,
    G5SBI_TLV_SERVING_PLMN,
    G5SBI_TLV_GUAMI,
    G5SBI_TLV_DNN,
    G5SBI_TLV_SNSSAI_SST,
    G5SBI_TLV_SNSSAI_SD,
    G5SBI_TLV_PDU_SESSION_ID,
    G5SBI_TLV_SM_CONTEXT_REF,
    G5SBI_TLV_UE_LOCATION,
    G5SBI_TLV_CAUSE,
    G5SBI_TLV_REQUEST_TYPE,
    G5SBI_TLV_RAT_TYPE,
    G5SBI_TLV_ACCESS_TYPE,
    G5SBI_TLV_SERVING_NF_ID,
    G5SBI_TLV_SMF_URI,
    G5SBI_TLV_USER_KEY,
    G5SBI_TLV_USER_NODE_ID,
    G5SBI_TLV_ROAMING_BASIS,
    G5SBI_TLV_N1_SM_MSG_LEN,
    G5SBI_TLV_N2_SM_INFO_LEN,
    G5SBI_TLV_UE_IP,
    G5SBI_TLV_UE_IPV6_PREFIX,
};

/* 解析配置；home_plmn 是本运营商 MCC+MNC。 / Parser configuration; home_plmn is the local operator
 * MCC+MNC. */
struct g5sbi_config {
    char home_plmn[G5SBI_MAX_PLMN];
    bool infer_local_by_interface;
};

/* 提取后的用户信令关联信息。 / Extracted user-signalling correlation information. */
struct g5sbi_signal {
    uint8_t interface_type;
    uint8_t message_type;
    uint8_t procedure;
    uint8_t roaming;
    uint16_t http_status;
    uint16_t pdu_session_id;
    uint32_t n1_sm_msg_len;
    uint32_t n2_sm_info_len;
    uint64_t user_node_id;
    bool has_pdu_session_id;
    char method[8];
    char path[G5SBI_MAX_PATH];
    char supi[G5SBI_MAX_ID];
    char gpsi[G5SBI_MAX_ID];
    char pei[G5SBI_MAX_ID];
    char home_plmn[G5SBI_MAX_PLMN];
    char serving_plmn[G5SBI_MAX_PLMN];
    char guami[G5SBI_MAX_ID];
    char dnn[G5SBI_MAX_ID];
    char snssai_sst[8];
    char snssai_sd[16];
    char sm_context_ref[G5SBI_MAX_ID];
    char ue_location[G5SBI_MAX_TEXT];
    char ue_ip[64];
    char ue_ipv6_prefix[96];
    char cause[64];
    char request_type[32];
    char rat_type[32];
    char access_type[32];
    char serving_nf_id[G5SBI_MAX_ID];
    char smf_uri[G5SBI_MAX_URI];
    char user_key[G5SBI_MAX_ID];
    char roaming_basis[G5SBI_MAX_TEXT];
};

/* 用户节点：跨信令流程聚合同一用户的身份与最新会话锚点。 / User node aggregating identity and
 * latest session anchors across procedures. */
struct g5sbi_user_node {
    bool used;
    uint64_t node_id;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    uint32_t procedure_seen[8];
    char key[G5SBI_MAX_ID];
    char supi[G5SBI_MAX_ID];
    char gpsi[G5SBI_MAX_ID];
    char pei[G5SBI_MAX_ID];
    char home_plmn[G5SBI_MAX_PLMN];
    char serving_plmn[G5SBI_MAX_PLMN];
    char guami[G5SBI_MAX_ID];
    char dnn[G5SBI_MAX_ID];
    char ue_ip[64];
    char ue_ipv6_prefix[96];
    char sm_context_ref[G5SBI_MAX_ID];
    uint16_t pdu_session_id;
    bool has_pdu_session_id;
    uint8_t last_procedure;
    uint8_t roaming;
};

/* 固定容量用户节点表，Worker 内使用、无锁。 / Fixed-capacity lockless user-node table for one
 * Worker. */
struct g5sbi_user_table {
    struct g5sbi_user_node nodes[G5SBI_MAX_USERS];
    size_t count;
};

void g5sbi_config_init(struct g5sbi_config *config, const char *home_plmn);
int g5sbi_parse_json(enum g5sbi_interface interface_type, enum g5sbi_message_type message_type,
                     const char *method, const char *path, const uint8_t *body, size_t body_len,
                     const struct g5sbi_config *config, struct g5sbi_signal *output);
void g5sbi_user_table_init(struct g5sbi_user_table *table);
struct g5sbi_user_node *g5sbi_user_table_upsert(struct g5sbi_user_table *table,
                                                struct g5sbi_signal *signal, uint64_t ts_ns);
const struct g5sbi_user_node *g5sbi_user_table_find(const struct g5sbi_user_table *table,
                                                    const char *key);
const struct g5sbi_user_node *g5sbi_user_table_find_context(const struct g5sbi_user_table *table,
                                                            const char *sm_context_ref);
int g5sbi_encode_tlvs(const struct g5sbi_signal *signal, uint8_t *output, size_t capacity,
                      size_t *written);
int g5sbi_encode_tlv_frame(const struct g5sbi_signal *signal, uint64_t ts_ns, uint8_t *output,
                           size_t capacity, size_t *written);
const char *g5sbi_interface_name(uint8_t interface_type);
const char *g5sbi_procedure_name(uint8_t procedure);
const char *g5sbi_roaming_name(uint8_t roaming);

#endif
