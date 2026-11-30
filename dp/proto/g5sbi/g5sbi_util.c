#include "g5sbi_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <yyjson.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/**
 * 函数名称：g5sbi_util_copy_text
 * 函数功能：安全复制字符串并保证 NUL 终止，空源字符串不覆盖目标。
 * 参数说明：
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输入] src：源字符串。
 */
static void g5sbi_util_copy_text(char *dst, size_t capacity, const char *src)
{
    size_t len;

    if (dst == NULL || capacity == 0U || src == NULL || src[0] == '\0') {
        return;
    }
    len = strlen(src);
    if (len >= capacity) {
        len = capacity - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/**
 * 函数名称：g5sbi_util_json_scalar_text
 * 函数功能：把 JSON 字符串、数字或布尔标量转换为文本。
 * 参数说明：
 *   [输入] value：JSON 标量值。
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static bool g5sbi_util_json_scalar_text(yyjson_val *value, char *dst, size_t capacity)
{
    if (value == NULL || dst == NULL || capacity == 0U) {
        return false;
    }
    if (yyjson_is_str(value)) {
        g5sbi_util_copy_text(dst, capacity, yyjson_get_str(value));
        return dst[0] != '\0';
    }
    if (yyjson_is_uint(value)) {
        (void)snprintf(dst, capacity, "%llu", (unsigned long long)yyjson_get_uint(value));
        return true;
    }
    if (yyjson_is_sint(value)) {
        (void)snprintf(dst, capacity, "%lld", (long long)yyjson_get_sint(value));
        return true;
    }
    if (yyjson_is_bool(value)) {
        g5sbi_util_copy_text(dst, capacity, yyjson_get_bool(value) ? "true" : "false");
        return true;
    }
    return false;
}

/**
 * 函数名称：g5sbi_util_json_copy_key
 * 函数功能：按字段名读取 JSON 标量并转换为文本。
 * 参数说明：
 *   [输入] root：JSON 根对象。
 *   [输入] key：用户键或 JSON 字段名。
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static bool g5sbi_util_json_copy_key(yyjson_val *root, const char *key, char *dst, size_t capacity)
{
    return g5sbi_util_json_scalar_text(yyjson_obj_get(root, key), dst, capacity);
}

/**
 * 函数名称：g5sbi_util_copy_plmn
 * 函数功能：从 JSON PLMN 对象拼接 MCC 与 MNC。
 * 参数说明：
 *   [输入] plmn：JSON PLMN 对象。
 *   [输出] dst：目标缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_util_copy_plmn(yyjson_val *plmn, char *dst, size_t capacity)
{
    char mcc[8] = {0};
    char mnc[8] = {0};

    if (plmn == NULL || dst == NULL || capacity == 0U) {
        return;
    }
    (void)g5sbi_util_json_copy_key(plmn, "mcc", mcc, sizeof(mcc));
    (void)g5sbi_util_json_copy_key(plmn, "mnc", mnc, sizeof(mnc));
    if (mcc[0] != '\0' && mnc[0] != '\0') {
        (void)snprintf(dst, capacity, "%s%s", mcc, mnc);
    }
}

/**
 * 函数名称：g5sbi_util_derive_home_plmn
 * 函数功能：根据 SUPI、服务 PLMN 和本地配置推导归属 PLMN。
 * 参数说明：
 *   [输入] supi：用户 SUPI。
 *   [输入] serving_plmn：服务 PLMN。
 *   [输入] config：解析配置。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_util_derive_home_plmn(const char *supi, const char *serving_plmn,
                                        const struct g5sbi_config *config, char *output,
                                        size_t capacity)
{
    const char *digits = NULL;
    size_t prefix_len = 6U;
    size_t i;

    if (output == NULL || capacity == 0U || supi == NULL) {
        return;
    }
    if (strncmp(supi, "imsi-", 5U) == 0) {
        digits = supi + 5U;
    }
    if (digits == NULL || !isdigit((unsigned char)digits[0])) {
        return;
    }
    if (config != NULL && config->home_plmn[0] != '\0') {
        size_t home_len = strlen(config->home_plmn);
        if (home_len >= 5U && home_len <= 6U && strncmp(digits, config->home_plmn, home_len) == 0) {
            g5sbi_util_copy_text(output, capacity, config->home_plmn);
            return;
        }
    }
    if (serving_plmn != NULL && (strlen(serving_plmn) == 5U || strlen(serving_plmn) == 6U) &&
        strncmp(digits, serving_plmn, 3U) == 0) {
        prefix_len = strlen(serving_plmn);
    }
    for (i = 0U; i < prefix_len; i++) {
        if (!isdigit((unsigned char)digits[i])) {
            return;
        }
    }
    if (prefix_len >= capacity) {
        prefix_len = capacity - 1U;
    }
    memcpy(output, digits, prefix_len);
    output[prefix_len] = '\0';
}

/**
 * 函数名称：g5sbi_util_extract_sm_context_ref
 * 函数功能：从 SM Context 或 PDU Session URI 提取会话引用。
 * 参数说明：
 *   [输入] path：文件或 URI 路径。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_util_extract_sm_context_ref(const char *path, char *output, size_t capacity)
{
    const char *anchor;
    const char *end;

    if (output == NULL || capacity == 0U || path == NULL) {
        return;
    }
    anchor = strstr(path, "/sm-contexts/");
    if (anchor == NULL) {
        anchor = strstr(path, "/pdu-sessions/");
    }
    if (anchor == NULL) {
        return;
    }
    anchor = strchr(anchor + 1, '/');
    if (anchor == NULL) {
        return;
    }
    anchor++;
    end = strchr(anchor, '/');
    if (end == NULL) {
        end = anchor + strlen(anchor);
    }
    if (end > anchor) {
        size_t len = (size_t)(end - anchor);
        if (len >= capacity) {
            len = capacity - 1U;
        }
        memcpy(output, anchor, len);
        output[len] = '\0';
    }
}

/**
 * 函数名称：g5sbi_util_extract_guami
 * 函数功能：从 JSON 中提取并格式化 GUAMI。
 * 参数说明：
 *   [输入] root：JSON 根对象。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_util_extract_guami(yyjson_val *root, char *output, size_t capacity)
{
    yyjson_val *guami = yyjson_obj_get(root, "guami");
    char plmn[G5SBI_MAX_PLMN] = {0};
    char amf_id[32] = {0};

    if (guami == NULL) {
        return;
    }
    g5sbi_util_copy_plmn(yyjson_obj_get(guami, "plmnId"), plmn, sizeof(plmn));
    (void)g5sbi_util_json_copy_key(guami, "amfId", amf_id, sizeof(amf_id));
    if (plmn[0] != '\0' && amf_id[0] != '\0') {
        (void)snprintf(output, capacity, "%s-%s", plmn, amf_id);
    }
}

/**
 * 函数名称：g5sbi_util_extract_ue_location
 * 函数功能：从 JSON 位置对象提取 PLMN、TAC 与小区标识。
 * 参数说明：
 *   [输入] root：JSON 根对象。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 */
static void g5sbi_util_extract_ue_location(yyjson_val *root, char *output, size_t capacity)
{
    yyjson_val *location = yyjson_obj_get(root, "ueLocation");
    yyjson_val *nr;
    yyjson_val *tai;
    char plmn[G5SBI_MAX_PLMN] = {0};
    char tac[32] = {0};
    char cell[80] = {0};

    if (location == NULL) {
        return;
    }
    nr = yyjson_obj_get(location, "nrLocation");
    if (nr == NULL) {
        nr = yyjson_obj_get(location, "eutraLocation");
    }
    if (nr == NULL) {
        return;
    }
    tai = yyjson_obj_get(nr, "tai");
    g5sbi_util_copy_plmn(yyjson_obj_get(tai, "plmnId"), plmn, sizeof(plmn));
    (void)g5sbi_util_json_copy_key(tai, "tac", tac, sizeof(tac));
    if (!g5sbi_util_json_copy_key(nr, "nrCellId", cell, sizeof(cell))) {
        yyjson_val *ncgi = yyjson_obj_get(nr, "ncgi");
        yyjson_val *ecgi = yyjson_obj_get(nr, "ecgi");
        if (ncgi != NULL) {
            (void)g5sbi_util_json_copy_key(ncgi, "nrCellId", cell, sizeof(cell));
        } else if (ecgi != NULL) {
            (void)g5sbi_util_json_copy_key(ecgi, "eutraCellId", cell, sizeof(cell));
        }
    }
    if (plmn[0] != '\0' || tac[0] != '\0' || cell[0] != '\0') {
        (void)snprintf(output, capacity, "plmn=%s,tac=%s,cell=%s", plmn, tac, cell);
    }
}

/**
 * 函数名称：g5sbi_util_extract_pdu_address
 * 函数功能：提取 UE IPv4、IPv6 地址或 IPv6 前缀。
 * 参数说明：
 *   [输入] root：JSON 根对象。
 *   [输出] output：输出对象或缓冲区。
 */
static void g5sbi_util_extract_pdu_address(yyjson_val *root, struct g5sbi_signal *output)
{
    yyjson_val *address = yyjson_obj_get(root, "pduAddress");
    yyjson_val *ip;

    if (address == NULL) {
        return;
    }
    ip = yyjson_obj_get(address, "pduIp");
    if (yyjson_is_str(ip)) {
        g5sbi_util_copy_text(output->ue_ip, sizeof(output->ue_ip), yyjson_get_str(ip));
    } else if (ip != NULL) {
        if (!g5sbi_util_json_copy_key(ip, "ipv4", output->ue_ip, sizeof(output->ue_ip))) {
            (void)g5sbi_util_json_copy_key(ip, "ipv6", output->ue_ip, sizeof(output->ue_ip));
        }
    }
    (void)g5sbi_util_json_copy_key(address, "pduIpv6Prefix", output->ue_ipv6_prefix,
                                   sizeof(output->ue_ipv6_prefix));
}

/**
 * 函数名称：g5sbi_util_json_binary_hint_len
 * 函数功能：估计 JSON 中 N1/N2 容器或 contentId 的长度。
 * 参数说明：
 *   [输入] root：JSON 根对象。
 *   [输入] key：用户键或 JSON 字段名。
 */
static size_t g5sbi_util_json_binary_hint_len(yyjson_val *root, const char *key)
{
    yyjson_val *value = yyjson_obj_get(root, key);
    yyjson_val *content;

    if (value == NULL) {
        return 0U;
    }
    if (yyjson_is_str(value)) {
        return strlen(yyjson_get_str(value));
    }
    if (yyjson_is_obj(value)) {
        content = yyjson_obj_get(value, "content");
        if (yyjson_is_str(content)) {
            return strlen(yyjson_get_str(content));
        }
        content = yyjson_obj_get(value, "contentId");
        if (yyjson_is_str(content)) {
            return strlen(yyjson_get_str(content));
        }
    }
    return 0U;
}

/**
 * 函数名称：g5sbi_util_infer_procedure
 * 函数功能：按 HTTP 方法、URI 和 JSON 特征推断信令流程。
 * 参数说明：
 *   [输入] method：HTTP 方法。
 *   [输入] path：文件或 URI 路径。
 *   [输入] root：JSON 根对象。
 */
static uint8_t g5sbi_util_infer_procedure(const char *method, const char *path, yyjson_val *root)
{
    bool post = method != NULL && strcasecmp(method, "POST") == 0;
    bool put = method != NULL && strcasecmp(method, "PUT") == 0;

    if (path != NULL) {
        if (strstr(path, "/n1-n2-messages") != NULL || strstr(path, "/n1n2-messages") != NULL) {
            return G5SBI_PROC_N1N2_MESSAGE_TRANSFER;
        }
        if (strstr(path, "/sm-contexts") != NULL) {
            if (strstr(path, "/modify") != NULL) {
                if (yyjson_obj_get(root, "hoState") != NULL ||
                    yyjson_obj_get(root, "targetId") != NULL) {
                    return G5SBI_PROC_HANDOVER_UPDATE;
                }
                return G5SBI_PROC_UPDATE_SM_CONTEXT;
            }
            if (strstr(path, "/release") != NULL) {
                return G5SBI_PROC_RELEASE_SM_CONTEXT;
            }
            if (strstr(path, "/retrieve") != NULL) {
                return G5SBI_PROC_RETRIEVE_SM_CONTEXT;
            }
            if (post) {
                return G5SBI_PROC_CREATE_SM_CONTEXT;
            }
        }
        if (strstr(path, "/pdu-sessions") != NULL) {
            if (strstr(path, "/modify") != NULL) {
                return G5SBI_PROC_UPDATE_SM_CONTEXT;
            }
            if (strstr(path, "/release") != NULL) {
                return G5SBI_PROC_RELEASE_SM_CONTEXT;
            }
        }
        if (strstr(path, "/ue-contexts") != NULL && (post || put)) {
            return G5SBI_PROC_CREATE_UE_CONTEXT;
        }
    }
    if (yyjson_obj_get(root, "hoState") != NULL || yyjson_obj_get(root, "targetId") != NULL) {
        return G5SBI_PROC_HANDOVER_UPDATE;
    }
    if (yyjson_obj_get(root, "supi") != NULL && yyjson_obj_get(root, "pduSessionId") != NULL &&
        yyjson_obj_get(root, "dnn") != NULL) {
        return G5SBI_PROC_CREATE_SM_CONTEXT;
    }
    return G5SBI_PROC_UNKNOWN;
}

/**
 * 函数名称：g5sbi_util_classify_roaming
 * 函数功能：按归属、服务和本地 PLMN 判定漫游方向并记录依据。
 * 参数说明：
 *   [输入/输出] signal：用户信令关联对象。
 *   [输入] config：解析配置。
 */
static void g5sbi_util_classify_roaming(struct g5sbi_signal *signal,
                                        const struct g5sbi_config *config)
{
    const char *local = config != NULL ? config->home_plmn : "";
    bool infer = config == NULL || config->infer_local_by_interface;

    signal->roaming = G5SBI_ROAMING_UNKNOWN;
    if (signal->home_plmn[0] == '\0' || signal->serving_plmn[0] == '\0') {
        g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                             "missing home or serving PLMN");
        return;
    }
    if (strcmp(signal->home_plmn, signal->serving_plmn) == 0) {
        signal->roaming = G5SBI_ROAMING_NONE;
        g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                             "home PLMN equals serving PLMN");
        return;
    }
    if (local != NULL && local[0] != '\0') {
        if (strcmp(signal->serving_plmn, local) == 0) {
            signal->roaming = G5SBI_ROAMING_IN;
            (void)snprintf(signal->roaming_basis, sizeof(signal->roaming_basis),
                           "foreign home PLMN %s served by local PLMN %s", signal->home_plmn,
                           signal->serving_plmn);
            return;
        }
        if (strcmp(signal->home_plmn, local) == 0) {
            signal->roaming = G5SBI_ROAMING_OUT;
            (void)snprintf(signal->roaming_basis, sizeof(signal->roaming_basis),
                           "local home PLMN %s served by visited PLMN %s", signal->home_plmn,
                           signal->serving_plmn);
            return;
        }
        signal->roaming = G5SBI_ROAMING_FOREIGN;
        g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                             "neither PLMN is the configured local PLMN");
        return;
    }
    if (infer && signal->interface_type == G5SBI_IF_N11) {
        signal->roaming = G5SBI_ROAMING_IN;
        g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                             "inferred roam-in on N11: serving PLMN differs from SUPI home PLMN");
        return;
    }
    if (infer && signal->interface_type == G5SBI_IF_N16) {
        signal->roaming = G5SBI_ROAMING_OUT;
        g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                             "inferred roam-out on N16: home and serving PLMN differ");
        return;
    }
    g5sbi_util_copy_text(signal->roaming_basis, sizeof(signal->roaming_basis),
                         "home and serving PLMN differ but local PLMN is unknown");
}

/**
 * 函数名称：g5sbi_util_choose_user_key
 * 函数功能：按 SUPI、GPSI、PEI、SM Context 优先级选择用户键。
 * 参数说明：
 *   [输入/输出] signal：用户信令关联对象。
 */
static void g5sbi_util_choose_user_key(struct g5sbi_signal *signal)
{
    if (signal->supi[0] != '\0') {
        g5sbi_util_copy_text(signal->user_key, sizeof(signal->user_key), signal->supi);
    } else if (signal->gpsi[0] != '\0') {
        g5sbi_util_copy_text(signal->user_key, sizeof(signal->user_key), signal->gpsi);
    } else if (signal->pei[0] != '\0') {
        g5sbi_util_copy_text(signal->user_key, sizeof(signal->user_key), signal->pei);
    } else if (signal->sm_context_ref[0] != '\0') {
        g5sbi_util_copy_text(signal->user_key, sizeof(signal->user_key), "smctx:");
        g5sbi_util_copy_text(signal->user_key + strlen(signal->user_key),
                             sizeof(signal->user_key) - strlen(signal->user_key),
                             signal->sm_context_ref);
    }
}

/**
 * 函数名称：g5sbi_util_config_init
 * 函数功能：初始化解析配置并设置本地 PLMN。
 * 参数说明：
 *   [输入/输出] config：解析配置。
 *   [输入] home_plmn：本地运营商 MCC+MNC。
 */
void g5sbi_util_config_init(struct g5sbi_config *config, const char *home_plmn)
{
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    g5sbi_util_copy_text(config->home_plmn, sizeof(config->home_plmn), home_plmn);
    config->infer_local_by_interface = true;
}

/**
 * 函数名称：g5sbi_util_find_bytes
 * 函数功能：在字节缓冲区中查找指定字节序列。
 * 参数说明：
 *   [输入] haystack：待搜索字节区。
 *   [输入] haystack_len：待搜索区长度。
 *   [输入] needle：待查找字节序列。
 *   [输入] needle_len：查找序列长度。
 */
static const uint8_t *g5sbi_util_find_bytes(const uint8_t *haystack, size_t haystack_len,
                                            const uint8_t *needle, size_t needle_len)
{
    size_t i;

    if (needle_len == 0U || haystack_len < needle_len) {
        return NULL;
    }
    for (i = 0U; i + needle_len <= haystack_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return haystack + i;
        }
    }
    return NULL;
}

/**
 * 函数名称：g5sbi_util_multipart_boundary_repeats
 * 函数功能：判断候选 boundary 行是否在后续 multipart 内容中重复出现。
 * 参数说明：
 *   [输入] candidate：候选 boundary 起始位置。
 *   [输入] end：报文结束位置。
 */
static bool g5sbi_util_multipart_boundary_repeats(const uint8_t *candidate, const uint8_t *end)
{
    const uint8_t *line_end;
    const uint8_t *search;
    size_t line_len;

    line_end =
        g5sbi_util_find_bytes(candidate, (size_t)(end - candidate), (const uint8_t *)"\r\n", 2U);
    if (line_end == NULL) {
        return false;
    }
    line_len = (size_t)(line_end - candidate);
    if (line_len <= 2U) {
        return false;
    }
    for (search = line_end + 2U; search + line_len <= end; search++) {
        if (search[-2] == '\r' && search[-1] == '\n' && memcmp(search, candidate, line_len) == 0) {
            return true;
        }
    }
    return false;
}

/**
 * 函数名称：g5sbi_util_multipart_input
 * 函数功能：跳过 MIME 前言并定位首个重复出现的 multipart boundary。
 * 参数说明：
 *   [输入] body：报文字节内容。
 *   [输入] body_len：报文字节长度。
 *   [输入] out：输出指针。
 *   [输出] out_len：输出长度。
 */
static bool g5sbi_util_multipart_input(const uint8_t *body, size_t body_len, const uint8_t **out,
                                       size_t *out_len)
{
    const uint8_t *end = body + body_len;
    const uint8_t *candidate = NULL;
    const uint8_t *fallback = NULL;
    const uint8_t *search = body;

    if (body_len >= 2U && body[0] == '-' && body[1] == '-') {
        candidate = body;
    }
    while (candidate != NULL || search + 4U <= end) {
        const uint8_t *found;

        if (candidate != NULL) {
            if (fallback == NULL) {
                fallback = candidate;
            }
            if (g5sbi_util_multipart_boundary_repeats(candidate, end)) {
                *out = candidate;
                *out_len = (size_t)(end - candidate);
                return true;
            }
            search = candidate + 2U;
        }
        found =
            g5sbi_util_find_bytes(search, (size_t)(end - search), (const uint8_t *)"\r\n--", 4U);
        if (found == NULL) {
            break;
        }
        candidate = found + 2U;
    }
    if (fallback != NULL) {
        *out = fallback;
        *out_len = (size_t)(end - fallback);
        return true;
    }
    return false;
}

/**
 * 函数名称：g5sbi_util_locate_json_object
 * 函数功能：在字节流中定位第一个完整 JSON 对象。
 * 参数说明：
 *   [输入] body：报文字节内容。
 *   [输入] body_len：报文字节长度。
 *   [输入/输出] offset：偏移量。
 *   [输入/输出] length：长度或数据长度。
 */
static bool g5sbi_util_locate_json_object(const uint8_t *body, size_t body_len, size_t *offset,
                                          size_t *length)
{
    size_t start;

    for (start = 0U; start < body_len; start++) {
        size_t depth = 0U;
        size_t i;
        bool in_string = false;
        bool escaped = false;

        if (body[start] != '{') {
            continue;
        }
        for (i = start; i < body_len; i++) {
            uint8_t c = body[i];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    in_string = false;
                }
                continue;
            }
            if (c == '"') {
                in_string = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}' && depth > 0U) {
                depth--;
                if (depth == 0U) {
                    *offset = start;
                    *length = i - start + 1U;
                    return true;
                }
            }
        }
    }
    return false;
}

/**
 * 函数名称：g5sbi_util_multipart_content_id
 * 函数功能：匹配 multipart part 头中的 Content-Id。
 * 参数说明：
 *   [输入] headers：multipart part 头。
 *   [输入] headers_len：part 头长度。
 *   [输入] wanted：期望的 Content-Id。
 *   [输出] found：发现的 Content-Id。
 *   [输入] capacity：目标缓冲区容量。
 */
static bool g5sbi_util_multipart_content_id(const uint8_t *headers, size_t headers_len,
                                            const char *wanted, char *found, size_t capacity)
{
    const char *key = "content-id:";
    size_t i;

    for (i = 0U; i + strlen(key) <= headers_len; i++) {
        size_t j;
        size_t end;
        size_t len;
        if (strncasecmp((const char *)headers + i, key, strlen(key)) != 0 ||
            (i != 0U && headers[i - 1U] != '\n')) {
            continue;
        }
        j = i + strlen(key);
        while (j < headers_len && (headers[j] == ' ' || headers[j] == '\t')) {
            j++;
        }
        end = j;
        while (end < headers_len && headers[end] != '\r' && headers[end] != '\n') {
            end++;
        }
        while (end > j && (headers[end - 1U] == ' ' || headers[end - 1U] == '\t')) {
            end--;
        }
        if (end > j && headers[j] == '<' && headers[end - 1U] == '>') {
            j++;
            end--;
        }
        len = end - j;
        if (len >= capacity) {
            len = capacity - 1U;
        }
        memcpy(found, headers + j, len);
        found[len] = '\0';
        return wanted != NULL && strcmp(found, wanted) == 0;
    }
    return false;
}

/**
 * 函数名称：g5sbi_util_multipart_part_len
 * 函数功能：按 Content-Id 计算 multipart 二进制 part 长度。
 * 参数说明：
 *   [输入] body：报文字节内容。
 *   [输入] body_len：报文字节长度。
 *   [输入] content_id：multipart Content-Id。
 */
static size_t g5sbi_util_multipart_part_len(const uint8_t *body, size_t body_len,
                                            const char *content_id)
{
    static const uint8_t header_end[] = "\r\n\r\n";
    const uint8_t *line_end;
    const uint8_t *boundary_end;
    size_t boundary_len;
    const uint8_t *part;

    if (content_id == NULL || content_id[0] == '\0' ||
        !g5sbi_util_multipart_input(body, body_len, &body, &body_len) || body_len < 4U) {
        return 0U;
    }
    line_end = g5sbi_util_find_bytes(body, body_len, (const uint8_t *)"\r\n", 2U);
    if (line_end == NULL) {
        return 0U;
    }
    boundary_len = (size_t)(line_end - body);
    part = line_end + 2U;
    while (part < body + body_len) {
        const uint8_t *headers_end = g5sbi_util_find_bytes(part, (size_t)(body + body_len - part),
                                                           header_end, sizeof(header_end) - 1U);
        const uint8_t *content;
        const uint8_t *next;
        char found[128] = {0};
        size_t len;

        if (headers_end == NULL) {
            return 0U;
        }
        content = headers_end + 4U;
        next =
            g5sbi_util_find_bytes(content, (size_t)(body + body_len - content), body, boundary_len);
        if (next == NULL) {
            return 0U;
        }
        len = (size_t)(next - content);
        if (len >= 2U && content[len - 2U] == '\r' && content[len - 1U] == '\n') {
            len -= 2U;
        }
        if (g5sbi_util_multipart_content_id(part, (size_t)(headers_end - part), content_id, found,
                                            sizeof(found))) {
            return len;
        }
        boundary_end = g5sbi_util_find_bytes(next + boundary_len,
                                             (size_t)(body + body_len - next - boundary_len),
                                             (const uint8_t *)"\r\n", 2U);
        if (boundary_end == NULL) {
            return 0U;
        }
        part = boundary_end + 2U;
    }
    return 0U;
}

/**
 * 函数名称：g5sbi_util_multipart_binary_len
 * 函数功能：解析 JSON contentId 并测量对应 multipart 容器长度。
 * 参数说明：
 *   [输入] body：报文字节内容。
 *   [输入] body_len：报文字节长度。
 *   [输入] root：JSON 根对象。
 *   [输入] key：用户键或 JSON 字段名。
 */
static size_t g5sbi_util_multipart_binary_len(const uint8_t *body, size_t body_len,
                                              yyjson_val *root, const char *key)
{
    yyjson_val *value = yyjson_obj_get(root, key);
    yyjson_val *id;
    const char *text;

    if (!yyjson_is_obj(value)) {
        return 0U;
    }
    id = yyjson_obj_get(value, "contentId");
    if (!yyjson_is_str(id)) {
        return 0U;
    }
    text = yyjson_get_str(id);
    if (text[0] == '<' && strlen(text) > 2U && text[strlen(text) - 1U] == '>') {
        char inner[128];
        g5sbi_util_copy_text(inner, sizeof(inner), text + 1);
        inner[strlen(inner) - 1U] = '\0';
        text = inner;
        return g5sbi_util_multipart_part_len(body, body_len, text);
    }
    return g5sbi_util_multipart_part_len(body, body_len, text);
}

/**
 * 函数名称：g5sbi_util_parse_json
 * 函数功能：解析 SBI JSON/multipart 报文并提取用户信令关联字段。
 * 参数说明：
 *   [输入] interface_type：N11/N16 接口类型。
 *   [输入] message_type：请求或响应类型。
 *   [输入] method：HTTP 方法。
 *   [输入] path：文件或 URI 路径。
 *   [输入] body：报文字节内容。
 *   [输入] body_len：报文字节长度。
 *   [输入] config：解析配置。
 *   [输出] output：输出对象或缓冲区。
 */
int g5sbi_util_parse_json(enum g5sbi_interface interface_type, enum g5sbi_message_type message_type,
                          const char *method, const char *path, const uint8_t *body,
                          size_t body_len, const struct g5sbi_config *config,
                          struct g5sbi_signal *output)
{
    yyjson_doc *doc;
    yyjson_val *root;
    yyjson_val *snssai;
    yyjson_val *serving_network;
    char pdu_session[32] = {0};

    if (output == NULL || body == NULL || body_len == 0U || body_len > 1024U * 1024U) {
        return -1;
    }
    memset(output, 0, sizeof(*output));
    output->interface_type = (uint8_t)interface_type;
    output->message_type = (uint8_t)message_type;
    g5sbi_util_copy_text(output->method, sizeof(output->method), method);
    g5sbi_util_copy_text(output->path, sizeof(output->path), path);

    doc = yyjson_read((const char *)body, body_len, 0);
    if (doc == NULL) {
        size_t json_offset = 0U;
        size_t json_len = 0U;
        const uint8_t *mime = body;
        size_t mime_len = body_len;
        if (!g5sbi_util_multipart_input(body, body_len, &mime, &mime_len) ||
            !g5sbi_util_locate_json_object(mime, mime_len, &json_offset, &json_len)) {
            return -1;
        }
        doc = yyjson_read((const char *)mime + json_offset, json_len, 0);
        if (doc == NULL) {
            return -1;
        }
    }
    root = yyjson_doc_get_root(doc);
    if (!yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return -1;
    }

    output->procedure = g5sbi_util_infer_procedure(method, path, root);
    (void)g5sbi_util_json_copy_key(root, "supi", output->supi, sizeof(output->supi));
    (void)g5sbi_util_json_copy_key(root, "gpsi", output->gpsi, sizeof(output->gpsi));
    (void)g5sbi_util_json_copy_key(root, "pei", output->pei, sizeof(output->pei));
    (void)g5sbi_util_json_copy_key(root, "dnn", output->dnn, sizeof(output->dnn));
    (void)g5sbi_util_json_copy_key(root, "cause", output->cause, sizeof(output->cause));
    (void)g5sbi_util_json_copy_key(root, "requestType", output->request_type,
                                   sizeof(output->request_type));
    (void)g5sbi_util_json_copy_key(root, "ratType", output->rat_type, sizeof(output->rat_type));
    (void)g5sbi_util_json_copy_key(root, "anType", output->access_type,
                                   sizeof(output->access_type));
    (void)g5sbi_util_json_copy_key(root, "servingNfId", output->serving_nf_id,
                                   sizeof(output->serving_nf_id));
    if (!g5sbi_util_json_copy_key(root, "hSmfUri", output->smf_uri, sizeof(output->smf_uri))) {
        (void)g5sbi_util_json_copy_key(root, "smfUri", output->smf_uri, sizeof(output->smf_uri));
    }
    if (g5sbi_util_json_copy_key(root, "pduSessionId", pdu_session, sizeof(pdu_session))) {
        unsigned long value = strtoul(pdu_session, NULL, 10);
        if (value <= UINT16_MAX) {
            output->pdu_session_id = (uint16_t)value;
            output->has_pdu_session_id = true;
        }
    }
    snssai = yyjson_obj_get(root, "sNssai");
    if (snssai == NULL) {
        snssai = yyjson_obj_get(root, "hplmnSnssai");
    }
    if (snssai != NULL) {
        (void)g5sbi_util_json_copy_key(snssai, "sst", output->snssai_sst,
                                       sizeof(output->snssai_sst));
        (void)g5sbi_util_json_copy_key(snssai, "sd", output->snssai_sd, sizeof(output->snssai_sd));
    }
    serving_network = yyjson_obj_get(root, "servingNetwork");
    g5sbi_util_copy_plmn(serving_network, output->serving_plmn, sizeof(output->serving_plmn));
    g5sbi_util_extract_guami(root, output->guami, sizeof(output->guami));
    g5sbi_util_extract_ue_location(root, output->ue_location, sizeof(output->ue_location));
    g5sbi_util_extract_pdu_address(root, output);
    {
        yyjson_val *ue_context = yyjson_obj_get(root, "ueContext");
        if (yyjson_is_obj(ue_context)) {
            if (output->supi[0] == '\0') {
                (void)g5sbi_util_json_copy_key(ue_context, "supi", output->supi,
                                               sizeof(output->supi));
            }
            if (output->gpsi[0] == '\0') {
                (void)g5sbi_util_json_copy_key(ue_context, "gpsi", output->gpsi,
                                               sizeof(output->gpsi));
            }
            if (output->pei[0] == '\0') {
                (void)g5sbi_util_json_copy_key(ue_context, "pei", output->pei, sizeof(output->pei));
            }
            if (output->serving_plmn[0] == '\0') {
                g5sbi_util_copy_plmn(yyjson_obj_get(ue_context, "servingNetwork"),
                                     output->serving_plmn, sizeof(output->serving_plmn));
            }
        }
    }
    g5sbi_util_derive_home_plmn(output->supi, output->serving_plmn, config, output->home_plmn,
                                sizeof(output->home_plmn));
    g5sbi_util_extract_sm_context_ref(path, output->sm_context_ref, sizeof(output->sm_context_ref));
    if (output->sm_context_ref[0] == '\0') {
        (void)g5sbi_util_json_copy_key(root, "smContextRef", output->sm_context_ref,
                                       sizeof(output->sm_context_ref));
    }
    output->n1_sm_msg_len = (uint32_t)g5sbi_util_json_binary_hint_len(root, "n1SmMsg");
    if (output->n1_sm_msg_len == 0U) {
        output->n1_sm_msg_len = (uint32_t)g5sbi_util_json_binary_hint_len(root, "n1Info");
    }
    output->n2_sm_info_len = (uint32_t)g5sbi_util_json_binary_hint_len(root, "n2SmInfo");
    if (output->n2_sm_info_len == 0U) {
        output->n2_sm_info_len = (uint32_t)g5sbi_util_json_binary_hint_len(root, "n2Info");
    }
    {
        size_t multipart_len = g5sbi_util_multipart_binary_len(body, body_len, root, "n1SmMsg");
        if (multipart_len == 0U) {
            multipart_len = g5sbi_util_multipart_binary_len(body, body_len, root, "n1Info");
        }
        if (multipart_len != 0U) {
            output->n1_sm_msg_len = (uint32_t)multipart_len;
        }
        multipart_len = g5sbi_util_multipart_binary_len(body, body_len, root, "n2SmInfo");
        if (multipart_len == 0U) {
            multipart_len = g5sbi_util_multipart_binary_len(body, body_len, root, "n2Info");
        }
        if (multipart_len != 0U) {
            output->n2_sm_info_len = (uint32_t)multipart_len;
        }
    }
    g5sbi_util_classify_roaming(output, config);
    g5sbi_util_choose_user_key(output);
    yyjson_doc_free(doc);
    return message_type == G5SBI_MSG_REQUEST && output->procedure == G5SBI_PROC_UNKNOWN &&
                   output->user_key[0] == '\0'
               ? -1
               : 0;
}

/**
 * 函数名称：g5sbi_util_fnv1a64
 * 函数功能：计算字符串的 FNV-1a 64 位散列并避免返回零。
 * 参数说明：
 *   [输入] text：待转义文本。
 */
static uint64_t g5sbi_util_fnv1a64(const char *text)
{
    uint64_t hash = UINT64_C(1469598103934665603);
    const uint8_t *p = (const uint8_t *)text;

    while (*p != 0U) {
        hash ^= *p++;
        hash *= UINT64_C(1099511628211);
    }
    return hash == 0U ? 1U : hash;
}

/**
 * 函数名称：g5sbi_util_user_table_init
 * 函数功能：初始化固定容量用户节点表。
 * 参数说明：
 *   [输入/输出] table：用户节点表。
 */
void g5sbi_util_user_table_init(struct g5sbi_user_table *table)
{
    if (table != NULL) {
        memset(table, 0, sizeof(*table));
    }
}

/**
 * 函数名称：g5sbi_util_find_node
 * 函数功能：按用户键在线性表中查找节点。
 * 参数说明：
 *   [输入/输出] table：用户节点表。
 *   [输入] key：用户键或 JSON 字段名。
 */
static struct g5sbi_user_node *g5sbi_util_find_node(struct g5sbi_user_table *table, const char *key)
{
    size_t i;

    for (i = 0U; i < G5SBI_MAX_USERS; i++) {
        if (table->nodes[i].used && strcmp(table->nodes[i].key, key) == 0) {
            return &table->nodes[i];
        }
    }
    return NULL;
}

/**
 * 函数名称：g5sbi_util_user_table_find
 * 函数功能：按键查找只读用户节点。
 * 参数说明：
 *   [输入] table：用户节点表。
 *   [输入] key：用户键或 JSON 字段名。
 */
const struct g5sbi_user_node *g5sbi_util_user_table_find(const struct g5sbi_user_table *table,
                                                         const char *key)
{
    size_t i;

    if (table == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0U; i < G5SBI_MAX_USERS; i++) {
        if (table->nodes[i].used && strcmp(table->nodes[i].key, key) == 0) {
            return &table->nodes[i];
        }
    }
    return NULL;
}

/**
 * 函数名称：g5sbi_util_user_table_find_context
 * 函数功能：按 SM Context 引用查找只读用户节点。
 * 参数说明：
 *   [输入] table：用户节点表。
 *   [输入] sm_context_ref：SM Context 会话引用。
 */
const struct g5sbi_user_node *
g5sbi_util_user_table_find_context(const struct g5sbi_user_table *table, const char *sm_context_ref)
{
    size_t i;

    if (table == NULL || sm_context_ref == NULL || sm_context_ref[0] == '\0') {
        return NULL;
    }
    for (i = 0U; i < G5SBI_MAX_USERS; i++) {
        if (table->nodes[i].used && strcmp(table->nodes[i].sm_context_ref, sm_context_ref) == 0) {
            return &table->nodes[i];
        }
    }
    return NULL;
}

/**
 * 函数名称：g5sbi_util_user_table_upsert
 * 函数功能：创建或更新用户节点，满表时淘汰最久未用节点。
 * 参数说明：
 *   [输入/输出] table：用户节点表。
 *   [输入/输出] signal：用户信令关联对象。
 *   [输入] ts_ns：纳秒时间戳。
 */
struct g5sbi_user_node *g5sbi_util_user_table_upsert(struct g5sbi_user_table *table,
                                                     struct g5sbi_signal *signal, uint64_t ts_ns)
{
    struct g5sbi_user_node *node;
    size_t i;

    if (table == NULL || signal == NULL || signal->user_key[0] == '\0') {
        return NULL;
    }
    node = g5sbi_util_find_node(table, signal->user_key);
    if (node == NULL) {
        bool reuse = table->count >= G5SBI_MAX_USERS;
        uint64_t oldest = UINT64_MAX;

        if (!reuse) {
            for (i = 0U; i < G5SBI_MAX_USERS; i++) {
                if (!table->nodes[i].used) {
                    node = &table->nodes[i];
                    break;
                }
            }
        } else {
            for (i = 0U; i < G5SBI_MAX_USERS; i++) {
                if (table->nodes[i].used && table->nodes[i].last_seen_ns < oldest) {
                    oldest = table->nodes[i].last_seen_ns;
                    node = &table->nodes[i];
                }
            }
        }
        if (node == NULL) {
            return NULL;
        }
        memset(node, 0, sizeof(*node));
        node->used = true;
        node->node_id = g5sbi_util_fnv1a64(signal->user_key);
        g5sbi_util_copy_text(node->key, sizeof(node->key), signal->user_key);
        node->first_seen_ns = ts_ns;
        if (!reuse) {
            table->count++;
        }
    }
    node->last_seen_ns = ts_ns;
    node->last_procedure = signal->procedure;
    node->roaming = signal->roaming;
    if (signal->procedure < ARRAY_LEN(node->procedure_seen)) {
        node->procedure_seen[signal->procedure]++;
    }
    g5sbi_util_copy_text(node->supi, sizeof(node->supi), signal->supi);
    g5sbi_util_copy_text(node->gpsi, sizeof(node->gpsi), signal->gpsi);
    g5sbi_util_copy_text(node->pei, sizeof(node->pei), signal->pei);
    g5sbi_util_copy_text(node->home_plmn, sizeof(node->home_plmn), signal->home_plmn);
    g5sbi_util_copy_text(node->serving_plmn, sizeof(node->serving_plmn), signal->serving_plmn);
    g5sbi_util_copy_text(node->guami, sizeof(node->guami), signal->guami);
    g5sbi_util_copy_text(node->dnn, sizeof(node->dnn), signal->dnn);
    g5sbi_util_copy_text(node->ue_ip, sizeof(node->ue_ip), signal->ue_ip);
    g5sbi_util_copy_text(node->ue_ipv6_prefix, sizeof(node->ue_ipv6_prefix),
                         signal->ue_ipv6_prefix);
    g5sbi_util_copy_text(node->sm_context_ref, sizeof(node->sm_context_ref),
                         signal->sm_context_ref);
    if (signal->has_pdu_session_id) {
        node->pdu_session_id = signal->pdu_session_id;
        node->has_pdu_session_id = true;
    }
    signal->user_node_id = node->node_id;
    return node;
}

/**
 * 函数名称：g5sbi_util_put_u16le
 * 函数功能：按小端序写入 16 位整数。
 * 参数说明：
 *   [输入] output：输出对象或缓冲区。
 *   [输入] value：JSON 标量值。
 */
static void g5sbi_util_put_u16le(uint8_t output[2], uint16_t value)
{
    output[0] = (uint8_t)value;
    output[1] = (uint8_t)(value >> 8U);
}

/**
 * 函数名称：g5sbi_util_put_u32le
 * 函数功能：按小端序写入 32 位整数。
 * 参数说明：
 *   [输入] output：输出对象或缓冲区。
 *   [输入] value：JSON 标量值。
 */
static void g5sbi_util_put_u32le(uint8_t output[4], uint32_t value)
{
    output[0] = (uint8_t)value;
    output[1] = (uint8_t)(value >> 8U);
    output[2] = (uint8_t)(value >> 16U);
    output[3] = (uint8_t)(value >> 24U);
}

/**
 * 函数名称：g5sbi_util_put_u64le
 * 函数功能：按小端序写入 64 位整数。
 * 参数说明：
 *   [输入] output：输出对象或缓冲区。
 *   [输入] value：JSON 标量值。
 */
static void g5sbi_util_put_u64le(uint8_t output[8], uint64_t value)
{
    size_t i;

    for (i = 0U; i < 8U; i++) {
        output[i] = (uint8_t)(value >> (i * 8U));
    }
}

/**
 * 函数名称：g5sbi_util_add_scalar_tlvs
 * 函数功能：添加接口、流程、漫游和状态等标量 TLV 字段。
 * 参数说明：
 *   [输入] s：用户信令关联对象。
 *   [输入/输出] tlvs：TLV 数组。
 *   [输入/输出] count：TLV 数量。
 *   [输入] interface_u8：接口类型小端字节。
 *   [输入] msg_u8：消息类型小端字节。
 *   [输入] proc_u8：信令流程小端字节。
 *   [输入] roaming_u8：漫游方向小端字节。
 *   [输入] status_le：HTTP 状态码小端字节。
 *   [输入] pdu_le：PDU Session ID 小端字节。
 *   [输入] node_le：用户节点 ID 小端字节。
 *   [输入] n1_le：N1 容器长度小端字节。
 *   [输入] n2_le：N2 容器长度小端字节。
 */
static void g5sbi_util_add_scalar_tlvs(const struct g5sbi_signal *s, struct dp_event_tlv *tlvs,
                                       size_t *count, const uint8_t *interface_u8,
                                       const uint8_t *msg_u8, const uint8_t *proc_u8,
                                       const uint8_t *roaming_u8, const uint8_t status_le[2],
                                       const uint8_t pdu_le[2], const uint8_t node_le[8],
                                       const uint8_t n1_le[4], const uint8_t n2_le[4])
{
    tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_INTERFACE, 1U, interface_u8};
    tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_MESSAGE_TYPE, 1U, msg_u8};
    tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_PROCEDURE, 1U, proc_u8};
    tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_ROAMING, 1U, roaming_u8};
    if (s->http_status != 0U) {
        tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_HTTP_STATUS, 2U, status_le};
    }
    if (s->has_pdu_session_id) {
        tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_PDU_SESSION_ID, 2U, pdu_le};
    }
    if (s->user_node_id != 0U) {
        tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_USER_NODE_ID, 8U, node_le};
    }
    if (s->n1_sm_msg_len != 0U) {
        tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_N1_SM_MSG_LEN, 4U, n1_le};
    }
    if (s->n2_sm_info_len != 0U) {
        tlvs[(*count)++] = (struct dp_event_tlv){G5SBI_TLV_N2_SM_INFO_LEN, 4U, n2_le};
    }
}

/**
 * 函数名称：g5sbi_util_add_string_tlv
 * 函数功能：在容量允许时添加一个字符串 TLV 字段。
 * 参数说明：
 *   [输入/输出] tlvs：TLV 数组。
 *   [输入/输出] count：TLV 数量。
 *   [输入] field：TLV 字段编号。
 *   [输入] value：JSON 标量值。
 */
static void g5sbi_util_add_string_tlv(struct dp_event_tlv *tlvs, size_t *count, uint16_t field,
                                      const char *value)
{
    if (value != NULL && value[0] != '\0') {
        tlvs[(*count)++] =
            (struct dp_event_tlv){field, (uint16_t)strlen(value), (const uint8_t *)value};
    }
}

/**
 * 函数名称：g5sbi_util_encode_tlvs
 * 函数功能：把用户信令字段编码到现有 TLV 数组。
 * 参数说明：
 *   [输入] signal：用户信令关联对象。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输出] written：实际写入字节数。
 */
int g5sbi_util_encode_tlvs(const struct g5sbi_signal *signal, uint8_t *output, size_t capacity,
                           size_t *written)
{
    struct dp_event_tlv tlvs[40];
    size_t count = 0U;
    uint8_t interface_u8;
    uint8_t msg_u8;
    uint8_t proc_u8;
    uint8_t roaming_u8;
    uint8_t status_le[2] = {0};
    uint8_t pdu_le[2] = {0};
    uint8_t node_le[8] = {0};
    uint8_t n1_le[4] = {0};
    uint8_t n2_le[4] = {0};
    enum dp_event_status status;

    if (signal == NULL || output == NULL || written == NULL) {
        return -1;
    }
    interface_u8 = signal->interface_type;
    msg_u8 = signal->message_type;
    proc_u8 = signal->procedure;
    roaming_u8 = signal->roaming;
    g5sbi_util_put_u16le(status_le, signal->http_status);
    g5sbi_util_put_u16le(pdu_le, signal->pdu_session_id);
    g5sbi_util_put_u64le(node_le, signal->user_node_id);
    g5sbi_util_put_u32le(n1_le, signal->n1_sm_msg_len);
    g5sbi_util_put_u32le(n2_le, signal->n2_sm_info_len);

    g5sbi_util_add_scalar_tlvs(signal, tlvs, &count, &interface_u8, &msg_u8, &proc_u8, &roaming_u8,
                               status_le, pdu_le, node_le, n1_le, n2_le);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_METHOD, signal->method);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_PATH, signal->path);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SUPI, signal->supi);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_GPSI, signal->gpsi);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_PEI, signal->pei);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_HOME_PLMN, signal->home_plmn);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SERVING_PLMN, signal->serving_plmn);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_GUAMI, signal->guami);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_DNN, signal->dnn);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SNSSAI_SST, signal->snssai_sst);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SNSSAI_SD, signal->snssai_sd);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SM_CONTEXT_REF, signal->sm_context_ref);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_UE_LOCATION, signal->ue_location);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_UE_IP, signal->ue_ip);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_UE_IPV6_PREFIX, signal->ue_ipv6_prefix);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_CAUSE, signal->cause);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_REQUEST_TYPE, signal->request_type);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_RAT_TYPE, signal->rat_type);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_ACCESS_TYPE, signal->access_type);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SERVING_NF_ID, signal->serving_nf_id);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_SMF_URI, signal->smf_uri);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_USER_KEY, signal->user_key);
    g5sbi_util_add_string_tlv(tlvs, &count, G5SBI_TLV_ROAMING_BASIS, signal->roaming_basis);

    status = dp_event_tlvs_encode(output, capacity, tlvs, count, written);
    return status == DP_EVENT_OK ? 0 : -1;
}

/**
 * 函数名称：g5sbi_util_encode_tlv_frame
 * 函数功能：编码带 G5LT 头的完整二进制 TLV 日志帧。
 * 参数说明：
 *   [输入] signal：用户信令关联对象。
 *   [输入] ts_ns：纳秒时间戳。
 *   [输出] output：输出对象或缓冲区。
 *   [输入] capacity：目标缓冲区容量。
 *   [输出] written：实际写入字节数。
 */
int g5sbi_util_encode_tlv_frame(const struct g5sbi_signal *signal, uint64_t ts_ns, uint8_t *output,
                                size_t capacity, size_t *written)
{
    size_t payload_len = 0U;
    uint8_t *payload;

    if (output == NULL || written == NULL || capacity < G5SBI_TLVLOG_HEADER_SIZE) {
        return -1;
    }
    payload = output + G5SBI_TLVLOG_HEADER_SIZE;
    if (g5sbi_util_encode_tlvs(signal, payload, capacity - G5SBI_TLVLOG_HEADER_SIZE,
                               &payload_len) != 0 ||
        payload_len > UINT16_MAX) {
        return -1;
    }
    g5sbi_util_put_u32le(output, G5SBI_TLVLOG_MAGIC);
    g5sbi_util_put_u16le(output + 4U, G5SBI_TLVLOG_VERSION);
    g5sbi_util_put_u16le(output + 6U, (uint16_t)payload_len);
    g5sbi_util_put_u64le(output + 8U, ts_ns);
    *written = G5SBI_TLVLOG_HEADER_SIZE + payload_len;
    return 0;
}

/**
 * 函数名称：g5sbi_util_interface_name
 * 函数功能：返回接口类型枚举的字符串名称。
 * 参数说明：
 *   [输入] interface_type：N11/N16 接口类型。
 */
const char *g5sbi_util_interface_name(uint8_t interface_type)
{
    switch ((enum g5sbi_interface)interface_type) {
    case G5SBI_IF_N11:
        return "N11";
    case G5SBI_IF_N16:
        return "N16";
    default:
        return "unknown";
    }
}

/**
 * 函数名称：g5sbi_util_procedure_name
 * 函数功能：返回信令流程枚举的字符串名称。
 * 参数说明：
 *   [输入] procedure：信令流程枚举。
 */
const char *g5sbi_util_procedure_name(uint8_t procedure)
{
    switch ((enum g5sbi_procedure)procedure) {
    case G5SBI_PROC_CREATE_SM_CONTEXT:
        return "create-sm-context";
    case G5SBI_PROC_UPDATE_SM_CONTEXT:
        return "update-sm-context";
    case G5SBI_PROC_RELEASE_SM_CONTEXT:
        return "release-sm-context";
    case G5SBI_PROC_RETRIEVE_SM_CONTEXT:
        return "retrieve-sm-context";
    case G5SBI_PROC_CREATE_UE_CONTEXT:
        return "create-ue-context";
    case G5SBI_PROC_N1N2_MESSAGE_TRANSFER:
        return "n1n2-message-transfer";
    case G5SBI_PROC_HANDOVER_UPDATE:
        return "handover-update";
    default:
        return "unknown";
    }
}

/**
 * 函数名称：g5sbi_util_roaming_name
 * 函数功能：返回漫游方向枚举的字符串名称。
 * 参数说明：
 *   [输入] roaming：漫游方向枚举。
 */
const char *g5sbi_util_roaming_name(uint8_t roaming)
{
    switch ((enum g5sbi_roaming)roaming) {
    case G5SBI_ROAMING_NONE:
        return "non-roaming";
    case G5SBI_ROAMING_IN:
        return "roam-in";
    case G5SBI_ROAMING_OUT:
        return "roam-out";
    case G5SBI_ROAMING_FOREIGN:
        return "foreign-roaming";
    default:
        return "unknown";
    }
}
