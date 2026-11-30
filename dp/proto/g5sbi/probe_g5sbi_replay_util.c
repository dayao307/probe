#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "g5sbi_h2_util.h"

struct replay_output {
    FILE *tlv;
    unsigned records;
    bool write_failed;
};

/**
 * 函数名称：g5sbi_replay_util_usage
 * 函数功能：输出命令行用法和输入文件格式说明。
 * 参数说明：
 *   [输入/输出] stream：输出流。
 */
static void g5sbi_replay_util_usage(FILE *stream)
{
    fprintf(stream, "Usage: probe-g5sbi-replay --interface n11|n16 --plmn <mccmnc> "
                    "--c2s <h2-stream> --s2c <h2-stream> --tlv <out.tlv> --users <out.jsonl>\n"
                    "Input files must be decrypted, TCP-reassembled HTTP/2 byte streams.\n");
}

/**
 * 函数名称：g5sbi_replay_util_read_file
 * 函数功能：完整读取二进制输入文件。
 * 参数说明：
 *   [输入] path：文件路径。
 *   [输入/输出] length：数据长度。
 */
static uint8_t *g5sbi_replay_util_read_file(const char *path, size_t *length)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data;
    long size;

    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0L, SEEK_END) != 0 || (size = ftell(file)) < 0 ||
        fseek(file, 0L, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    data = malloc((size_t)size + 1U);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    if (size > 0 && fread(data, 1U, (size_t)size, file) != (size_t)size) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *length = (size_t)size;
    return data;
}

/**
 * 函数名称：g5sbi_replay_util_write_tlv
 * 函数功能：把一条 TLV 帧写入日志并记录短写错误。
 * 参数说明：
 *   [输入/输出] user：回调上下文。
 *   [输入] signal：用户信令对象。
 *   [输入] frame：TLV 帧。
 *   [输入] frame_len：帧长度。
 */
static void g5sbi_replay_util_write_tlv(void *user, const struct g5sbi_signal *signal,
                                        const uint8_t *frame, size_t frame_len)
{
    struct replay_output *output = user;

    (void)signal;
    if (fwrite(frame, 1U, frame_len, output->tlv) == frame_len) {
        output->records++;
    } else {
        output->write_failed = true;
    }
}

/**
 * 函数名称：g5sbi_replay_util_json_escape
 * 函数功能：按 JSON 规则转义并输出字符串。
 * 参数说明：
 *   [输入/输出] file：输出文件。
 *   [输入] text：文本。
 */
static void g5sbi_replay_util_json_escape(FILE *file, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    fputc('"', file);
    while (*p != 0U) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', file);
            fputc(*p, file);
        } else if (*p >= 0x20U && *p < 0x7fU) {
            fputc(*p, file);
        } else {
            fprintf(file, "\\u%04x", *p);
        }
        p++;
    }
    fputc('"', file);
}

/**
 * 函数名称：g5sbi_replay_util_write_json_field
 * 函数功能：按需输出一个字符串 JSON 字段。
 * 参数说明：
 *   [输入/输出] file：输出文件。
 *   [输入] name：字段名。
 *   [输入] value：字段值。
 *   [输入/输出] first：是否首个字段。
 */
static void g5sbi_replay_util_write_json_field(FILE *file, const char *name, const char *value,
                                               bool *first)
{
    if (value == NULL || value[0] == '\0') {
        return;
    }
    if (!*first) {
        fputc(',', file);
    }
    *first = false;
    g5sbi_replay_util_json_escape(file, name);
    fputc(':', file);
    g5sbi_replay_util_json_escape(file, value);
}

/**
 * 函数名称：g5sbi_replay_util_open_private_output
 * 函数功能：以 0600 权限创建输出文件。
 * 参数说明：
 *   [输入] path：文件路径。
 *   [输入] mode：打开模式。
 */
static FILE *g5sbi_replay_util_open_private_output(const char *path, const char *mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    return fd < 0 ? NULL : fdopen(fd, mode);
}

/**
 * 函数名称：g5sbi_replay_util_write_users
 * 函数功能：把用户节点表导出为 JSON Lines。
 * 参数说明：
 *   [输入] path：文件路径。
 *   [输入] table：用户节点表。
 */
static int g5sbi_replay_util_write_users(const char *path, const struct g5sbi_user_table *table)
{
    FILE *file = g5sbi_replay_util_open_private_output(path, "w");
    size_t i;

    if (file == NULL) {
        return -1;
    }
    for (i = 0U; i < G5SBI_MAX_USERS; i++) {
        const struct g5sbi_user_node *node = &table->nodes[i];
        bool first = true;

        if (!node->used) {
            continue;
        }
        fputc('{', file);
        g5sbi_replay_util_write_json_field(file, "key", node->key, &first);
        g5sbi_replay_util_write_json_field(file, "supi", node->supi, &first);
        g5sbi_replay_util_write_json_field(file, "gpsi", node->gpsi, &first);
        g5sbi_replay_util_write_json_field(file, "pei", node->pei, &first);
        g5sbi_replay_util_write_json_field(file, "home_plmn", node->home_plmn, &first);
        g5sbi_replay_util_write_json_field(file, "serving_plmn", node->serving_plmn, &first);
        g5sbi_replay_util_write_json_field(file, "guami", node->guami, &first);
        g5sbi_replay_util_write_json_field(file, "dnn", node->dnn, &first);
        g5sbi_replay_util_write_json_field(file, "ue_ip", node->ue_ip, &first);
        g5sbi_replay_util_write_json_field(file, "ue_ipv6_prefix", node->ue_ipv6_prefix, &first);
        g5sbi_replay_util_write_json_field(file, "sm_context_ref", node->sm_context_ref, &first);
        if (!first) {
            fputc(',', file);
        }
        fprintf(file, "\"node_id\":\"%llx\",\"first_seen_ns\":%llu,\"last_seen_ns\":%llu,",
                (unsigned long long)node->node_id, (unsigned long long)node->first_seen_ns,
                (unsigned long long)node->last_seen_ns);
        fprintf(file, "\"pdu_session_id\":%u,\"last_procedure\":\"%s\",\"roaming\":\"%s\"}\n",
                node->has_pdu_session_id ? node->pdu_session_id : 0U,
                g5sbi_util_procedure_name(node->last_procedure),
                g5sbi_util_roaming_name(node->roaming));
    }
    return fclose(file);
}

/**
 * 函数名称：main（工具/框架固定入口，不能重命名）
 * 函数功能：解析命令行、回放双向 HTTP/2 流并输出 TLV 与用户节点。
 * 参数说明：[输入] argc：参数个数；[输入] argv：参数数组。
 */
int main(int argc, char **argv)
{
    const char *c2s_path = NULL;
    const char *s2c_path = NULL;
    const char *tlv_path = NULL;
    const char *users_path = NULL;
    const char *plmn = NULL;
    enum g5sbi_interface interface_type = G5SBI_IF_UNKNOWN;
    struct g5sbi_config config;
    struct g5sbi_observer *observer = NULL;
    struct replay_output output = {0};
    uint8_t *c2s = NULL;
    uint8_t *s2c = NULL;
    size_t c2s_len = 0U;
    size_t s2c_len = 0U;
    int rc = 1;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--interface") == 0 && i + 1 < argc) {
            const char *name = argv[++i];
            if (strcasecmp(name, "n11") == 0) {
                interface_type = G5SBI_IF_N11;
            } else if (strcasecmp(name, "n16") == 0) {
                interface_type = G5SBI_IF_N16;
            } else {
                interface_type = G5SBI_IF_UNKNOWN;
            }
        } else if (strcmp(argv[i], "--plmn") == 0 && i + 1 < argc) {
            plmn = argv[++i];
        } else if (strcmp(argv[i], "--c2s") == 0 && i + 1 < argc) {
            c2s_path = argv[++i];
        } else if (strcmp(argv[i], "--s2c") == 0 && i + 1 < argc) {
            s2c_path = argv[++i];
        } else if (strcmp(argv[i], "--tlv") == 0 && i + 1 < argc) {
            tlv_path = argv[++i];
        } else if (strcmp(argv[i], "--users") == 0 && i + 1 < argc) {
            users_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0) {
            g5sbi_replay_util_usage(stdout);
            return 0;
        } else {
            g5sbi_replay_util_usage(stderr);
            return 1;
        }
    }
    if (c2s_path == NULL || s2c_path == NULL || tlv_path == NULL || users_path == NULL ||
        interface_type == G5SBI_IF_UNKNOWN) {
        g5sbi_replay_util_usage(stderr);
        return 1;
    }
    c2s = g5sbi_replay_util_read_file(c2s_path, &c2s_len);
    s2c = g5sbi_replay_util_read_file(s2c_path, &s2c_len);
    output.tlv = g5sbi_replay_util_open_private_output(tlv_path, "wb");
    if (c2s == NULL || s2c == NULL || output.tlv == NULL) {
        fprintf(stderr, "Failed to open input or output file\n");
        goto out;
    }
    g5sbi_util_config_init(&config, plmn);
    observer = g5sbi_h2_util_observer_new(&config, interface_type, 64U, 256U * 1024U);
    if (observer == NULL) {
        fprintf(stderr, "Failed to allocate observer\n");
        goto out;
    }
    if (g5sbi_h2_util_observer_feed(observer, c2s, c2s_len, G5SBI_H2_CLIENT_TO_SERVER, 0U,
                                    g5sbi_replay_util_write_tlv, &output) != 0 ||
        g5sbi_h2_util_observer_feed(observer, s2c, s2c_len, G5SBI_H2_SERVER_TO_CLIENT, 0U,
                                    g5sbi_replay_util_write_tlv, &output) != 0) {
        fprintf(stderr, "Failed to parse HTTP/2 stream\n");
        goto out;
    }
    if (fflush(output.tlv) != 0 || output.write_failed) {
        fprintf(stderr, "Failed to write TLV log\n");
        goto out;
    }
    if (g5sbi_replay_util_write_users(users_path, g5sbi_h2_util_observer_users(observer)) != 0) {
        fprintf(stderr, "Failed to write user nodes\n");
        goto out;
    }
    printf("records=%u users=%zu\n", output.records, g5sbi_h2_util_observer_users(observer)->count);
    rc = 0;

out:
    if (output.tlv != NULL && fclose(output.tlv) != 0 && rc == 0) {
        fprintf(stderr, "Failed to close TLV log\n");
        rc = 1;
    }
    g5sbi_h2_util_observer_free(observer);
    free(c2s);
    free(s2c);
    return rc;
}
