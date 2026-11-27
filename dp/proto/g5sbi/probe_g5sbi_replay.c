#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "g5sbi_h2.h"

struct replay_output {
    FILE *tlv;
    unsigned records;
    bool write_failed;
};

static void usage(FILE *stream)
{
    fprintf(stream, "Usage: probe-g5sbi-replay --interface n11|n16 --plmn <mccmnc> "
                    "--c2s <h2-stream> --s2c <h2-stream> --tlv <out.tlv> --users <out.jsonl>\n"
                    "Input files must be decrypted, TCP-reassembled HTTP/2 byte streams.\n");
}

static uint8_t *read_file(const char *path, size_t *length)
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

static void write_tlv(void *user, const struct g5sbi_signal *signal, const uint8_t *frame,
                      size_t frame_len)
{
    struct replay_output *output = user;

    (void)signal;
    if (fwrite(frame, 1U, frame_len, output->tlv) == frame_len) {
        output->records++;
    } else {
        output->write_failed = true;
    }
}

static void json_escape(FILE *file, const char *text)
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

static void write_json_field(FILE *file, const char *name, const char *value, bool *first)
{
    if (value == NULL || value[0] == '\0') {
        return;
    }
    if (!*first) {
        fputc(',', file);
    }
    *first = false;
    json_escape(file, name);
    fputc(':', file);
    json_escape(file, value);
}

static FILE *open_private_output(const char *path, const char *mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    return fd < 0 ? NULL : fdopen(fd, mode);
}

static int write_users(const char *path, const struct g5sbi_user_table *table)
{
    FILE *file = open_private_output(path, "w");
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
        write_json_field(file, "key", node->key, &first);
        write_json_field(file, "supi", node->supi, &first);
        write_json_field(file, "gpsi", node->gpsi, &first);
        write_json_field(file, "pei", node->pei, &first);
        write_json_field(file, "home_plmn", node->home_plmn, &first);
        write_json_field(file, "serving_plmn", node->serving_plmn, &first);
        write_json_field(file, "guami", node->guami, &first);
        write_json_field(file, "dnn", node->dnn, &first);
        write_json_field(file, "ue_ip", node->ue_ip, &first);
        write_json_field(file, "ue_ipv6_prefix", node->ue_ipv6_prefix, &first);
        write_json_field(file, "sm_context_ref", node->sm_context_ref, &first);
        if (!first) {
            fputc(',', file);
        }
        fprintf(file, "\"node_id\":\"%llx\",\"first_seen_ns\":%llu,\"last_seen_ns\":%llu,",
                (unsigned long long)node->node_id, (unsigned long long)node->first_seen_ns,
                (unsigned long long)node->last_seen_ns);
        fprintf(file, "\"pdu_session_id\":%u,\"last_procedure\":\"%s\",\"roaming\":\"%s\"}\n",
                node->has_pdu_session_id ? node->pdu_session_id : 0U,
                g5sbi_procedure_name(node->last_procedure), g5sbi_roaming_name(node->roaming));
    }
    return fclose(file);
}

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
            usage(stdout);
            return 0;
        } else {
            usage(stderr);
            return 1;
        }
    }
    if (c2s_path == NULL || s2c_path == NULL || tlv_path == NULL || users_path == NULL ||
        interface_type == G5SBI_IF_UNKNOWN) {
        usage(stderr);
        return 1;
    }
    c2s = read_file(c2s_path, &c2s_len);
    s2c = read_file(s2c_path, &s2c_len);
    output.tlv = open_private_output(tlv_path, "wb");
    if (c2s == NULL || s2c == NULL || output.tlv == NULL) {
        fprintf(stderr, "Failed to open input or output file\n");
        goto out;
    }
    g5sbi_config_init(&config, plmn);
    observer = g5sbi_observer_new(&config, interface_type, 64U, 256U * 1024U);
    if (observer == NULL) {
        fprintf(stderr, "Failed to allocate observer\n");
        goto out;
    }
    if (g5sbi_observer_feed(observer, c2s, c2s_len, G5SBI_H2_CLIENT_TO_SERVER, 0U, write_tlv,
                            &output) != 0 ||
        g5sbi_observer_feed(observer, s2c, s2c_len, G5SBI_H2_SERVER_TO_CLIENT, 0U, write_tlv,
                            &output) != 0) {
        fprintf(stderr, "Failed to parse HTTP/2 stream\n");
        goto out;
    }
    if (fflush(output.tlv) != 0 || output.write_failed) {
        fprintf(stderr, "Failed to write TLV log\n");
        goto out;
    }
    if (write_users(users_path, g5sbi_observer_users(observer)) != 0) {
        fprintf(stderr, "Failed to write user nodes\n");
        goto out;
    }
    printf("records=%u users=%zu\n", output.records, g5sbi_observer_users(observer)->count);
    rc = 0;

out:
    if (output.tlv != NULL && fclose(output.tlv) != 0 && rc == 0) {
        fprintf(stderr, "Failed to close TLV log\n");
        rc = 1;
    }
    g5sbi_observer_free(observer);
    free(c2s);
    free(s2c);
    return rc;
}
