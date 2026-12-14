#define _POSIX_C_SOURCE 200809L

#include "dp_ioc.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_byteorder.h>
#include <yyjson.h>

#include "dp_conf.h"
#include "event.h"
#include "gen/xdr_fields.h"

#define INTEL_META_LINE 16384U

struct intel_metadata {
    uint32_t id;
    uint8_t confidence;
    uint16_t source_len, threat_len;
    char source[256], threat[128];
};

struct service_intel {
    struct ioc_table *table;
    struct intel_metadata *metadata;
    uint32_t count;
};

static int compare_id(const void *left, const void *right)
{
    const struct intel_metadata *a = left, *b = right;
    return (a->id > b->id) - (a->id < b->id);
}

static bool read_text(yyjson_val *root, const char *name, char *text, size_t capacity,
                      uint16_t *length)
{
    yyjson_val *value = yyjson_obj_get(root, name);
    if (value == NULL) {
        return true;
    }
    const size_t n = yyjson_get_len(value);
    if (!yyjson_is_str(value) || n > capacity) {
        return false;
    }
    memcpy(text, yyjson_get_str(value), n);
    *length = (uint16_t)n;
    return true;
}

static bool metadata_line(const char *line, struct intel_metadata *out)
{
    yyjson_doc *doc = yyjson_read(line, strlen(line), 0U);
    yyjson_val *root = yyjson_doc_get_root(doc);
    yyjson_val *id = yyjson_obj_get(root, "id"), *confidence = yyjson_obj_get(root, "confidence");
    const uint64_t key = yyjson_get_uint(id), score = yyjson_get_uint(confidence);
    *out = (struct intel_metadata){0};
    const bool ok =
        yyjson_is_uint(id) && key != 0U && key <= IOC_ID_MAX && yyjson_is_uint(confidence) &&
        score <= 100U &&
        read_text(root, "source", out->source, sizeof(out->source), &out->source_len) &&
        read_text(root, "threat_type", out->threat, sizeof(out->threat), &out->threat_len);
    out->id = (uint32_t)key;
    out->confidence = (uint8_t)score;
    yyjson_doc_free(doc);
    return ok;
}

static bool read_metadata(struct service_intel *intel, const char *path)
{
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return false;
    }
    char line[INTEL_META_LINE];
    uint32_t i = 0U;
    for (; i < intel->count && fgets(line, sizeof(line), file) != NULL; ++i) {
        const size_t len = strlen(line);
        if ((len == sizeof(line) - 1U && line[len - 1U] != '\n') ||
            !metadata_line(line, &intel->metadata[i])) {
            break;
        }
    }
    const bool ok = i == intel->count && fgetc(file) == EOF && !ferror(file);
    (void)fclose(file);
    if (!ok) {
        return false;
    }
    qsort(intel->metadata, intel->count, sizeof(*intel->metadata), compare_id);
    for (i = 1U; i < intel->count; ++i) {
        if (intel->metadata[i - 1U].id == intel->metadata[i].id) {
            return false;
        }
    }
    return true;
}

struct service_intel *service_intel_open(const char *directory, int socket_id)
{
    struct service_intel *intel = calloc(1U, sizeof(*intel));
    if (intel == NULL) {
        return NULL;
    }
    char path[DP_CONF_PATH_MAX + 32U];
    struct ioc_load_stats stats;
    int n = snprintf(path, sizeof(path), "%s/ioc.pioc", directory);
    if (n < 0 || (size_t)n >= sizeof(path) ||
        ioc_load_file(path, socket_id, &intel->table, &stats) != 0) {
        service_intel_close(intel);
        return NULL;
    }
    intel->count = stats.loaded;
    intel->metadata = calloc(RTE_MAX(intel->count, 1U), sizeof(*intel->metadata));
    n = snprintf(path, sizeof(path), "%s/ioc.meta.jsonl", directory);
    if (intel->metadata == NULL || n < 0 || (size_t)n >= sizeof(path) ||
        !read_metadata(intel, path)) {
        service_intel_close(intel);
        return NULL;
    }
    return intel;
}

void service_intel_close(struct service_intel *intel)
{
    if (intel != NULL) {
        ioc_destroy(intel->table);
        free(intel->metadata);
        free(intel);
    }
}

const struct ioc_table *service_intel_table(const struct service_intel *intel)
{
    return intel == NULL ? NULL : intel->table;
}

size_t service_intel_alert(const struct service_intel *intel, const struct pkt_meta *meta,
                           enum ioc_hit_site site, const struct ioc_key *key, uint32_t id,
                           uint64_t session, uint32_t seq, uint64_t time, uint16_t lcore,
                           uint16_t flags, uint8_t *event, size_t capacity)
{
    static const char *const sites[] = {"IOC source IP", "IOC destination IP", "IOC field"};
    char ip[INET6_ADDRSTRLEN];
    const uint8_t *indicator = key->data;
    uint32_t length = key->length;
    if (site != IOC_HIT_FIELD) {
        if (inet_ntop(key->kind == IOC_IPV4 ? AF_INET : AF_INET6, key->data, ip, sizeof(ip)) ==
            NULL) {
            return 0U;
        }
        indicator = (const uint8_t *)ip;
        length = (uint32_t)strlen(ip);
    }
    const struct intel_metadata match = {.id = id};
    const struct intel_metadata *md =
        bsearch(&match, intel->metadata, intel->count, sizeof(*md), compare_id);
    if (md == NULL || capacity < DP_EVENT_HEADER_SIZE) {
        return 0U;
    }
    const uint32_t sid = rte_cpu_to_le_32(id), txn = rte_cpu_to_le_32(seq);
    const uint64_t ts = rte_cpu_to_le_64(time);
    struct dp_event_tlv fields[14] = {
        {DP_XDR_ALERT_FIELD_TS, sizeof(ts), (const uint8_t *)&ts},
        {DP_XDR_ALERT_FIELD_TXN_SEQ, sizeof(txn), (const uint8_t *)&txn},
        {DP_XDR_ALERT_FIELD_RULE_ID, sizeof(sid), (const uint8_t *)&sid},
        {DP_XDR_ALERT_FIELD_RULE_NAME, (uint16_t)strlen(sites[site]), (const uint8_t *)sites[site]},
        {DP_XDR_ALERT_FIELD_CONFIDENCE, 1U, &md->confidence},
    };
    size_t n = 5U;
    if (length <= 2048U) {
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_IOC, (uint16_t)length, indicator};
    }
    if (md->source_len != 0U) {
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_IOC_SOURCE, md->source_len,
                                            (const uint8_t *)md->source};
    }
    fields[n++] = (struct dp_event_tlv){
        DP_XDR_ALERT_FIELD_CATEGORY, md->threat_len == 0U ? 3U : md->threat_len,
        (const uint8_t *)(md->threat_len == 0U ? "ioc" : md->threat)};
    uint16_t ingress = 0U, sport = 0U, dport = 0U;
    if (meta != NULL) {
        const bool ipv4 = meta->key.ip_version == 4U;
        ingress = rte_cpu_to_le_16(meta->port_id);
        sport = rte_cpu_to_le_16(rte_be_to_cpu_16(meta->key.src_port));
        dport = rte_cpu_to_le_16(rte_be_to_cpu_16(meta->key.dst_port));
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_INGRESS_PORT, sizeof(ingress),
                                            (const uint8_t *)&ingress};
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_SRC_IP, ipv4 ? 4U : 16U,
                                            ipv4 ? (const uint8_t *)&meta->key.address.ipv4.src
                                                 : meta->key.address.ipv6.src};
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_DST_IP, ipv4 ? 4U : 16U,
                                            ipv4 ? (const uint8_t *)&meta->key.address.ipv4.dst
                                                 : meta->key.address.ipv6.dst};
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_SRC_PORT, sizeof(sport),
                                            (const uint8_t *)&sport};
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_DST_PORT, sizeof(dport),
                                            (const uint8_t *)&dport};
        fields[n++] = (struct dp_event_tlv){DP_XDR_ALERT_FIELD_PROTO, 1U, &meta->key.l4_proto};
    }
    size_t body;
    if (dp_event_tlvs_encode(event + DP_EVENT_HEADER_SIZE, capacity - DP_EVENT_HEADER_SIZE, fields,
                             n, &body) != DP_EVENT_OK) {
        return 0U;
    }
    const struct dp_event_header hdr = {.magic = DP_EVENT_MAGIC,
                                        .version = DP_EVENT_VERSION,
                                        .type = DP_EVENT_ALERT,
                                        .length = (uint32_t)(body + DP_EVENT_HEADER_SIZE),
                                        .lcore_id = lcore,
                                        .flags = flags,
                                        .tsc = meta == NULL ? 0U : meta->timestamp_tsc,
                                        .session_id = session};
    return dp_event_header_encode(event, &hdr) == DP_EVENT_OK ? hdr.length : 0U;
}
