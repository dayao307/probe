#include "xdr_internal.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include <yyjson.h>

#include "gen/xdr_fields.h"

#define MASK_ALL_DIRECTIONS UINT32_C(15)
#define JSON_LIMIT (6U * DP_EVENT_MAX_BYTES + 8192U)
#define QUALITY_PERIOD 1000U
#define ID_LIMIT 256U

struct kind_desc {
    const char *name;
    const struct dp_xdr_field_desc *fields;
    size_t count;
    uint16_t type;
    const char *quality_key;
};

#define KIND(lower, upper, type, key)                                                              \
    [DP_XDR_##upper] = {#lower, dp_xdr_##lower##_fields, DP_XDR_##upper##_FIELD_COUNT, type, key}
static const struct kind_desc kinds[] = {
    KIND(session, SESSION, DP_EVENT_SESSION, "src_ip"),
    KIND(http, HTTP, DP_EVENT_XDR, "http_host"),
    KIND(dns, DNS, DP_EVENT_XDR, "dns_qname"),
    KIND(tls, TLS, DP_EVENT_XDR, "tls_sni"),
    KIND(quic, QUIC, DP_EVENT_XDR, "quic_sni"),
    KIND(mail, MAIL, DP_EVENT_XDR, "mail_from"),
    KIND(ftp, FTP, DP_EVENT_XDR, "ftp_event"),
    KIND(smb, SMB, DP_EVENT_XDR, "smb_share"),
    KIND(remote, REMOTE, DP_EVENT_XDR, "remote_proto"),
    KIND(db, DB, DP_EVENT_XDR, "db_sql"),
    KIND(auth, AUTH, DP_EVENT_XDR, "auth_user"),
    KIND(dhcp, DHCP, DP_EVENT_XDR, "dhcp_client_mac"),
    KIND(basic, BASIC, DP_EVENT_XDR, "basic_proto"),
    KIND(file, FILE, DP_EVENT_FILE, "file_name"),
    KIND(alert, ALERT, DP_EVENT_ALERT, "rule_id"),
};
#undef KIND
_Static_assert(RTE_DIM(kinds) == DP_XDR_KIND_COUNT, "record kind descriptors");

struct dp_xdr {
    uint64_t sequence;
    dp_xdr_write_fn write;
    void *arg;
    struct dp_xdr_tables *tables;
    struct dp_xdr_policy policy;
    struct dp_xdr_identity identity;
    uint16_t reader_slot;
    uint64_t invalid;
    uint64_t finals;
    struct dp_xdr_stats stats[DP_XDR_KIND_COUNT];
} __rte_cache_aligned;

struct record_state {
    yyjson_val *root;
    struct dp_xdr_network src;
    struct dp_xdr_network dst;
    const char *app;
    enum dp_xdr_kind kind;
    enum dp_xdr_direction direction;
    uint32_t txn_seq;
    uint32_t interim_seq;
    bool final;
    bool remote_snapshot;
    bool file_ioc;
    bool associated;
    const char *counter_mode;
    const char *user[2], *asset[2], *geo[2], *category;
};

static bool valid_text(const char *text, size_t max)
{
    return text != NULL && text[0] != '\0' && strnlen(text, max + 1U) <= max;
}

bool dp_xdr_identity_init(struct dp_xdr_identity *identity, const char *device_id)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t random[DP_XDR_BOOT_LENGTH / 2U];
    if (identity == NULL || !valid_text(device_id, sizeof(identity->device_id) - 1U) ||
        getrandom(random, sizeof(random), 0U) != (ssize_t)sizeof(random)) {
        return false;
    }
    *identity = (struct dp_xdr_identity){0};
    memcpy(identity->device_id, device_id, strlen(device_id));
    for (size_t i = 0; i < sizeof(random); i++) {
        identity->boot_id[2U * i] = hex[random[i] >> 4U];
        identity->boot_id[2U * i + 1U] = hex[random[i] & 15U];
    }
    return true;
}

bool dp_xdr_txn_next(uint32_t *counter)
{
    if (counter == NULL || *counter == UINT32_MAX) {
        return false;
    }
    (*counter)++;
    return true;
}

static bool valid_list(const void *array, size_t count)
{
    return count <= DP_XDR_MAX_RULES && (count == 0U || array != NULL);
}

static bool valid_policy(const struct dp_xdr_policy *p)
{
    if (p == NULL || (p->kinds & ~DP_XDR_ALL_KINDS) != 0U ||
        (p->direction_mask & ~MASK_ALL_DIRECTIONS) != 0U ||
        p->sample_per_million > DP_XDR_SAMPLE_SCALE || !valid_list(p->networks, p->network_count) ||
        !valid_list(p->ports, p->port_count) || !valid_list(p->apps, p->app_count) ||
        !valid_list(p->fields, p->field_count)) {
        return false;
    }
    for (size_t i = 0; i < p->network_count; i++) {
        if (!xdr_net_valid(&p->networks[i])) {
            return false;
        }
    }
    for (size_t i = 0; i < p->app_count; i++) {
        if (!valid_text(p->apps[i], 128U)) {
            return false;
        }
    }
    for (size_t i = 0; i < p->field_count; i++) {
        const struct dp_xdr_field_rule *rule = &p->fields[i];
        if (!valid_text(rule->name, 128U) || (rule->kinds & ~DP_XDR_ALL_KINDS) != 0U ||
            (unsigned)rule->action > DP_XDR_MASK) {
            return false;
        }
        bool known = false;
        for (unsigned j = 0U; j < DP_XDR_KIND_COUNT && !known; j++) {
            if ((rule->kinds & (UINT32_C(1) << j)) != 0U) {
                for (size_t k = 0; k < kinds[j].count; k++) {
                    if (strcmp(rule->name, kinds[j].fields[k].name) == 0) {
                        known = true;
                        break;
                    }
                }
            }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}

struct dp_xdr *dp_xdr_create(const struct dp_xdr_identity *identity,
                             const struct dp_xdr_policy *policy, struct dp_xdr_tables *tables,
                             uint16_t reader_slot, dp_xdr_write_fn write, void *arg)
{
    if (identity == NULL || !valid_text(identity->device_id, sizeof(identity->device_id) - 1U) ||
        identity->boot_id[DP_XDR_BOOT_LENGTH] != '\0' ||
        strspn(identity->boot_id, "0123456789abcdef") != DP_XDR_BOOT_LENGTH ||
        !valid_policy(policy) || write == NULL ||
        (tables != NULL && reader_slot >= tables->rcu.reader_count)) {
        return NULL;
    }
    struct dp_xdr *xdr = aligned_alloc(_Alignof(struct dp_xdr), sizeof(*xdr));
    if (xdr != NULL) {
        *xdr = (struct dp_xdr){
            .write = write,
            .arg = arg,
            .tables = tables,
            .policy = *policy,
            .identity = *identity,
            .reader_slot = reader_slot,
        };
    }
    return xdr;
}

void dp_xdr_destroy(struct dp_xdr *xdr) { free(xdr); }

bool dp_xdr_get_stats(const struct dp_xdr *xdr, enum dp_xdr_kind kind, struct dp_xdr_stats *stats)
{
    if (xdr == NULL || stats == NULL || (unsigned)kind >= DP_XDR_KIND_COUNT) {
        return false;
    }
    *stats = xdr->stats[kind];
    return true;
}

uint64_t dp_xdr_final_count(const struct dp_xdr *xdr) { return xdr == NULL ? 0U : xdr->finals; }

uint64_t dp_xdr_invalid_count(const struct dp_xdr *xdr) { return xdr == NULL ? 0U : xdr->invalid; }

static const char *get_text(yyjson_val *val)
{
    const char *text = yyjson_get_str(val);
    return text != NULL && memchr(text, '\0', yyjson_get_len(val)) == NULL ? text : NULL;
}

static unsigned record_kind(yyjson_val *root, uint16_t type)
{
    const char *name = get_text(yyjson_obj_get(root, "record_type"));
    for (unsigned i = 0; name != NULL && i < DP_XDR_KIND_COUNT; i++) {
        if (kinds[i].type == type && strcmp(kinds[i].name, name) == 0) {
            return i;
        }
    }
    return DP_XDR_KIND_COUNT;
}

static struct dp_xdr_network read_address(yyjson_val *root, const char *key)
{
    struct dp_xdr_network net = {0};
    const char *text = get_text(yyjson_obj_get(root, key));
    if (text != NULL && inet_pton(AF_INET, text, net.address) == 1) {
        net.version = 4U;
        net.prefix = 32U;
    } else if (text != NULL && inet_pton(AF_INET6, text, net.address) == 1) {
        net.version = 6U;
        net.prefix = 128U;
    }
    return net;
}

static bool read_record(struct record_state *record, uint16_t flags)
{
    yyjson_val *root = record->root;
    record->associated = record->kind == DP_XDR_ALERT ||
                         (flags & DP_XDR_EVENT_ALERT_ASSOCIATED) != 0U ||
                         yyjson_get_uint(yyjson_obj_get(root, "alert_count")) > 0U;
    record->remote_snapshot =
        record->kind == DP_XDR_REMOTE && (flags & DP_XDR_EVENT_REMOTE_SNAPSHOT) != 0U;
    record->file_ioc = record->kind == DP_XDR_ALERT && (flags & DP_XDR_EVENT_FILE_IOC) != 0U;
    if (record->kind == DP_XDR_SESSION) {
        yyjson_val *is_final = yyjson_obj_get(root, "is_final");
        uint64_t interim = yyjson_get_uint(yyjson_obj_get(root, "interim_seq"));
        yyjson_val *mode = yyjson_obj_get(root, "counter_mode");
        record->counter_mode = mode == NULL ? "cumulative" : get_text(mode);
        if (!yyjson_is_bool(is_final) || interim > UINT32_MAX ||
            (!yyjson_get_bool(is_final) && interim == 0U) || record->counter_mode == NULL ||
            (strcmp(record->counter_mode, "cumulative") != 0 &&
             strcmp(record->counter_mode, "delta") != 0)) {
            return false;
        }
        record->final = yyjson_get_bool(is_final);
        record->interim_seq = (uint32_t)interim;
    } else {
        uint64_t txn = yyjson_get_uint(yyjson_obj_get(root, "txn_seq"));
        if (txn == 0U || txn > UINT32_MAX) {
            return false;
        }
        record->txn_seq = (uint32_t)txn;
    }
    record->src = read_address(root, "src_ip");
    record->dst = read_address(root, "dst_ip");
    record->app = get_text(yyjson_obj_get(root, "app"));
    return true;
}

static void enrich(struct record_state *record, const struct xdr_snapshot *snapshot, uint64_t now)
{
    const struct dp_xdr_network *endpoints[] = {&record->src, &record->dst};
    unsigned internal = 0U;
    for (unsigned i = 0U; i < RTE_DIM(endpoints); i++) {
        const struct dp_xdr_network *ip = endpoints[i];
        if (xdr_lookup_ip(snapshot, DP_XDR_INTERNAL_NET, ip, now) != NULL) {
            internal |= 1U << i;
        }
        record->geo[i] = xdr_lookup_ip(snapshot, DP_XDR_GEOGRAPHY, ip, now);
        record->asset[i] = xdr_lookup_ip(snapshot, DP_XDR_ASSET, ip, now);
        record->user[i] = xdr_lookup_ip(snapshot, DP_XDR_ACCOUNT, ip, now);
    }
    static const enum dp_xdr_direction directions[] = {
        DP_XDR_EXTERNAL,
        DP_XDR_OUT,
        DP_XDR_IN,
        DP_XDR_LATERAL,
    };
    record->direction = directions[internal];
    record->category = xdr_lookup_app(snapshot, record->app);
}

static bool allowed(const struct dp_xdr_policy *p, const struct record_state *record)
{
    bool net = p->network_count == 0U;
    bool port = p->port_count == 0U;
    bool app = p->app_count == 0U;
    for (size_t i = 0U; !net && i < p->network_count; i++) {
        net = xdr_net_match(&p->networks[i], &record->src) ||
              xdr_net_match(&p->networks[i], &record->dst);
    }
    uint64_t src = UINT64_MAX, dst = UINT64_MAX;
    yyjson_val *field = yyjson_obj_get(record->root, "src_port");
    if (yyjson_is_uint(field)) {
        src = yyjson_get_uint(field);
    }
    field = yyjson_obj_get(record->root, "dst_port");
    if (yyjson_is_uint(field)) {
        dst = yyjson_get_uint(field);
    }
    for (size_t i = 0U; !port && i < p->port_count; i++) {
        port = src == p->ports[i] || dst == p->ports[i];
    }
    for (size_t i = 0U; !app && record->app != NULL && i < p->app_count; i++) {
        app = strcmp(record->app, p->apps[i]) == 0;
    }
    return net && port && app &&
           (p->direction_mask == 0U ||
            (p->direction_mask & (UINT32_C(1) << record->direction)) != 0U);
}

static bool sampled_in(uint64_t id, uint32_t ratio)
{
    id ^= id >> 30U;
    id *= UINT64_C(0xbf58476d1ce4e5b9);
    id ^= id >> 27U;
    id *= UINT64_C(0x94d049bb133111eb);
    id ^= id >> 31U;
    return id % DP_XDR_SAMPLE_SCALE < ratio;
}

static void quality_sample(struct dp_xdr_stats *stats, const struct record_state *record,
                           uint32_t interval)
{
    if ((stats->generated - 1U) % (interval == 0U ? QUALITY_PERIOD : interval) != 0U) {
        return;
    }
    stats->quality_samples++;
    yyjson_val *key = yyjson_obj_get(record->root, kinds[record->kind].quality_key);
    if (key != NULL && !yyjson_is_null(key) && (!yyjson_is_str(key) || yyjson_get_len(key) != 0U)) {
        stats->key_filled++;
    }
}

static bool add_identity(yyjson_mut_doc *doc, yyjson_mut_val *root, const struct dp_xdr *xdr,
                         const struct record_state *record, uint64_t local)
{
    char session[ID_LIMIT + 1U], id[ID_LIMIT + 1U];
    int n = snprintf(session, sizeof(session), "%s-%s-%016" PRIx64, xdr->identity.device_id,
                     xdr->identity.boot_id, local);
    if (n < 0 || (size_t)n >= sizeof(session)) {
        return false;
    }
    const char *type = kinds[record->kind].name;
    if (record->kind == DP_XDR_SESSION && !record->final) {
        n = snprintf(id, sizeof(id), "%s-%s-0-%" PRIu32, session, type, record->interim_seq);
    } else if (record->remote_snapshot) {
        n = snprintf(id, sizeof(id), "%s-%s-%" PRIu32 "-snapshot", session, type, record->txn_seq);
    } else if (record->file_ioc) {
        n = snprintf(id, sizeof(id), "%s-%s-%" PRIu32 "-file", session, type, record->txn_seq);
    } else {
        n = snprintf(id, sizeof(id), "%s-%s-%" PRIu32, session, type, record->txn_seq);
    }
    return n >= 0 && (size_t)n < sizeof(id) &&
           yyjson_mut_obj_add_str(doc, root, "device_id", xdr->identity.device_id) &&
           yyjson_mut_obj_add_str(doc, root, "boot_id", xdr->identity.boot_id) &&
           yyjson_mut_obj_add_strcpy(doc, root, "session_id", session) &&
           yyjson_mut_obj_add_strcpy(doc, root, "record_id", id) &&
           yyjson_mut_obj_add_str(doc, root, "record_type", type) &&
           yyjson_mut_obj_add_str(doc, root, "schema_version", DP_XDR_SCHEMA_VERSION) &&
           yyjson_mut_obj_add_uint(doc, root, "txn_seq", record->txn_seq) &&
           yyjson_mut_obj_add_uint(doc, root, "out_seq", xdr->sequence + 1U) &&
           (record->kind != DP_XDR_SESSION ||
            (yyjson_mut_obj_add_bool(doc, root, "is_final", record->final) &&
             yyjson_mut_obj_add_uint(doc, root, "interim_seq", record->interim_seq) &&
             yyjson_mut_obj_add_str(doc, root, "counter_mode", record->counter_mode)));
}

static const char *lookup_enriched(const struct record_state *record, const char *name)
{
    static const char *const dirs[] = {"in", "out", "lateral", "external"};
    if (strcmp(name, "direction") == 0) {
        return dirs[record->direction];
    }
    if (strcmp(name, "app_category") == 0) {
        return record->category;
    }
    static const char *const keys[] = {"user_src",  "user_dst", "asset_src",
                                       "asset_dst", "geo_src",  "geo_dst"};
    const char *const values[] = {record->user[0],  record->user[1], record->asset[0],
                                  record->asset[1], record->geo[0],  record->geo[1]};
    for (size_t i = 0; i < RTE_DIM(keys); i++) {
        if (strcmp(name, keys[i]) == 0) {
            return values[i];
        }
    }
    return NULL;
}

static bool flat_value(yyjson_val *val, const struct dp_xdr_field_desc *field)
{
    if (!yyjson_is_arr(val)) {
        return !yyjson_is_obj(val);
    }
    if ((field->type != DP_XDR_TYPE_LIST_STRING && field->type != DP_XDR_TYPE_LIST_U16) ||
        yyjson_arr_size(val) > DP_EVENT_MAX_BYTES / 2U) {
        return false;
    }
    size_t i, n;
    yyjson_val *item;
    yyjson_arr_foreach(val, i, n, item)
    {
        if (field->type == DP_XDR_TYPE_LIST_STRING ? !yyjson_is_str(item) : !yyjson_is_uint(item)) {
            return false;
        }
    }
    return true;
}

static size_t utf8_prefix(const char *text, size_t len, size_t max)
{
    if (len <= max) {
        return len;
    }
    while (max > 0U && ((uint8_t)text[max] & 0xc0U) == 0x80U) {
        max--;
    }
    return max;
}

static bool add_truncated_flag(yyjson_mut_doc *doc, yyjson_mut_val *root,
                               const struct kind_desc *kind, const char *name)
{
    char flag[144];
    int n = snprintf(flag, sizeof(flag), "%s_truncated", name);
    for (size_t i = 0; n > 0 && (size_t)n < sizeof(flag) && i < kind->count; i++) {
        if (strcmp(kind->fields[i].name, flag) == 0) {
            yyjson_mut_val *key = yyjson_mut_strcpy(doc, flag);
            yyjson_mut_val *yes = yyjson_mut_true(doc);
            return key != NULL && yes != NULL && yyjson_mut_obj_put(root, key, yes);
        }
    }
    return true;
}

static bool add_fields(yyjson_mut_doc *doc, yyjson_mut_val *root, const struct dp_xdr *xdr,
                       const struct record_state *record)
{
    const struct kind_desc *kind = &kinds[record->kind];
    for (size_t i = 0; i < kind->count; i++) {
        const struct dp_xdr_field_desc *field = &kind->fields[i];
        const char *name = field->name;
        if (yyjson_mut_obj_get(root, name) != NULL) {
            continue;
        }
        const struct dp_xdr_field_rule *rule = NULL;
        for (size_t j = 0; j < xdr->policy.field_count; j++) {
            const struct dp_xdr_field_rule *candidate = &xdr->policy.fields[j];
            if ((candidate->kinds & (UINT32_C(1) << record->kind)) != 0U &&
                strcmp(candidate->name, name) == 0) {
                rule = candidate;
                break;
            }
        }
        if (rule == NULL && (field->flags & DP_XDR_FIELD_DEFAULT_OUTPUT) == 0U) {
            continue;
        }
        enum dp_xdr_action action =
            rule == NULL
                ? ((field->flags & DP_XDR_FIELD_SENSITIVE) != 0U ? DP_XDR_MASK : DP_XDR_KEEP)
                : rule->action;
        yyjson_val *value = yyjson_obj_get(record->root, name);
        const char *supplement = lookup_enriched(record, name);
        if (action == DP_XDR_DROP || (value == NULL && supplement == NULL)) {
            continue;
        }
        yyjson_mut_val *out;
        if (action == DP_XDR_MASK) {
            if (field->type == DP_XDR_TYPE_STRING) {
                out = yyjson_mut_str(doc, "***");
            } else if (field->type == DP_XDR_TYPE_BYTES) {
                out = yyjson_mut_str(doc, "Kioq");
            } else {
                continue;
            }
        } else if (supplement != NULL) {
            size_t len = strlen(supplement);
            if (rule != NULL && rule->truncate != 0U && strncmp(name, "geo_", 4U) != 0 &&
                strncmp(name, "asset_", 6U) != 0) {
                len = utf8_prefix(supplement, len, rule->truncate);
            }
            out = yyjson_mut_strncpy(doc, supplement, len);
        } else if (!flat_value(value, field)) {
            return false;
        } else if (rule != NULL && rule->truncate != 0U && field->type == DP_XDR_TYPE_STRING &&
                   yyjson_is_str(value) && yyjson_get_len(value) > rule->truncate) {
            const char *text = yyjson_get_str(value);
            out = yyjson_mut_strncpy(doc, text,
                                     utf8_prefix(text, yyjson_get_len(value), rule->truncate));
            if (!add_truncated_flag(doc, root, kind, name)) {
                return false;
            }
        } else {
            out = yyjson_val_mut_copy(doc, value);
        }
        if (out == NULL || !yyjson_mut_obj_add_val(doc, root, name, out)) {
            return false;
        }
    }
    return true;
}

static bool process_record(struct dp_xdr *xdr, const struct dp_output_json *input,
                           struct record_state *record, uint16_t flags,
                           dp_output_emit_prepared_fn emit, void *emit_context)
{
    struct dp_xdr_stats *stats = &xdr->stats[record->kind];
    stats->generated++;
    if ((xdr->policy.kinds & (UINT32_C(1) << record->kind)) == 0U) {
        stats->disabled++;
        return true;
    }
    if (!read_record(record, flags)) {
        stats->invalid++;
        return false;
    }
    quality_sample(stats, record, xdr->policy.quality_period);
    struct dp_rcu_reader reader = {0};
    const struct xdr_snapshot *snapshot =
        xdr_tables_acquire(xdr->tables, &reader, xdr->reader_slot);
    enrich(record, snapshot, input->ts_ns);
    bool ok = true;
    if (!allowed(&xdr->policy, record)) {
        stats->filtered++;
    } else if (!record->associated &&
               !sampled_in(input->session_id, xdr->policy.sample_per_million)) {
        stats->sampled++;
    } else if (xdr->sequence == UINT64_MAX) {
        stats->sequence_full++;
        ok = false;
    } else {
        yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *root = yyjson_mut_obj(doc);
        size_t length = 0U;
        char *json = NULL;
        if (root != NULL && add_identity(doc, root, xdr, record, input->session_id) &&
            add_fields(doc, root, xdr, record)) {
            yyjson_mut_doc_set_root(doc, root);
            json = yyjson_mut_write(doc, 0U, &length);
        }
        yyjson_mut_doc_free(doc);
        if (json == NULL) {
            stats->invalid++;
            ok = false;
        } else {
            xdr->sequence++;
            if (emit != NULL) {
                struct dp_output_json prepared = *input;
                prepared.data = json;
                prepared.length = length;
                ok = emit(emit_context, &prepared);
            }
            ok = xdr->write(xdr->arg, record->kind, json, length) && ok;
            if (ok) {
                stats->output++;
                xdr->finals += record->final;
            } else {
                stats->sink_error++;
            }
            free(json);
        }
    }
    if (xdr->tables != NULL) {
        dp_rcu_read_unlock(&xdr->tables->rcu, &reader);
    }
    return ok;
}

static bool prepare_record(struct dp_xdr *xdr, const struct dp_output_json *input, uint16_t flags,
                           dp_output_emit_prepared_fn emit, void *emit_context)
{
    yyjson_doc *doc = NULL;
    if (input->data != NULL && input->length > 0U && input->length <= JSON_LIMIT) {
        doc = yyjson_read(input->data, input->length, 0U);
    }
    struct record_state record = {.root = yyjson_doc_get_root(doc)};
    unsigned kind = record_kind(record.root, input->type);
    bool ok = false;
    if (kind < DP_XDR_KIND_COUNT && yyjson_obj_size(record.root) <= DP_EVENT_MAX_TLVS + 3U) {
        record.kind = kind;
        ok = process_record(xdr, input, &record, flags, emit, emit_context);
    } else {
        xdr->invalid++;
    }
    yyjson_doc_free(doc);
    return ok;
}

bool xdr_process(struct dp_xdr *xdr, const struct dp_output_json *input, uint16_t flags)
{
    return prepare_record(xdr, input, flags, NULL, NULL);
}

static bool prepare_event(void *ctx, const struct dp_output_event_view *event,
                          dp_output_emit_prepared_fn emit, void *emit_context)
{
    struct dp_event_header header;
    if (dp_event_header_decode(event->event, event->length, &header) != DP_EVENT_OK) {
        struct dp_xdr *xdr = ctx;
        xdr->invalid++;
        return false;
    }
    return prepare_record(ctx, event->json, header.flags, emit, emit_context);
}

struct dp_output_prepare dp_xdr_prepare(struct dp_xdr *xdr)
{
    return (struct dp_output_prepare){
        .mask = xdr == NULL ? 0U : DP_OUTPUT_ALL_TYPES & ~DP_OUTPUT_TYPE_MASK(DP_EVENT_STAT),
        .context = xdr,
        .process = prepare_event,
    };
}

const char *dp_xdr_kind_name(enum dp_xdr_kind kind)
{
    if ((unsigned)kind >= DP_XDR_KIND_COUNT) {
        return NULL;
    }
    return kinds[kind].name;
}

uint64_t dp_xdr_last_seq(const struct dp_xdr *xdr) { return xdr == NULL ? 0U : xdr->sequence; }

const struct dp_xdr_field_desc *xdr_kind_fields(enum dp_xdr_kind kind, size_t *count)
{
    if ((unsigned)kind >= DP_XDR_KIND_COUNT) {
        if (count != NULL) {
            *count = 0U;
        }
        return NULL;
    }
    if (count != NULL) {
        *count = kinds[kind].count;
    }
    return kinds[kind].fields;
}
