/* author : devin_ai */

#include "rule_internal.h"

#include <limits.h>
#include <string.h>

struct keyword {
    const char *name;
    enum rule_keyword kind;
    enum rule_buffer buffer;
};

static const struct keyword keywords[] = {
    {"content", RULE_KW_CONTENT, 0},
    {"nocase", RULE_KW_NOCASE, 0},
    {"offset", RULE_KW_OFFSET, 0},
    {"depth", RULE_KW_DEPTH, 0},
    {"distance", RULE_KW_DISTANCE, 0},
    {"within", RULE_KW_WITHIN, 0},
    {"fast_pattern", RULE_KW_FAST_PATTERN, 0},
    {"pcre", RULE_KW_PCRE, 0},
    {"flow", RULE_KW_FLOW, 0},
    {"flowbits", RULE_KW_FLOWBITS, 0},
    {"threshold", RULE_KW_THRESHOLD, 0},
    {"flags", RULE_KW_FLAGS, 0},
    {"sid", RULE_KW_SID, 0},
    {"rev", RULE_KW_REV, 0},
    {"msg", RULE_KW_MSG, 0},
    {"classtype", RULE_KW_CLASSTYPE, 0},
    {"reference", RULE_KW_REFERENCE, 0},
    {"metadata", RULE_KW_METADATA, 0},
    {"http.uri", RULE_KW_BUFFER, RULE_BUFFER_HTTP_URI},
    {"http.method", RULE_KW_BUFFER, RULE_BUFFER_HTTP_METHOD},
    {"http.header", RULE_KW_BUFFER, RULE_BUFFER_HTTP_HEADER},
    {"http.host", RULE_KW_BUFFER, RULE_BUFFER_HTTP_HOST},
    {"http.user_agent", RULE_KW_BUFFER, RULE_BUFFER_HTTP_USER_AGENT},
    {"http.request_body", RULE_KW_BUFFER, RULE_BUFFER_HTTP_REQUEST_BODY},
    {"http.stat_code", RULE_KW_BUFFER, RULE_BUFFER_HTTP_STAT_CODE},
    {"dns.query", RULE_KW_BUFFER, RULE_BUFFER_DNS_QUERY},
    {"tls.sni", RULE_KW_BUFFER, RULE_BUFFER_TLS_SNI},
    {"tls.cert_subject", RULE_KW_BUFFER, RULE_BUFFER_TLS_CERT_SUBJECT},
    {"ja3.hash", RULE_KW_BUFFER, RULE_BUFFER_JA3_HASH},
    {"file.data", RULE_KW_BUFFER, RULE_BUFFER_FILE_DATA},
    {"http.response_body", RULE_KW_BUFFER, RULE_BUFFER_HTTP_RESPONSE_BODY},
    {"ftp.command", RULE_KW_BUFFER, RULE_BUFFER_FTP_COMMAND},
    {"ftp.reply", RULE_KW_BUFFER, RULE_BUFFER_FTP_REPLY},
    {"ftp.filename", RULE_KW_BUFFER, RULE_BUFFER_FTP_FILENAME},
    {"ftp.data", RULE_KW_BUFFER, RULE_BUFFER_FTP_DATA},
    {"smb.user", RULE_KW_BUFFER, RULE_BUFFER_SMB_USER},
    {"smb.domain", RULE_KW_BUFFER, RULE_BUFFER_SMB_DOMAIN},
    {"smb.host", RULE_KW_BUFFER, RULE_BUFFER_SMB_HOST},
    {"smb.share", RULE_KW_BUFFER, RULE_BUFFER_SMB_SHARE},
    {"smb.filename", RULE_KW_BUFFER, RULE_BUFFER_SMB_FILENAME},
    {"smb.data", RULE_KW_BUFFER, RULE_BUFFER_SMB_DATA},
    {"remote.client_version", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_CLIENT_VER},
    {"remote.server_version", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_SERVER_VER},
    {"remote.hassh", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_HASSH},
    {"remote.hassh_server", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_HASSH_SERVER},
    {"remote.user", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_USER},
    {"remote.security", RULE_KW_BUFFER, RULE_BUFFER_REMOTE_SECURITY},
    {"db.user", RULE_KW_BUFFER, RULE_BUFFER_DB_USER},
    {"db.name", RULE_KW_BUFFER, RULE_BUFFER_DB_NAME},
    {"db.sql", RULE_KW_BUFFER, RULE_BUFFER_DB_SQL},
    {"auth.user", RULE_KW_BUFFER, RULE_BUFFER_AUTH_USER},
    {"auth.domain", RULE_KW_BUFFER, RULE_BUFFER_AUTH_DOMAIN},
    {"auth.service", RULE_KW_BUFFER, RULE_BUFFER_AUTH_SERVICE},
    {"auth.calling", RULE_KW_BUFFER, RULE_BUFFER_AUTH_CALLING},
    {"http_uri", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_URI},
    {"http_method", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_METHOD},
    {"http_header", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_HEADER},
    {"http_host", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_HOST},
    {"http_user_agent", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_USER_AGENT},
    {"http_client_body", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_REQUEST_BODY},
    {"http_stat_code", RULE_KW_LEGACY_BUFFER, RULE_BUFFER_HTTP_STAT_CODE},
    {"file_data", RULE_KW_BUFFER, RULE_BUFFER_FILE_DATA},
};

struct option_state {
    enum rule_buffer buffer;
    uint8_t target;
    uint8_t content_count;
    uint32_t modifiers;
};

static bool keyword_equal(const struct rule_parser *p, struct rule_slice key, const char *name)
{
    if (key.end - key.start != strlen(name))
        return false;
    for (size_t i = key.start; i < key.end; i++) {
        uint8_t c = p->rule->bytes[i];
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        if (c != (uint8_t)name[i - key.start])
            return false;
    }
    return true;
}

static bool flag_only(enum rule_keyword kind)
{
    return kind == RULE_KW_NOCASE || kind == RULE_KW_BUFFER || kind == RULE_KW_LEGACY_BUFFER;
}

static bool modifier(enum rule_keyword kind)
{
    return (kind >= RULE_KW_NOCASE && kind <= RULE_KW_FAST_PATTERN) ||
           kind == RULE_KW_LEGACY_BUFFER;
}

static struct rule_slice split(const struct rule_parser *p, struct rule_slice *rest, uint8_t sep)
{
    size_t end = rest->start;
    while (end < rest->end &&
           (sep == ' ' ? !rule_space(p->rule->bytes[end]) : p->rule->bytes[end] != sep))
        end++;
    const struct rule_slice head = rule_trim(p, (struct rule_slice){rest->start, end});
    rest->start = end < rest->end ? end + 1U : end;
    return head;
}

static bool quoted(const struct rule_parser *p, struct rule_slice *s, bool *negated)
{
    const uint8_t *bytes = p->rule->bytes;
    if (negated != NULL && s->start < s->end && bytes[s->start] == '!') {
        *negated = true;
        s->start++;
        *s = rule_trim(p, *s);
    }
    if (s->end - s->start < 2U || bytes[s->start] != '"')
        return false;
    for (size_t i = s->start + 1U; i < s->end; i++) {
        if (bytes[i] == '\\') {
            i++;
        } else if (bytes[i] == '"') {
            if (i + 1U != s->end)
                return false;
            s->start++;
            s->end--;
            return true;
        }
    }
    return false;
}

static int hex_digit(uint8_t c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static enum rule_status decode(const struct rule_parser *p, struct rule_slice s,
                               struct rule_span *out, bool content)
{
    uint8_t *bytes = p->rule->bytes;
    size_t write = s.start;
    size_t hex_start = s.start;
    bool hex = false;
    for (size_t i = s.start; i < s.end; i++) {
        const uint8_t c = bytes[i];
        if (c == '|' && content) {
            if (hex && write == hex_start)
                return rule_fail(p, RULE_INVALID, i, "empty content hex block");
            hex = !hex;
            hex_start = write;
        } else if (hex) {
            if (rule_space(c))
                continue;
            const int hi = hex_digit(c);
            const int lo = i + 1U < s.end ? hex_digit(bytes[i + 1U]) : -1;
            if (hi < 0 || lo < 0)
                return rule_fail(p, RULE_INVALID, i, "invalid content hex byte");
            bytes[write++] = (uint8_t)((hi << 4) | lo);
            i++;
        } else if (c == '\\') {
            if (i + 1U == s.end || strchr("\\\";:|", bytes[i + 1U]) == NULL)
                return rule_fail(p, RULE_INVALID, i, "invalid quoted escape");
            bytes[write++] = bytes[++i];
        } else {
            bytes[write++] = c;
        }
    }
    if (hex)
        return rule_fail(p, RULE_INVALID, s.end, "unterminated content hex block");
    if (content && write == s.start)
        return rule_fail(p, RULE_INVALID, s.start, "empty content");
    *out = rule_span_of((struct rule_slice){s.start, write});
    return RULE_OK;
}

static enum rule_status parse_pcre(const struct rule_parser *p, struct rule_slice s,
                                   struct rule_option *opt, enum rule_buffer buffer)
{
    uint8_t *bytes = p->rule->bytes;
    if (!quoted(p, &s, &opt->data.pcre.negated) || s.start == s.end || bytes[s.start] != '/')
        return rule_fail(p, RULE_INVALID, s.start, "expected quoted /pattern/flags");
    const size_t start = s.start + 1U;
    size_t end = s.end;
    for (size_t i = start; i < s.end; i++) {
        if (bytes[i] == '\\')
            i++;
        else if (bytes[i] == '/')
            end = i;
    }
    if (end == s.end)
        return rule_fail(p, RULE_INVALID, end, "unterminated PCRE pattern");
    if (end == start)
        return rule_fail(p, RULE_INVALID, start, "empty PCRE pattern");
    for (size_t i = end + 1U; i < s.end; i++) {
        const uint8_t c = bytes[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return rule_fail(p, RULE_INVALID, i, "invalid PCRE flag");
    }
    size_t write = start;
    for (size_t i = start; i < end; i++) {
        if (bytes[i] == '\\' && i + 1U < end) {
            if (bytes[i + 1U] != '"' && bytes[i + 1U] != ';')
                bytes[write++] = '\\';
            i++;
        }
        bytes[write++] = bytes[i];
    }
    opt->data.pcre.pattern = rule_span_of((struct rule_slice){start, write});
    opt->data.pcre.flags = rule_span_of((struct rule_slice){end + 1U, s.end});
    opt->data.pcre.buffer = buffer;
    return RULE_OK;
}

static bool position(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    const bool negative = p->rule->bytes[s.start] == '-';
    const uint32_t max = (uint32_t)INT32_MAX + (negative ? 1U : 0U);
    uint32_t n;
    if (rule_uint(p, (struct rule_slice){s.start + (negative ? 1U : 0U), s.end}, max, &n)) {
        if (negative && opt->kind != RULE_KW_DISTANCE)
            return false;
        opt->data.position.number = negative ? (int32_t)(-(int64_t)n) : (int32_t)n;
        return true;
    }
    const uint8_t first = p->rule->bytes[s.start];
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') ||
        s.end - s.start > RULE_MAX_NAME || !rule_name(p, s))
        return false;
    opt->data.position.variable = rule_span_of(s);
    return true;
}

static bool fast_pattern(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    if (rule_equal(p, s, "only")) {
        opt->data.fast_pattern.only = true;
        return true;
    }
    const struct rule_slice offset = split(p, &s, ',');
    const uint32_t size = p->rule->options[opt->target].data.content.bytes.length;
    uint32_t first;
    uint32_t length;
    if (!rule_uint(p, offset, size, &first) ||
        !rule_uint(p, rule_trim(p, s), size - first, &length) || length == 0)
        return false;
    opt->data.fast_pattern.offset = (uint16_t)first;
    opt->data.fast_pattern.length = (uint16_t)length;
    return true;
}

static bool flow(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    static const struct {
        const char *name;
        uint32_t flag;
    } flags[] = {
        {"established", RULE_FLOW_ESTABLISHED}, {"not_established", RULE_FLOW_NOT_ESTABLISHED},
        {"stateless", RULE_FLOW_STATELESS},     {"to_server", RULE_FLOW_TO_SERVER},
        {"from_client", RULE_FLOW_TO_SERVER},   {"to_client", RULE_FLOW_TO_CLIENT},
        {"from_server", RULE_FLOW_TO_CLIENT},   {"only_stream", RULE_FLOW_ONLY_STREAM},
        {"no_stream", RULE_FLOW_NO_STREAM},     {"only_frag", RULE_FLOW_ONLY_FRAG},
        {"no_frag", RULE_FLOW_NO_FRAG},
    };
    static const uint32_t groups[] = {
        RULE_FLOW_ESTABLISHED | RULE_FLOW_NOT_ESTABLISHED | RULE_FLOW_STATELESS,
        RULE_FLOW_TO_SERVER | RULE_FLOW_TO_CLIENT,
        RULE_FLOW_ONLY_STREAM | RULE_FLOW_NO_STREAM,
        RULE_FLOW_ONLY_FRAG | RULE_FLOW_NO_FRAG,
    };
    do {
        const struct rule_slice item = split(p, &s, ',');
        uint32_t flag = 0;
        for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++)
            if (rule_equal(p, item, flags[i].name))
                flag = flags[i].flag;
        if (flag == 0)
            return false;
        for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++)
            if ((flag & groups[i]) != 0 && (opt->data.number & groups[i]) != 0)
                return false;
        opt->data.number |= flag;
        if (s.start == item.end)
            return true;
    } while (s.start < s.end);
    return false;
}

static bool flowbits(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    static const char *const operations[] = {"set",   "isset",  "isnotset",
                                             "unset", "toggle", "noalert"};
    const uint8_t *bytes = p->rule->bytes;
    const struct rule_slice operation = split(p, &s, ',');
    size_t op = 0;
    while (op < sizeof(operations) / sizeof(operations[0]) &&
           !rule_equal(p, operation, operations[op]))
        op++;
    if (op == sizeof(operations) / sizeof(operations[0]))
        return false;
    opt->data.flowbits.operation = (enum rule_flowbit_op)op;
    if (op == RULE_FLOWBIT_NOALERT)
        return s.start == operation.end;
    s = rule_trim(p, s);
    size_t start = s.start;
    uint8_t sep = 0;
    for (size_t i = s.start; i <= s.end; i++) {
        const uint8_t c = i == s.end ? 0 : bytes[i];
        if (c != 0 && c != '&' && c != '|')
            continue;
        const struct rule_slice name = rule_trim(p, (struct rule_slice){start, i});
        if (name.end - name.start > RULE_MAX_NAME || !rule_name(p, name))
            return false;
        if (c != 0 && ((sep != 0 && sep != c) ||
                       (c == '|' && op != RULE_FLOWBIT_ISSET && op != RULE_FLOWBIT_ISNOTSET)))
            return false;
        sep = c;
        start = i + 1U;
    }
    opt->data.flowbits.names = rule_span_of(s);
    return true;
}

static bool tcp_flags(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    const char names[] = "FSRPAUEC";
    if (rule_equal(p, s, "0"))
        return true;
    for (size_t i = s.start; i < s.end; i++) {
        unsigned int bit = 0;
        for (; bit < sizeof(names) - 1 && p->rule->bytes[i] != (uint8_t)names[bit]; bit++) {
        }
        if (bit == sizeof(names) - 1 || (opt->data.number & (1U << bit)) != 0)
            return false;
        opt->data.number |= 1U << bit;
    }
    return true;
}

static bool threshold(const struct rule_parser *p, struct rule_slice s, struct rule_option *opt)
{
    static const char *const keys[] = {"type", "track", "count", "seconds"};
    static const char *const modes[] = {"limit", "threshold", "both"};
    static const char *const tracks[] = {"by_src", "by_dst", "by_rule", "by_both"};
    unsigned seen = 0;
    do {
        struct rule_slice item = split(p, &s, ',');
        const bool last = item.end == s.start;
        const struct rule_slice key = split(p, &item, ' ');
        item = rule_trim(p, item);
        size_t field = 0;
        while (field < sizeof(keys) / sizeof(keys[0]) && !rule_equal(p, key, keys[field]))
            field++;
        if (field == sizeof(keys) / sizeof(keys[0]) || (seen & (1U << field)) != 0)
            return false;
        seen |= 1U << field;
        if (field < 2U) {
            const char *const *choices = field == 0 ? modes : tracks;
            const size_t count =
                field == 0 ? sizeof(modes) / sizeof(modes[0]) : sizeof(tracks) / sizeof(tracks[0]);
            size_t i = 0;
            while (i < count && !rule_equal(p, item, choices[i]))
                i++;
            if (i == count)
                return false;
            if (field == 0)
                opt->data.threshold.mode = (enum rule_threshold_mode)i;
            else
                opt->data.threshold.track = (enum rule_threshold_track)i;
        } else {
            uint32_t *n = field == 2 ? &opt->data.threshold.count : &opt->data.threshold.seconds;
            if (!rule_uint(p, item, UINT32_MAX, n) || *n == 0)
                return false;
        }
        if (last)
            return seen == 0xFU;
    } while (s.start < s.end);
    return false;
}

static enum rule_status metadata(const struct rule_parser *p, struct rule_slice s,
                                 struct rule_option *opt)
{
    struct rule *rule = p->rule;
    opt->data.metadata.first = rule->metadata_count;
    do {
        struct rule_slice item = split(p, &s, ',');
        const bool last = item.end == s.start;
        const struct rule_slice key = split(p, &item, ' ');
        item = rule_trim(p, item);
        if (!rule_name(p, key) || item.start == item.end)
            return rule_fail(p, RULE_INVALID, key.start, "expected metadata key and value");
        if (key.end - key.start > RULE_MAX_NAME || rule->metadata_count == RULE_MAX_METADATA)
            return rule_fail(p, RULE_LIMIT, key.start, "metadata limit exceeded");
        rule->metadata[rule->metadata_count++] =
            (struct rule_pair){rule_span_of(key), rule_span_of(item)};
        opt->data.metadata.count++;
        if (last)
            return RULE_OK;
    } while (s.start < s.end);
    return rule_fail(p, RULE_INVALID, s.start, "missing metadata after comma");
}

static enum rule_status apply_option(struct rule_parser *p, struct option_state *state,
                                     struct rule_option *opt, const struct keyword *kw,
                                     struct rule_slice value, bool has_value)
{
    if (kw == NULL) {
        if (has_value && value.start == value.end)
            return rule_fail(p, RULE_INVALID, value.start, "missing option value");
        opt->data.text = rule_span_of(value);
        p->rule->has_unsupported = true;
        return RULE_OK;
    }
    opt->kind = kw->kind;
    if (flag_only(opt->kind)
            ? has_value
            : (has_value || opt->kind != RULE_KW_FAST_PATTERN) && value.start == value.end)
        return rule_fail(p, RULE_INVALID, value.start,
                         flag_only(opt->kind) ? "unexpected option value" : "missing option value");

    if (modifier(opt->kind)) {
        if (state->target == UINT8_MAX)
            return rule_fail(p, RULE_INVALID, opt->name.offset, "content modifier without content");
        const uint32_t flag = 1U << opt->kind;
        if ((state->modifiers & flag) != 0)
            return rule_fail(p, RULE_INVALID, opt->name.offset, "duplicate content modifier");
        state->modifiers |= flag;
        opt->target = state->target;
    }

    switch (opt->kind) {
    case RULE_KW_CONTENT:
        if (state->content_count == RULE_MAX_CONTENTS)
            return rule_fail(p, RULE_LIMIT, opt->name.offset, "too many content options");
        if (!quoted(p, &value, &opt->data.content.negated))
            return rule_fail(p, RULE_INVALID, value.start, "expected quoted content");
        state->content_count++;
        state->target = p->rule->option_count;
        state->modifiers = 0;
        opt->data.content.buffer = state->buffer;
        return decode(p, value, &opt->data.content.bytes, true);
    case RULE_KW_NOCASE:
        return RULE_OK;
    case RULE_KW_FAST_PATTERN:
        if (has_value && !fast_pattern(p, value, opt))
            return rule_fail(p, RULE_INVALID, value.start, "invalid fast_pattern value");
        return RULE_OK;
    case RULE_KW_OFFSET:
    case RULE_KW_DEPTH:
    case RULE_KW_DISTANCE:
    case RULE_KW_WITHIN:
        if (!position(p, value, opt))
            return rule_fail(p, RULE_INVALID, value.start, "invalid content position");
        return RULE_OK;
    case RULE_KW_PCRE:
        return parse_pcre(p, value, opt, state->buffer);
    case RULE_KW_FLOW:
        if (!flow(p, value, opt))
            return rule_fail(p, RULE_INVALID, value.start, "invalid flow flags");
        return RULE_OK;
    case RULE_KW_FLOWBITS:
        if (!flowbits(p, value, opt))
            return rule_fail(p, RULE_INVALID, value.start, "invalid flowbits expression");
        return RULE_OK;
    case RULE_KW_THRESHOLD:
        if (!threshold(p, value, opt))
            return rule_fail(p, RULE_INVALID, value.start, "invalid threshold");
        return RULE_OK;
    case RULE_KW_FLAGS:
        if (!tcp_flags(p, value, opt)) {
            opt->kind = RULE_KW_UNSUPPORTED;
            opt->data.text = rule_span_of(value);
            p->rule->has_unsupported = true;
        }
        return RULE_OK;
    case RULE_KW_SID:
    case RULE_KW_REV: {
        uint32_t *n = opt->kind == RULE_KW_SID ? &p->rule->sid : &p->rule->rev;
        if (*n != 0 || !rule_uint(p, value, UINT32_MAX, n) || *n == 0)
            return rule_fail(p, RULE_INVALID, value.start, "invalid or duplicate sid/rev");
        opt->data.number = *n;
        return RULE_OK;
    }
    case RULE_KW_MSG:
        if (!quoted(p, &value, NULL))
            return rule_fail(p, RULE_INVALID, value.start, "expected quoted message");
        return decode(p, value, &opt->data.text, false);
    case RULE_KW_CLASSTYPE:
        if (!rule_name(p, value))
            return rule_fail(p, RULE_INVALID, value.start, "invalid classtype");
        opt->data.text = rule_span_of(value);
        return RULE_OK;
    case RULE_KW_REFERENCE: {
        const struct rule_slice type = split(p, &value, ',');
        value = rule_trim(p, value);
        const bool is_quoted = quoted(p, &value, NULL);
        if (!rule_name(p, type) || value.start == value.end)
            return rule_fail(p, RULE_INVALID, type.start, "expected reference type and value");
        opt->data.reference.key = rule_span_of(type);
        if (is_quoted)
            return decode(p, value, &opt->data.reference.value, false);
        opt->data.reference.value = rule_span_of(value);
        return RULE_OK;
    }
    case RULE_KW_METADATA:
        return metadata(p, value, opt);
    case RULE_KW_BUFFER:
        opt->data.buffer = kw->buffer;
        state->buffer = kw->buffer;
        state->target = UINT8_MAX;
        return RULE_OK;
    case RULE_KW_LEGACY_BUFFER:
        opt->data.buffer = kw->buffer;
        p->rule->options[opt->target].data.content.buffer = kw->buffer;
        return RULE_OK;
    default:
        return rule_fail(p, RULE_INVALID, opt->name.offset, "invalid option");
    }
}

static enum rule_status scan_value(struct rule_parser *p, struct rule_slice *value)
{
    bool in_quotes = false;
    size_t quote_start = 0;
    const uint8_t *bytes = p->rule->bytes;
    for (; p->pos < p->length; p->pos++) {
        const uint8_t c = bytes[p->pos];
        if (c == '\\') {
            if (p->pos + 1U == p->length)
                return rule_fail(p, RULE_INVALID, p->pos, "incomplete escape");
            p->pos++;
        } else if (c == '"') {
            in_quotes = !in_quotes;
            if (in_quotes)
                quote_start = p->pos;
        } else if (!in_quotes) {
            if (c == ';') {
                *value = rule_trim(p, (struct rule_slice){value->start, p->pos});
                if (value->end - value->start > RULE_MAX_VALUE)
                    return rule_fail(p, RULE_LIMIT, value->start, "option value too long");
                return RULE_OK;
            }
            if (c == ')')
                break;
        }
    }
    return rule_fail(p, RULE_INVALID, in_quotes ? quote_start : p->pos,
                     in_quotes ? "unterminated quoted value" : "expected option semicolon");
}

enum rule_status rule_parse_options(struct rule_parser *p)
{
    struct option_state state = {.target = UINT8_MAX};
    const uint8_t *bytes = p->rule->bytes;
    rule_skip_space(p);
    if (p->pos == p->length || bytes[p->pos] != '(')
        return rule_fail(p, RULE_INVALID, p->pos, "expected rule options");
    p->pos++;
    for (;;) {
        rule_skip_space(p);
        if (p->pos == p->length)
            return rule_fail(p, RULE_INVALID, p->pos, "expected closing parenthesis");
        if (bytes[p->pos] == ')')
            break;
        if (p->rule->option_count == RULE_MAX_OPTIONS)
            return rule_fail(p, RULE_LIMIT, p->pos, "too many options");
        struct rule_slice key = {.start = p->pos};
        while (p->pos < p->length && !rule_space(bytes[p->pos]) &&
               strchr(":;()", bytes[p->pos]) == NULL)
            p->pos++;
        key.end = p->pos;
        if (key.end - key.start > RULE_MAX_NAME)
            return rule_fail(p, RULE_LIMIT, key.start, "option name too long");
        if (!rule_name(p, key))
            return rule_fail(p, RULE_INVALID, key.start, "invalid option name");
        rule_skip_space(p);
        const bool has_value = p->pos < p->length && bytes[p->pos] == ':';
        struct rule_slice value = {p->pos, p->pos};
        if (has_value) {
            value.start = ++p->pos;
            const enum rule_status status = scan_value(p, &value);
            if (status != RULE_OK)
                return status;
        } else if (p->pos == p->length || bytes[p->pos] != ';') {
            return rule_fail(p, RULE_INVALID, p->pos, "expected option colon or semicolon");
        }
        const struct keyword *kw = NULL;
        for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
            if (keyword_equal(p, key, keywords[i].name)) {
                kw = &keywords[i];
                break;
            }
        }
        struct rule_option *opt = &p->rule->options[p->rule->option_count];
        opt->name = rule_span_of(key);
        opt->target = UINT8_MAX;
        const enum rule_status status = apply_option(p, &state, opt, kw, value, has_value);
        if (status != RULE_OK)
            return status;
        p->rule->option_count++;
        p->pos++;
    }
    if (p->rule->sid == 0)
        return rule_fail(p, RULE_INVALID, p->pos, "missing sid");
    p->pos++;
    rule_skip_space(p);
    if (p->pos != p->length)
        return rule_fail(p, RULE_INVALID, p->pos, "unexpected text after rule");
    return RULE_OK;
}
