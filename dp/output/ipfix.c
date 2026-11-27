#include "sinks.h"

#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "gen/xdr_fields.h"

#define IPFIX_REFRESH_MS 30000U
#define IPFIX_IPV4_TEMPLATE 256U
#define IPFIX_TEMPLATE_COUNT 4U
#define IPFIX_PACKET_MAX 256U

struct output_ipfix {
    struct dp_output_stats *stats;
    int fd;
    uint32_t domain;
    uint32_t sequence;
    uint64_t refresh[IPFIX_TEMPLATE_COUNT];
};

struct ipfix_flow {
    const struct dp_event_tlv *src;
    const struct dp_event_tlv *dst;
    uint64_t start_ms;
    uint64_t end_ms;
    uint64_t packets[2];
    uint64_t bytes[2];
    uint16_t ports[2];
    uint8_t proto;
    bool delta;
};

static uint64_t from_le(const struct dp_event_tlv *field)
{
    uint64_t result = 0U;
    if (field->length <= sizeof(result)) {
        for (unsigned i = 0U; i < field->length; i++) {
            result |= (uint64_t)field->value[i] << (i * 8U);
        }
    }
    return result;
}

static bool decode_flow(const uint8_t *data, size_t length, struct ipfix_flow *flow,
                        struct dp_event_tlv *fields)
{
    size_t count;
    if (length < DP_EVENT_HEADER_SIZE ||
        dp_event_tlvs_decode(data + DP_EVENT_HEADER_SIZE, length - DP_EVENT_HEADER_SIZE, fields,
                             DP_EVENT_MAX_TLVS, &count) != DP_EVENT_OK) {
        return false;
    }
    uint64_t observed = 0U;
    for (size_t i = 0U; i < count; i++) {
        const struct dp_event_tlv *f = &fields[i];
        switch (f->field_id) {
        case DP_XDR_SESSION_FIELD_SRC_IP:
            flow->src = f;
            break;
        case DP_XDR_SESSION_FIELD_DST_IP:
            flow->dst = f;
            break;
        case DP_XDR_SESSION_FIELD_SRC_PORT:
            flow->ports[0] = (uint16_t)from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_DST_PORT:
            flow->ports[1] = (uint16_t)from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_PROTO:
            flow->proto = (uint8_t)from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_UP_PKTS:
            flow->packets[0] = from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_DOWN_PKTS:
            flow->packets[1] = from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_UP_BYTES:
            flow->bytes[0] = from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_DOWN_BYTES:
            flow->bytes[1] = from_le(f);
            break;
        case DP_XDR_SESSION_FIELD_START_TS:
            flow->start_ms = from_le(f) / 1000000U;
            break;
        case DP_XDR_SESSION_FIELD_END_TS:
            flow->end_ms = from_le(f) / 1000000U;
            break;
        case DP_XDR_SESSION_FIELD_TS:
            observed = from_le(f) / 1000000U;
            break;
        case DP_XDR_SESSION_FIELD_COUNTER_MODE:
            flow->delta = f->length == 5U && memcmp(f->value, "delta", 5U) == 0;
            break;
        default:
            break;
        }
    }
    if (flow->end_ms == 0U) {
        flow->end_ms = observed;
    }
    if (flow->start_ms == 0U) {
        flow->start_ms = flow->end_ms;
    }
    return flow->src != NULL && flow->dst != NULL && flow->src->length == flow->dst->length &&
           (flow->src->length == 4U || flow->src->length == 16U);
}

static uint8_t *be(uint8_t *out, uint64_t value, unsigned width)
{
    for (unsigned i = width; i != 0U; i--) {
        *out++ = (uint8_t)(value >> ((i - 1U) * 8U));
    }
    return out;
}

static uint8_t *write_template(uint8_t *out, bool ipv6, bool delta, uint16_t id)
{
    const uint16_t fields[][2] = {
        {ipv6 ? 27U : 8U, ipv6 ? 16U : 4U},
        {ipv6 ? 28U : 12U, ipv6 ? 16U : 4U},
        {7U, 2U},
        {11U, 2U},
        {4U, 1U},
        {delta ? 2U : 86U, 8U},
        {delta ? 1U : 85U, 8U},
        {152U, 8U},
        {153U, 8U},
    };
    out = be(out, 2U, 2U);
    out = be(out, 8U + sizeof(fields), 2U);
    out = be(out, id, 2U);
    out = be(out, sizeof(fields) / sizeof(fields[0]), 2U);
    for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); i++) {
        out = be(out, fields[i][0], 2U);
        out = be(out, fields[i][1], 2U);
    }
    return out;
}

static uint8_t *write_record(uint8_t *out, const struct ipfix_flow *flow, unsigned dir)
{
    const struct dp_event_tlv *src = dir == 0U ? flow->src : flow->dst;
    const struct dp_event_tlv *dst = dir == 0U ? flow->dst : flow->src;
    memcpy(out, src->value, src->length);
    out += src->length;
    memcpy(out, dst->value, dst->length);
    out += dst->length;
    out = be(out, flow->ports[dir], 2U);
    out = be(out, flow->ports[1U - dir], 2U);
    *out++ = flow->proto;
    out = be(out, flow->packets[dir], 8U);
    out = be(out, flow->bytes[dir], 8U);
    out = be(out, flow->start_ms, 8U);
    return be(out, flow->end_ms, 8U);
}

struct output_ipfix *output_ipfix_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats)
{
    const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM};
    struct addrinfo *addresses;
    const char *port = config->ipfix.port == NULL ? "4739" : config->ipfix.port;
    if (getaddrinfo(config->ipfix.host, port, &hints, &addresses) != 0) {
        return NULL;
    }
    const struct addrinfo *address = addresses;
    int fd = socket(address->ai_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    bool ok = fd >= 0 && connect(fd, address->ai_addr, address->ai_addrlen) == 0;
    freeaddrinfo(addresses);
    struct output_ipfix *sink = ok ? calloc(1U, sizeof(*sink)) : NULL;
    if (sink == NULL) {
        if (fd >= 0) {
            (void)close(fd);
        }
        return NULL;
    }
    sink->fd = fd;
    sink->stats = stats;
    sink->domain = config->ipfix.observation_domain;
    return sink;
}

void output_ipfix_send(struct output_ipfix *sink, const uint8_t *data, size_t length)
{
    struct ipfix_flow flow = {0};
    struct dp_event_tlv fields[DP_EVENT_MAX_TLVS];
    if (!decode_flow(data, length, &flow, fields)) {
        sink->stats->ipfix_skipped++;
        return;
    }
    const bool ipv6 = flow.src->length == 16U;
    const unsigned index = (flow.delta ? 2U : 0U) + (ipv6 ? 1U : 0U);
    const uint16_t id = (uint16_t)(IPFIX_IPV4_TEMPLATE + index);
    const uint64_t now = output_now_ms();
    const bool refresh = now >= sink->refresh[index];
    uint8_t packet[IPFIX_PACKET_MAX] = {0};
    uint8_t *set = packet + 16U;
    if (refresh) {
        set = write_template(set, ipv6, flow.delta, id);
    }
    uint8_t *end = set + 4U;
    unsigned count = 0U;
    if (flow.packets[0] != 0U || flow.bytes[0] != 0U ||
        (flow.packets[1] == 0U && flow.bytes[1] == 0U)) {
        end = write_record(end, &flow, 0U);
        count++;
    }
    if (flow.packets[1] != 0U || flow.bytes[1] != 0U) {
        end = write_record(end, &flow, 1U);
        count++;
    }
    const size_t set_size = ((size_t)(end - set) + 3U) & ~(size_t)3U;
    (void)be(be(set, id, 2U), set_size, 2U);
    const size_t size = (size_t)(set - packet) + set_size;
    uint8_t *header = be(be(packet, 10U, 2U), size, 2U);
    header = be(header, (uint64_t)time(NULL), 4U);
    (void)be(be(header, sink->sequence, 4U), sink->domain, 4U);
    if (send(sink->fd, packet, size, MSG_NOSIGNAL) != (ssize_t)size) {
        sink->stats->ipfix_errors++;
        return;
    }
    if (refresh) {
        sink->refresh[index] = now + IPFIX_REFRESH_MS;
    }
    sink->sequence += count;
    sink->stats->ipfix_exported += count;
}

void output_ipfix_close(struct output_ipfix *sink)
{
    (void)close(sink->fd);
    free(sink);
}
