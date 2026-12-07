/* author : devin_ai */

#include "engine_fixture.h"
#include "flow.h"
#include "pkt_meta.h"

#include <assert.h>
#include <netinet/in.h>

static struct rule *rules[ENGINE_FIXTURE_RULES];
static struct engine_db *db;
static struct engine_worker *worker;

static void verify_hit(void *arg, const struct engine_alert *alert)
{
    const struct detect_buf *buf = arg;
    assert(alert->sid == 1 || alert->sid == 2 || alert->sid == 3);
    for (uint8_t i = 0; i < alert->hit_count; i++) {
        const struct engine_hit *hit = &alert->hits[i];
        assert(hit->buffer_id == buf->buffer_id);
        assert(hit->start <= hit->end && hit->end <= buf->length);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (worker == NULL) {
        db = engine_fixture_build(rules);
        assert(db != NULL);
        worker = engine_worker_create(db, 0, false);
        assert(worker != NULL);
    }
    if (size == 0 || size > DETECT_BUF_MAX_SIZE)
        return 0;
    struct detect_buf buf[2] = {
        {data + 1, (uint32_t)(size - 1), RULE_BUFFER_PAYLOAD, 0},
        {data + 1, (uint32_t)(size - 1), (uint16_t)(data[0] >> 3),
         (uint16_t)(data[0] & DETECT_BUF_F_TRUNCATED)},
    };
    struct dp_flow flow;
    dp_flow_init(&flow, 0, 1);
    const struct pkt_meta meta = {
        .flow = &flow,
        .key = {.ip_version = 4, .l4_proto = IPPROTO_TCP},
        .direction = (uint8_t)(data[0] >> 5),
    };
    const struct engine_context context = {.flags = data[0] & 15U, .time_ns = size};
    engine_scan(worker, buf, 1U + (data[0] & 1U), &meta, &context, verify_hit, &buf[0]);
    engine_flow_release(worker, &flow);
    return 0;
}
