/* author : devin_ai */

#include "engine_fixture.h"

#include <assert.h>

static struct rule *rules[ENGINE_FIXTURE_RULES];
static struct engine_db *db;
static struct engine_worker *worker;

static void verify_hit(void *arg, const struct pkt_meta *meta, const struct rule *rule,
                       const struct engine_hit *hits, uint8_t count)
{
    (void)meta;
    const struct detect_buf *buf = arg;
    assert(rule->sid == 1 || rule->sid == 2 || rule->sid == 3);
    for (uint8_t i = 0; i < count; i++) {
        assert(hits[i].buffer_id == buf->buffer_id);
        assert(hits[i].start <= hits[i].end && hits[i].end <= buf->length);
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
    engine_scan(worker, buf, 1U + (data[0] & 1U), NULL, verify_hit, &buf[0]);
    return 0;
}
