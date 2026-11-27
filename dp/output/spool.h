#ifndef PROBE_OUTPUT_SPOOL_H
#define PROBE_OUTPUT_SPOOL_H

#include "output.h"

#define OUTPUT_SPOOL_PAYLOAD_MAX (16U * 1024U * 1024U)

enum output_destination { OUTPUT_DEST_KAFKA, OUTPUT_DEST_CLICKHOUSE, OUTPUT_DEST_COUNT };

/* 按目的地持久化的批次元数据。 / Persistent batch metadata for one destination. */
struct output_spool_record {
    enum output_destination destination;
    uint16_t type;
    uint32_t count;
    uint32_t length;
    uint64_t key;
};

struct output_spool;
struct output_spool_entry;

/* 由输出线程独占；插入持久化，确认后删除。 / Output-thread owned; commits insertions
 * to disk and removes entries only on acknowledgement or policy eviction. */
struct output_spool *output_spool_open(const char *directory, uint64_t limit,
                                       struct dp_output_stats *stats);
void output_spool_close(struct output_spool *spool);
bool output_spool_put(struct output_spool *spool, struct output_spool_record record,
                      const void *data);
size_t output_spool_max_payload(const struct output_spool *spool);
struct output_spool_entry *output_spool_next(struct output_spool *spool,
                                             enum output_destination destination);
struct output_spool_entry *output_spool_next_unpinned(struct output_spool *spool,
                                                      enum output_destination destination);
struct output_spool_record output_spool_metadata(const struct output_spool_entry *entry);
void *output_spool_read(struct output_spool *spool, struct output_spool_entry *entry);
void output_spool_pin(struct output_spool_entry *entry, bool pinned);
bool output_spool_ack(struct output_spool *spool, struct output_spool_entry *entry);

#endif
