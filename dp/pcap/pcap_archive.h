#ifndef DP_PCAP_ARCHIVE_H
#define DP_PCAP_ARCHIVE_H

#include <stdio.h>
#include <curl/curl.h>

#include "dp_pcap.h"

#define PCAP_SHARD_NAME_SIZE 64U
#define PCAP_INDEX_BATCH 8192U
#define PCAP_INDEX_MAX_ROW (DP_PCAP_INDEX_RECORD_SIZE + 2U * PCAP_SHARD_NAME_SIZE + 2U)

/* 从最终文件名还原身份，并与索引头交叉验证。 */
struct pcap_shard {
    char name[PCAP_SHARD_NAME_SIZE];
    uint64_t opened_ns;
    uint32_t sequence;
    uint16_t instance;
};

struct pcap_index_meta {
    uint64_t opened_ns;
    uint64_t records;
    uint32_t sequence;
    uint32_t reason_hint;
    uint16_t instance;
};

struct pcap_clickhouse {
    CURL *curl;
    const char *endpoint;
};

struct pcap_archive {
    int hot;
    const char *warm_path;
    const char *store;
    uint64_t hot_limit;
    uint64_t warm_limit;
    uint64_t warm_age_ns;
    uint32_t warm_reasons;
    struct pcap_clickhouse ch;
    uint8_t *batch;
};

bool pcap_store_id_valid(const char *store);
bool pcap_shard_parse(const char *file, const char *suffix, struct pcap_shard *shard);
bool pcap_index_decode_header(const uint8_t *raw, uint64_t size, struct pcap_index_meta *meta);
bool pcap_index_decode_row(const uint8_t *raw, uint64_t pcap_size, uint64_t previous_end,
                           struct dp_pcap_index_record *row);
bool pcap_index_inspect(FILE *index, uint64_t index_size, uint64_t pcap_size,
                        const struct pcap_shard *shard, struct pcap_index_meta *meta,
                        uint32_t wanted, uint32_t *reasons);

bool pcap_ch_init(struct pcap_clickhouse *ch, const char *endpoint, const char *user,
                  const char *password);
void pcap_ch_destroy(struct pcap_clickhouse *ch);
bool pcap_ch_import(struct pcap_archive *archive, const struct pcap_shard *shard, FILE *index,
                    uint64_t pcap_size, const struct pcap_index_meta *meta);
bool pcap_ch_delete(struct pcap_archive *archive, const struct pcap_shard *shard);

int pcap_archive_open(const char *path);
bool pcap_archive_step(struct pcap_archive *archive);

#endif
