#include <inttypes.h>
#include <string.h>

#include "pcap_archive.h"

static size_t discard_body(char *data, size_t size, size_t count, void *arg)
{
    (void)data;
    if (size != 0 && count != 0) {
        *(bool *)arg = true;
    }
    return size * count;
}

bool pcap_ch_init(struct pcap_clickhouse *ch, const char *endpoint, const char *user,
                  const char *password)
{
    ch->endpoint = endpoint;
    ch->curl = curl_easy_init();
    if (ch->curl == NULL) {
        return false;
    }
    if (user != NULL) {
        curl_easy_setopt(ch->curl, CURLOPT_USERNAME, user);
        curl_easy_setopt(ch->curl, CURLOPT_PASSWORD, password != NULL ? password : "");
    }
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(ch->curl, CURLOPT_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(ch->curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    curl_easy_setopt(ch->curl, CURLOPT_POST, 1L);
    curl_easy_setopt(ch->curl, CURLOPT_CONNECTTIMEOUT_MS, 2000L);
    curl_easy_setopt(ch->curl, CURLOPT_TIMEOUT_MS, 15000L);
    curl_easy_setopt(ch->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(ch->curl, CURLOPT_WRITEFUNCTION, discard_body);
    return true;
}

void pcap_ch_destroy(struct pcap_clickhouse *ch) { curl_easy_cleanup(ch->curl); }

static bool post(struct pcap_clickhouse *ch, const char *query, const void *data, size_t size)
{
    char *escaped = curl_easy_escape(ch->curl, query, 0);
    char url[4096];
    long status = 0;
    bool has_body = false;
    CURLcode result;
    if (escaped == NULL) {
        return false;
    }
    /* Base URL 可附带 database，DML 等待服务端处理完成后再接收响应状态。 */
    int len =
        snprintf(url, sizeof(url), "%s%clightweight_deletes_sync=1&wait_end_of_query=1&query=%s",
                 ch->endpoint, strchr(ch->endpoint, '?') == NULL ? '?' : '&', escaped);
    curl_free(escaped);
    if (len < 0 || (size_t)len >= sizeof(url)) {
        return false;
    }
    curl_easy_setopt(ch->curl, CURLOPT_URL, url);
    curl_easy_setopt(ch->curl, CURLOPT_POSTFIELDS, size == 0 ? "" : data);
    curl_easy_setopt(ch->curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)size);
    curl_easy_setopt(ch->curl, CURLOPT_WRITEDATA, &has_body);
    result = curl_easy_perform(ch->curl);
    curl_easy_getinfo(ch->curl, CURLINFO_RESPONSE_CODE, &status);
    if (result != CURLE_OK || status != 200 || has_body) {
        fprintf(stderr, "ClickHouse request failed: %s, HTTP %ld\n", curl_easy_strerror(result),
                status);
        return false;
    }
    return true;
}

static uint8_t *put_string(uint8_t *dst, const char *string)
{
    size_t len = strlen(string); /* 两种已验证名称均小于 128 字节，长度只需一个 LEB128 字节。 */
    *dst++ = (uint8_t)len;
    memcpy(dst, string, len);
    return dst + len;
}

static void put_ip(uint8_t *dst, const uint8_t *src, uint8_t version)
{
    memset(dst, 0, 16);
    if (version == 4) {
        dst[10] = 0xff;
        dst[11] = 0xff;
        memcpy(dst + 12, src, 4);
    } else if (version == 6) {
        memcpy(dst, src, 16);
    }
}

bool pcap_ch_import(struct pcap_archive *archive, const struct pcap_shard *shard, FILE *index,
                    uint64_t pcap_size, const struct pcap_index_meta *meta)
{
    static const char query[] =
        "INSERT INTO pcap_index (store_id, shard, ts_ns, session_id, packet_offset, block_len, "
        "orig_len, src_ip, dst_ip, src_port, dst_port, ip_version, l4_proto, direction, reason, "
        "worker, port_id, caplen) SETTINGS async_insert=0 FORMAT RowBinary";
    uint8_t raw[DP_PCAP_INDEX_RECORD_SIZE];
    uint64_t previous_end = 0;
    uint8_t *out = archive->batch;
    for (uint64_t i = 0; i < meta->records; ++i) {
        struct dp_pcap_index_record row;
        if (fread(raw, 1, sizeof(raw), index) != sizeof(raw) ||
            !pcap_index_decode_row(raw, pcap_size, previous_end, &row)) {
            return false;
        }
        previous_end = row.offset + row.block_len;
        out = put_string(out, archive->store);
        out = put_string(out, shard->name);
        /* 与 .idx 记录的字段顺序一致，只把地址统一成 16 字节 IPv6 表示。 */
        put_ip(raw + 32, row.src, row.ip_version);
        put_ip(raw + 48, row.dst, row.ip_version);
        memcpy(out, raw, sizeof(raw));
        out += sizeof(raw);
        if ((i + 1) % PCAP_INDEX_BATCH == 0 || i + 1 == meta->records) {
            if (!post(&archive->ch, query, archive->batch, (size_t)(out - archive->batch))) {
                return false;
            }
            out = archive->batch;
        }
    }
    return true;
}

bool pcap_ch_delete(struct pcap_archive *archive, const struct pcap_shard *shard)
{
    char query[256];
    /* store_id 经过白名单校验，shard 名称由解析器重新构造。 */
    int len = snprintf(query, sizeof(query),
                       "DELETE FROM pcap_index WHERE store_id = '%s' AND shard = '%s'",
                       archive->store, shard->name);
    return len > 0 && (size_t)len < sizeof(query) && post(&archive->ch, query, NULL, 0);
}
