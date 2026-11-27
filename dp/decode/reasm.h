#ifndef PROBE_DP_DECODE_REASM_H
#define PROBE_DP_DECODE_REASM_H

#include "decode.h"

/* 模块内重组结果。 / Module-internal reassembly outcome. */
enum dp_reasm_result {
    DP_REASM_DROP = 0,
    DP_REASM_HELD,
    DP_REASM_DONE,
};

/* 插入一个分片；HELD/DONE 时接管 *slot，DONE 时 *slot 换成重组后报文。 /
 * Insert a fragment; takes *slot on HELD/DONE and stores the reassembled packet on DONE. */
enum dp_reasm_result dp_reasm_insert(struct dp_decode_worker *worker, struct rte_mbuf **slot,
                                     struct pkt_meta *meta, const struct dp_decode_detail *d,
                                     struct dp_decode_resume *resume);

/* 把 pending 位图中的报文按 dest 批量送往其他 Worker；入队成功的槽位置空。 /
 * Send pending packets to peers by dest; enqueued slots become NULL. */
void dp_decode_redist_send(struct dp_decode_worker *worker, struct rte_mbuf **packets,
                           uint8_t *next, const uint16_t *dest, uint16_t count, uint32_t pending);

#endif
