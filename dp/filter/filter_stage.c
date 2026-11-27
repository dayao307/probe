#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <arpa/inet.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_ether.h>

bool dp_filter_worker_init(struct dp_filter_worker *worker, struct dp_filter_manager *mgr,
                           uint16_t rcu_slot, uint8_t stats_only_stage_id,
                           struct dp_filter_elephant_ring *elephant_ring)
{
    if (worker == NULL || mgr == NULL || rcu_slot >= mgr->rcu.reader_count) {
        return false;
    }
    if (stats_only_stage_id != DP_FILTER_STAGE_NONE && stats_only_stage_id >= DP_STAGE_MAX_COUNT) {
        return false;
    }
    memset(worker, 0, sizeof(*worker));
    worker->manager = mgr;
    worker->rcu_slot = rcu_slot;
    worker->stats_only_stage_id = stats_only_stage_id;
    worker->elephant_ring = elephant_ring;
    dp_rcu_reader_init(&worker->rcu_reader);
    return true;
}

static uint16_t extract_vlan_be(const struct rte_mbuf *mbuf, uint16_t l2_off)
{
    if ((uint32_t)l2_off + 16U > mbuf->pkt_len) {
        return 0U;
    }
    uint8_t scratch[16];
    const uint8_t *hdr = rte_pktmbuf_read(mbuf, l2_off, 16U, scratch);
    if (hdr == NULL) {
        return 0U;
    }
    uint16_t etype = (uint16_t)(((uint16_t)hdr[12] << 8) | hdr[13]);
    if (etype != RTE_ETHER_TYPE_VLAN && etype != RTE_ETHER_TYPE_QINQ && etype != 0x9100U) {
        return 0U;
    }
    uint16_t tci = (uint16_t)(((uint16_t)hdr[14] << 8) | hdr[15]);
    uint16_t vid = tci & 0x0FFFU;
    return rte_cpu_to_be_16((uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | vid));
}

static uint8_t extract_tcp_flags(const struct rte_mbuf *mbuf, const struct pkt_meta *meta)
{
    if (meta->key.l4_proto != IPPROTO_TCP) {
        return 0U;
    }
    uint16_t l4_off =
        meta->offsets.inner_l4 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    if (l4_off == 0U || (uint32_t)l4_off + 14U > mbuf->pkt_len) {
        return 0U;
    }
    uint8_t scratch = 0U;
    const uint8_t *flag_ptr = rte_pktmbuf_read(mbuf, (uint32_t)l4_off + 13U, 1U, &scratch);
    return flag_ptr != NULL ? *flag_ptr : 0U;
}

static bool match_mac_entry(const struct rte_mbuf *mbuf, uint16_t l2_off,
                            const struct dp_filter_acl_entry *entry)
{
    if (entry->has_mac == 0U) {
        return true;
    }
    if ((uint32_t)l2_off + 12U > mbuf->pkt_len) {
        return false;
    }
    uint8_t scratch[12];
    const uint8_t *macs = rte_pktmbuf_read(mbuf, l2_off, 12U, scratch);
    if (macs == NULL) {
        return false;
    }
    /* Ethernet 帧头前 6 字节为目的 MAC，后 6 字节为源 MAC。 /
     * Ethernet header layout: bytes [0..5] dst MAC, bytes [6..11] src MAC. */
    if ((entry->has_mac & (1U << 1)) != 0U) {
        for (unsigned int i = 0U; i < 6U; ++i) {
            if ((macs[i] & entry->dst_mac_mask[i]) !=
                (entry->dst_mac[i] & entry->dst_mac_mask[i])) {
                return false;
            }
        }
    }
    if ((entry->has_mac & (1U << 0)) != 0U) {
        for (unsigned int i = 0U; i < 6U; ++i) {
            if ((macs[6U + i] & entry->src_mac_mask[i]) !=
                (entry->src_mac[i] & entry->src_mac_mask[i])) {
                return false;
            }
        }
    }
    return true;
}

static uint16_t filter_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                               uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    if (count == 0U) {
        return 0U;
    }

    struct dp_filter_worker *worker = ctx->user_data;
    worker->counters.packets += count;

    if (!dp_rcu_read_lock(&worker->manager->rcu, &worker->rcu_reader, worker->rcu_slot)) {
        for (uint16_t i = 0U; i < count; ++i) {
            next[i] = DP_NEXT_CONTINUE;
        }
        return count;
    }

    const struct dp_filter_ruleset *rs = dp_filter_manager_load(worker->manager);
    if (rs == NULL) {
        dp_rcu_read_unlock(&worker->manager->rcu, &worker->rcu_reader);
        for (uint16_t i = 0U; i < count; ++i) {
            next[i] = DP_NEXT_CONTINUE;
            worker->counters.default_hits++;
            worker->counters.action_counts[DP_FILTER_ACT_DETECT]++;
        }
        return count;
    }

    /* 栈上固定数组，热路径零堆分配。 / Stack-allocated batch buffers; zero heap allocation. */
    struct dp_filter_acl_key_v4 keys_v4[DP_MAX_BURST];
    const uint8_t *ptrs_v4[DP_MAX_BURST];
    uint16_t map_v4[DP_MAX_BURST];
    uint32_t res_v4[DP_MAX_BURST];
    uint16_t n_v4 = 0U;

    struct dp_filter_acl_key_v6 keys_v6[DP_MAX_BURST];
    const uint8_t *ptrs_v6[DP_MAX_BURST];
    uint16_t map_v6[DP_MAX_BURST];
    uint32_t res_v6[DP_MAX_BURST];
    uint16_t n_v6 = 0U;

    uint32_t acl_match_idx[DP_MAX_BURST];
    uint8_t acl_match_ver[DP_MAX_BURST];
    memset(acl_match_idx, 0, count * sizeof(uint32_t));
    memset(acl_match_ver, 0, count * sizeof(uint8_t));

    for (uint16_t i = 0U; i < count; ++i) {
        struct rte_mbuf *m = packets[i];
        if (m == NULL) {
            continue;
        }
        const struct pkt_meta *meta = pkt_meta_from_mbuf_const(m);
        if (meta->key.ip_version == 4U && rs->acl_v4 != NULL) {
            struct dp_filter_acl_key_v4 *k = &keys_v4[n_v4];
            k->proto = meta->key.l4_proto;
            k->pad[0] = 0U;
            k->pad[1] = 0U;
            k->pad[2] = 0U;
            k->src_ip_be = meta->key.address.ipv4.src;
            k->dst_ip_be = meta->key.address.ipv4.dst;
            k->src_port_be = meta->key.src_port;
            k->dst_port_be = meta->key.dst_port;
            k->vlan_id_be = extract_vlan_be(m, meta->offsets.outer_l2);
            k->tcp_flags = extract_tcp_flags(m, meta);
            k->port_id_low = (uint8_t)(meta->port_id & 0xFFU);
            ptrs_v4[n_v4] = (const uint8_t *)k;
            map_v4[n_v4] = i;
            n_v4++;
        } else if (meta->key.ip_version == 6U && rs->acl_v6 != NULL) {
            struct dp_filter_acl_key_v6 *k = &keys_v6[n_v6];
            k->proto = meta->key.l4_proto;
            k->pad[0] = 0U;
            k->pad[1] = 0U;
            k->pad[2] = 0U;
            memcpy(k->src_ip, meta->key.address.ipv6.src, 16U);
            memcpy(k->dst_ip, meta->key.address.ipv6.dst, 16U);
            k->src_port_be = meta->key.src_port;
            k->dst_port_be = meta->key.dst_port;
            k->vlan_id_be = extract_vlan_be(m, meta->offsets.outer_l2);
            k->tcp_flags = extract_tcp_flags(m, meta);
            k->port_id_low = (uint8_t)(meta->port_id & 0xFFU);
            ptrs_v6[n_v6] = (const uint8_t *)k;
            map_v6[n_v6] = i;
            n_v6++;
        }
    }

    if (n_v4 > 0U) {
        (void)rte_acl_classify(rs->acl_v4, ptrs_v4, res_v4, n_v4, 1U);
        for (uint16_t j = 0U; j < n_v4; ++j) {
            if (res_v4[j] > 0U && res_v4[j] <= rs->v4_count) {
                acl_match_idx[map_v4[j]] = res_v4[j];
                acl_match_ver[map_v4[j]] = 4U;
            }
        }
    }
    if (n_v6 > 0U) {
        (void)rte_acl_classify(rs->acl_v6, ptrs_v6, res_v6, n_v6, 1U);
        for (uint16_t j = 0U; j < n_v6; ++j) {
            if (res_v6[j] > 0U && res_v6[j] <= rs->v6_count) {
                acl_match_idx[map_v6[j]] = res_v6[j];
                acl_match_ver[map_v6[j]] = 6U;
            }
        }
    }

    /* 若存在 BPF 规则，按规则顺序批量执行，首条命中的规则生效。 /
     * Execute BPF rules in burst order; first matching BPF rule wins among BPF rules. */
    uint32_t bpf_hit_rule[DP_MAX_BURST];
    uint8_t bpf_hit_act[DP_MAX_BURST];
    bool bpf_matched[DP_MAX_BURST];
    memset(bpf_matched, 0, count * sizeof(bool));
    memset(bpf_hit_rule, 0, count * sizeof(uint32_t));
    memset(bpf_hit_act, 0, count * sizeof(uint8_t));

    if (rs->bpf_count > 0U) {
        void *bpf_ctxs[DP_MAX_BURST];
        uint64_t bpf_rc[DP_MAX_BURST];
        for (uint32_t b = 0U; b < rs->bpf_count; ++b) {
            const struct dp_filter_bpf_prog *prog = &rs->bpf_progs[b];
            if (prog->bpf == NULL) {
                continue;
            }
            uint16_t valid_n = 0U;
            uint16_t valid_map[DP_MAX_BURST];
            for (uint16_t i = 0U; i < count; ++i) {
                if (bpf_matched[i] || packets[i] == NULL) {
                    continue;
                }
                if (prog->arg_type == RTE_BPF_ARG_PTR_MBUF) {
                    bpf_ctxs[valid_n] = packets[i];
                } else {
                    bpf_ctxs[valid_n] = rte_pktmbuf_mtod(packets[i], void *);
                }
                valid_map[valid_n] = i;
                valid_n++;
            }
            if (valid_n == 0U) {
                break;
            }
            (void)rte_bpf_exec_burst(prog->bpf, bpf_ctxs, bpf_rc, valid_n);
            for (uint16_t j = 0U; j < valid_n; ++j) {
                if (bpf_rc[j] != 0U) {
                    uint16_t pi = valid_map[j];
                    bpf_matched[pi] = true;
                    bpf_hit_rule[pi] = prog->rule_id;
                    bpf_hit_act[pi] = (uint8_t)prog->action;
                }
            }
        }
    }

    /* 汇总逐包决策：大象流旁路 > ACL > BPF > 默认动作。 /
     * Resolve per-packet decision: elephant bypass > ACL > BPF > default action. */
    for (uint16_t i = 0U; i < count; ++i) {
        struct rte_mbuf *m = packets[i];
        if (m == NULL) {
            next[i] = DP_NEXT_DROP;
            worker->counters.action_counts[DP_FILTER_ACT_DROP]++;
            continue;
        }
        struct pkt_meta *meta = pkt_meta_from_mbuf(m);
        struct dp_filter_pkt_decision dec;
        memset(&dec, 0, sizeof(dec));
        dec.flags = DP_FILTER_META_MAGIC_FLAG;

        uint64_t flow_bytes = 0U;
        if (meta->flow != NULL &&
            dp_filter_check_elephant(meta->flow, rs->elephant_bytes_threshold, &flow_bytes)) {
            dec.action = DP_FILTER_ACT_STATS_ONLY;
            dec.match_source = DP_FILTER_SRC_ELEPHANT;
            dec.flags |= DP_FILTER_META_F_ELEPHANT;
            worker->counters.elephant_bypasses++;
            if (worker->elephant_ring != NULL) {
                struct dp_filter_elephant_candidate cand = {
                    .key = meta->key,
                    .total_bytes = flow_bytes,
                    .port_id = meta->port_id,
                    .reserved0 = 0U,
                };
                if (!dp_filter_elephant_ring_push(worker->elephant_ring, &cand)) {
                    worker->counters.elephant_ring_drops++;
                }
            }
        } else {
            bool resolved = false;
            if (acl_match_idx[i] > 0U) {
                const struct dp_filter_acl_entry *entry =
                    acl_match_ver[i] == 4U ? &rs->v4_entries[acl_match_idx[i] - 1U]
                                           : &rs->v6_entries[acl_match_idx[i] - 1U];
                if (match_mac_entry(m, meta->offsets.outer_l2, entry)) {
                    dec.matched_rule_id = entry->rule_id;
                    dec.action = entry->action;
                    dec.match_source = DP_FILTER_SRC_ACL;
                    resolved = true;
                    if (acl_match_ver[i] == 4U) {
                        worker->counters.acl_v4_hits++;
                    } else {
                        worker->counters.acl_v6_hits++;
                    }
                }
            }
            if (!resolved && bpf_matched[i]) {
                dec.matched_rule_id = bpf_hit_rule[i];
                dec.action = bpf_hit_act[i];
                dec.match_source = DP_FILTER_SRC_BPF;
                resolved = true;
                worker->counters.bpf_hits++;
            }
            if (!resolved) {
                dec.action = (uint8_t)rs->default_action;
                dec.match_source = DP_FILTER_SRC_DEFAULT;
                worker->counters.default_hits++;
            }
        }

        if (dec.action == DP_FILTER_ACT_STATS_ONLY && dec.match_source != DP_FILTER_SRC_ELEPHANT) {
            dec.flags |= DP_FILTER_META_F_WHITELIST;
            worker->counters.whitelist_bypasses++;
        } else if (dec.action == DP_FILTER_ACT_DETECT_STORE) {
            dec.flags |= DP_FILTER_META_F_STORE;
            meta->flags |= PKT_META_F_PCAP_CANDIDATE;
        }

        dp_filter_meta_set(meta, &dec);
        worker->counters.action_counts[dec.action]++;

        if (dec.action == DP_FILTER_ACT_DROP) {
            if (dec.match_source == DP_FILTER_SRC_ACL) {
                meta->drop_reason = DP_FILTER_DROP_REASON_ACL;
            } else if (dec.match_source == DP_FILTER_SRC_BPF) {
                meta->drop_reason = DP_FILTER_DROP_REASON_BPF;
            } else {
                meta->drop_reason = DP_FILTER_DROP_REASON_DEFAULT;
            }
            next[i] = DP_NEXT_DROP;
        } else if (dec.action == DP_FILTER_ACT_STATS_ONLY &&
                   worker->stats_only_stage_id != DP_FILTER_STAGE_NONE) {
            next[i] = DP_NEXT_STAGE(worker->stats_only_stage_id);
        } else {
            next[i] = DP_NEXT_CONTINUE;
        }
    }

    dp_rcu_read_unlock(&worker->manager->rcu, &worker->rcu_reader);
    return count;
}

const struct dp_stage dp_filter_stage = {
    .name = "filter",
    .process = filter_process,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};
