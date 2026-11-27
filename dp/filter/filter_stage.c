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

static bool ipv4_cidr_match(uint32_t pkt_ip_host, uint32_t rule_ip_host, uint8_t prefix)
{
    if (prefix == 0U) {
        return true;
    }
    if (prefix >= 32U) {
        return pkt_ip_host == rule_ip_host;
    }
    uint32_t mask = ~((UINT32_C(1) << (32U - prefix)) - 1U);
    return (pkt_ip_host & mask) == (rule_ip_host & mask);
}

static bool ipv6_cidr_match(const uint8_t pkt[16], const uint8_t rule[16], uint8_t prefix)
{
    uint32_t full = (uint32_t)prefix / 8U;
    uint32_t rem = (uint32_t)prefix % 8U;
    if (full > 0U && memcmp(pkt, rule, full) != 0) {
        return false;
    }
    if (rem > 0U && full < 16U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem));
        if ((pkt[full] & mask) != (rule[full] & mask)) {
            return false;
        }
    }
    return true;
}

static bool match_mac_rule(const struct rte_mbuf *mbuf, const struct pkt_meta *meta,
                           const uint8_t *macs, bool has_macs, uint16_t vlan_host,
                           uint8_t tcp_flags, const struct dp_filter_rule *r)
{
    if (!has_macs) {
        return false;
    }
    /* Ethernet 帧头前 6 字节为目的 MAC，后 6 字节为源 MAC。 /
     * Ethernet header layout: bytes [0..5] dst MAC, bytes [6..11] src MAC. */
    if (r->has_dst_mac) {
        for (unsigned int i = 0U; i < 6U; ++i) {
            if ((macs[i] & r->dst_mac_mask[i]) != (r->dst_mac[i] & r->dst_mac_mask[i])) {
                return false;
            }
        }
    }
    if (r->has_src_mac) {
        for (unsigned int i = 0U; i < 6U; ++i) {
            if ((macs[6U + i] & r->src_mac_mask[i]) != (r->src_mac[i] & r->src_mac_mask[i])) {
                return false;
            }
        }
    }
    if ((meta->key.l4_proto & r->proto_mask) != (r->proto & r->proto_mask)) {
        return false;
    }
    uint16_t sport = rte_be_to_cpu_16(meta->key.src_port);
    uint16_t dport = rte_be_to_cpu_16(meta->key.dst_port);
    if (sport < r->src_port_min || sport > r->src_port_max || dport < r->dst_port_min ||
        dport > r->dst_port_max) {
        return false;
    }
    if (r->vlan_mask != 0U) {
        uint16_t vmask = (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | r->vlan_mask);
        uint16_t vwant = (uint16_t)(DP_FILTER_VLAN_PRESENT_BIT | (r->vlan_id & r->vlan_mask));
        if ((vlan_host & vmask) != vwant) {
            return false;
        }
    }
    if ((tcp_flags & r->tcp_flags_mask) != (r->tcp_flags & r->tcp_flags_mask)) {
        return false;
    }
    if (((uint8_t)(meta->port_id & 0xFFU) & r->port_mask) != (r->port_id & r->port_mask)) {
        return false;
    }
    if (r->ip_version == 4U) {
        uint32_t src_host = rte_be_to_cpu_32(meta->key.address.ipv4.src);
        uint32_t dst_host = rte_be_to_cpu_32(meta->key.address.ipv4.dst);
        if (!ipv4_cidr_match(src_host, r->addr.ipv4.src_ip, r->addr.ipv4.src_prefix) ||
            !ipv4_cidr_match(dst_host, r->addr.ipv4.dst_ip, r->addr.ipv4.dst_prefix)) {
            return false;
        }
    } else {
        if (!ipv6_cidr_match(meta->key.address.ipv6.src, r->addr.ipv6.src_ip,
                             r->addr.ipv6.src_prefix) ||
            !ipv6_cidr_match(meta->key.address.ipv6.dst, r->addr.ipv6.dst_ip,
                             r->addr.ipv6.dst_prefix)) {
            return false;
        }
    }
    (void)mbuf;
    return true;
}

static const struct dp_filter_mac_rule *
find_best_mac_rule(const struct rte_mbuf *mbuf, const struct pkt_meta *meta,
                   const struct dp_filter_mac_rule *mac_rules, uint32_t mac_count,
                   const struct dp_filter_acl_entry *best_acl)
{
    if (mac_count == 0U || mac_rules == NULL) {
        return NULL;
    }
    if (best_acl != NULL && (mac_rules[0].rule.priority < best_acl->priority ||
                             (mac_rules[0].rule.priority == best_acl->priority &&
                              mac_rules[0].order_idx > best_acl->order_idx))) {
        return NULL;
    }

    uint8_t mac_scratch[12];
    const uint8_t *macs = NULL;
    bool has_macs = false;
    if ((uint32_t)meta->offsets.outer_l2 + 12U <= mbuf->pkt_len) {
        macs = rte_pktmbuf_read(mbuf, meta->offsets.outer_l2, 12U, mac_scratch);
        has_macs = macs != NULL;
    }
    uint16_t vlan_host = rte_be_to_cpu_16(extract_vlan_be(mbuf, meta->offsets.outer_l2));
    uint8_t tcp_flags = extract_tcp_flags(mbuf, meta);

    for (uint32_t k = 0U; k < mac_count; ++k) {
        const struct dp_filter_mac_rule *mr = &mac_rules[k];
        if (best_acl != NULL &&
            (mr->rule.priority < best_acl->priority ||
             (mr->rule.priority == best_acl->priority && mr->order_idx > best_acl->order_idx))) {
            break;
        }
        if (match_mac_rule(mbuf, meta, macs, has_macs, vlan_host, tcp_flags, &mr->rule)) {
            return mr;
        }
    }
    return NULL;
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
            const struct dp_filter_acl_entry *best_acl = NULL;
            if (acl_match_idx[i] > 0U) {
                best_acl = acl_match_ver[i] == 4U ? &rs->v4_entries[acl_match_idx[i] - 1U]
                                                  : &rs->v6_entries[acl_match_idx[i] - 1U];
            }
            const struct dp_filter_mac_rule *best_mac = NULL;
            if (meta->key.ip_version == 4U && rs->v4_mac_count > 0U) {
                best_mac =
                    find_best_mac_rule(m, meta, rs->v4_mac_rules, rs->v4_mac_count, best_acl);
            } else if (meta->key.ip_version == 6U && rs->v6_mac_count > 0U) {
                best_mac =
                    find_best_mac_rule(m, meta, rs->v6_mac_rules, rs->v6_mac_count, best_acl);
            }

            if (best_mac != NULL) {
                dec.matched_rule_id = best_mac->rule.rule_id;
                dec.action = (uint8_t)best_mac->rule.action;
                dec.match_source = DP_FILTER_SRC_ACL;
                resolved = true;
                if (meta->key.ip_version == 4U) {
                    worker->counters.acl_v4_hits++;
                } else {
                    worker->counters.acl_v6_hits++;
                }
            } else if (best_acl != NULL) {
                dec.matched_rule_id = best_acl->rule_id;
                dec.action = best_acl->action;
                dec.match_source = DP_FILTER_SRC_ACL;
                resolved = true;
                if (acl_match_ver[i] == 4U) {
                    worker->counters.acl_v4_hits++;
                } else {
                    worker->counters.acl_v6_hits++;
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
