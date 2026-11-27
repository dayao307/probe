#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <arpa/inet.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>

static uint32_t prefix_to_mask_be32(uint8_t prefix)
{
    if (prefix == 0U) {
        return 0U;
    }
    if (prefix >= 32U) {
        return UINT32_MAX;
    }
    uint32_t host = UINT32_MAX << (32U - prefix);
    return rte_cpu_to_be_32(host);
}

static void prefix_to_mask_v6(uint8_t prefix, uint8_t mask[16])
{
    memset(mask, 0, 16U);
    uint8_t rem = prefix > 128U ? 128U : prefix;
    for (unsigned int i = 0U; i < 16U && rem > 0U; ++i) {
        if (rem >= 8U) {
            mask[i] = 0xFFU;
            rem = (uint8_t)(rem - 8U);
        } else {
            mask[i] = (uint8_t)(0xFFU << (8U - rem));
            rem = 0U;
        }
    }
}

void dp_filter_hw_default_ops(struct dp_filter_hw_ops *ops)
{
    if (ops == NULL) {
        return;
    }
    ops->validate = rte_flow_validate;
    ops->create = rte_flow_create;
    ops->destroy = rte_flow_destroy;
    ops->flush = rte_flow_flush;
}

static bool probe_v4_action(struct dp_filter_hw_mgr *hw, enum rte_flow_action_type act_type)
{
    struct rte_flow_attr attr = {.ingress = 1U};
    struct rte_flow_item_ipv4 ip_spec;
    struct rte_flow_item_ipv4 ip_mask;
    memset(&ip_spec, 0, sizeof(ip_spec));
    memset(&ip_mask, 0, sizeof(ip_mask));
    ip_spec.hdr.src_addr = rte_cpu_to_be_32(0x0A000001U);
    ip_mask.hdr.src_addr = UINT32_MAX;

    struct rte_flow_item pattern[3];
    memset(pattern, 0, sizeof(pattern));
    pattern[0].type = RTE_FLOW_ITEM_TYPE_ETH;
    pattern[1].type = RTE_FLOW_ITEM_TYPE_IPV4;
    pattern[1].spec = &ip_spec;
    pattern[1].mask = &ip_mask;
    pattern[2].type = RTE_FLOW_ITEM_TYPE_END;

    struct rte_flow_action_count count_conf = {.id = 1U};
    struct rte_flow_action_mark mark_conf = {.id = 1U};
    struct rte_flow_action actions[2];
    memset(actions, 0, sizeof(actions));
    actions[0].type = act_type;
    if (act_type == RTE_FLOW_ACTION_TYPE_COUNT) {
        actions[0].conf = &count_conf;
    } else if (act_type == RTE_FLOW_ACTION_TYPE_MARK) {
        actions[0].conf = &mark_conf;
    }
    actions[1].type = RTE_FLOW_ACTION_TYPE_END;

    struct rte_flow_error err;
    memset(&err, 0, sizeof(err));
    return hw->ops.validate(hw->caps.port_id, &attr, pattern, actions, &err) == 0;
}

static bool probe_v6_drop(struct dp_filter_hw_mgr *hw)
{
    struct rte_flow_attr attr = {.ingress = 1U};
    struct rte_flow_item_ipv6 ip6_spec;
    struct rte_flow_item_ipv6 ip6_mask;
    memset(&ip6_spec, 0, sizeof(ip6_spec));
    memset(&ip6_mask, 0, sizeof(ip6_mask));
    ip6_spec.hdr.src_addr.a[0] = 0x20U;
    ip6_spec.hdr.src_addr.a[1] = 0x01U;
    memset(ip6_mask.hdr.src_addr.a, 0xFF, 16U);

    struct rte_flow_item pattern[3];
    memset(pattern, 0, sizeof(pattern));
    pattern[0].type = RTE_FLOW_ITEM_TYPE_ETH;
    pattern[1].type = RTE_FLOW_ITEM_TYPE_IPV6;
    pattern[1].spec = &ip6_spec;
    pattern[1].mask = &ip6_mask;
    pattern[2].type = RTE_FLOW_ITEM_TYPE_END;

    struct rte_flow_action actions[2];
    memset(actions, 0, sizeof(actions));
    actions[0].type = RTE_FLOW_ACTION_TYPE_DROP;
    actions[1].type = RTE_FLOW_ACTION_TYPE_END;

    struct rte_flow_error err;
    memset(&err, 0, sizeof(err));
    return hw->ops.validate(hw->caps.port_id, &attr, pattern, actions, &err) == 0;
}

bool dp_filter_hw_probe(struct dp_filter_hw_mgr *hw, uint16_t port_id,
                        const struct dp_filter_hw_ops *ops)
{
    if (hw == NULL) {
        return false;
    }
    memset(hw, 0, sizeof(*hw));
    hw->caps.port_id = port_id;
    hw->caps.max_rules = DP_FILTER_MAX_HW_RULES;

    if (ops != NULL) {
        hw->ops = *ops;
    } else {
        dp_filter_hw_default_ops(&hw->ops);
    }

    hw->caps.probed = true;
    if (hw->ops.validate == NULL || hw->ops.create == NULL) {
        hw->caps.supported = false;
        return false;
    }

    hw->caps.supports_drop = probe_v4_action(hw, RTE_FLOW_ACTION_TYPE_DROP);
    hw->caps.supports_count = probe_v4_action(hw, RTE_FLOW_ACTION_TYPE_COUNT);
    hw->caps.supports_mark = probe_v4_action(hw, RTE_FLOW_ACTION_TYPE_MARK);
    hw->caps.supports_ipv4 = hw->caps.supports_drop || hw->caps.supports_count;
    hw->caps.supports_ipv6 = probe_v6_drop(hw);
    hw->caps.supported = hw->caps.supports_ipv4 || hw->caps.supports_ipv6;
    return hw->caps.supported;
}

static int find_free_hw_slot(const struct dp_filter_hw_mgr *hw)
{
    for (uint32_t i = 0U; i < hw->caps.max_rules && i < DP_FILTER_MAX_HW_RULES; ++i) {
        if (!hw->entries[i].active) {
            return (int)i;
        }
    }
    return -1;
}

static bool rule_hw_eligible(const struct dp_filter_hw_mgr *hw, const struct dp_filter_rule *rule)
{
    if (!hw->caps.probed || !hw->caps.supported) {
        return false;
    }
    /* 仅高优先级丢弃或白名单仅统计规则适合网卡下沉。 /
     * Only DROP and STATS_ONLY rules are eligible for NIC offload. */
    if (rule->action == DP_FILTER_ACT_DROP && !hw->caps.supports_drop) {
        return false;
    }
    if (rule->action == DP_FILTER_ACT_STATS_ONLY && !hw->caps.supports_count) {
        return false;
    }
    if (rule->action != DP_FILTER_ACT_DROP && rule->action != DP_FILTER_ACT_STATS_ONLY) {
        return false;
    }
    if (rule->ip_version == 4U && !hw->caps.supports_ipv4) {
        return false;
    }
    if (rule->ip_version == 6U && !hw->caps.supports_ipv6) {
        return false;
    }
    /* 端口范围非单端口且非全通配时退回软件 ACL 处理。 /
     * Non-exact port ranges (neither single port nor wildcard) fall back to software ACL. */
    bool sport_exact_or_any = (rule->src_port_min == rule->src_port_max) ||
                              (rule->src_port_min == 0U && rule->src_port_max == UINT16_MAX);
    bool dport_exact_or_any = (rule->dst_port_min == rule->dst_port_max) ||
                              (rule->dst_port_min == 0U && rule->dst_port_max == UINT16_MAX);
    if (!sport_exact_or_any || !dport_exact_or_any) {
        return false;
    }
    return true;
}

enum dp_filter_hw_status dp_filter_hw_install_rule(struct dp_filter_hw_mgr *hw,
                                                   const struct dp_filter_rule *rule)
{
    if (hw == NULL || rule == NULL || !dp_filter_rule_valid(rule)) {
        return DP_FILTER_HW_ERR_ARG;
    }
    if (!rule_hw_eligible(hw, rule)) {
        hw->hw_fallback_sw++;
        return DP_FILTER_HW_FALLBACK_SW;
    }

    int slot = find_free_hw_slot(hw);
    if (slot < 0) {
        hw->hw_fallback_sw++;
        return DP_FILTER_HW_FALLBACK_SW;
    }

    struct rte_flow_attr attr = {.ingress = 1U};
    struct rte_flow_item pattern[5];
    memset(pattern, 0, sizeof(pattern));
    unsigned int p = 0U;

    struct rte_flow_item_eth eth_spec;
    struct rte_flow_item_eth eth_mask;
    memset(&eth_spec, 0, sizeof(eth_spec));
    memset(&eth_mask, 0, sizeof(eth_mask));
    pattern[p].type = RTE_FLOW_ITEM_TYPE_ETH;
    if (rule->has_src_mac || rule->has_dst_mac) {
        if (rule->has_src_mac) {
            memcpy(eth_spec.hdr.src_addr.addr_bytes, rule->src_mac, 6U);
            memcpy(eth_mask.hdr.src_addr.addr_bytes, rule->src_mac_mask, 6U);
        }
        if (rule->has_dst_mac) {
            memcpy(eth_spec.hdr.dst_addr.addr_bytes, rule->dst_mac, 6U);
            memcpy(eth_mask.hdr.dst_addr.addr_bytes, rule->dst_mac_mask, 6U);
        }
        pattern[p].spec = &eth_spec;
        pattern[p].mask = &eth_mask;
    }
    p++;

    struct rte_flow_item_vlan vlan_spec;
    struct rte_flow_item_vlan vlan_mask;
    if (rule->vlan_mask != 0U) {
        memset(&vlan_spec, 0, sizeof(vlan_spec));
        memset(&vlan_mask, 0, sizeof(vlan_mask));
        vlan_spec.hdr.vlan_tci = rte_cpu_to_be_16(rule->vlan_id & 0x0FFFU);
        vlan_mask.hdr.vlan_tci = rte_cpu_to_be_16(rule->vlan_mask & 0x0FFFU);
        pattern[p].type = RTE_FLOW_ITEM_TYPE_VLAN;
        pattern[p].spec = &vlan_spec;
        pattern[p].mask = &vlan_mask;
        p++;
    }

    struct rte_flow_item_ipv4 v4_spec;
    struct rte_flow_item_ipv4 v4_mask;
    struct rte_flow_item_ipv6 v6_spec;
    struct rte_flow_item_ipv6 v6_mask;
    if (rule->ip_version == 4U) {
        memset(&v4_spec, 0, sizeof(v4_spec));
        memset(&v4_mask, 0, sizeof(v4_mask));
        v4_spec.hdr.src_addr = rte_cpu_to_be_32(rule->addr.ipv4.src_ip);
        v4_mask.hdr.src_addr = prefix_to_mask_be32(rule->addr.ipv4.src_prefix);
        v4_spec.hdr.dst_addr = rte_cpu_to_be_32(rule->addr.ipv4.dst_ip);
        v4_mask.hdr.dst_addr = prefix_to_mask_be32(rule->addr.ipv4.dst_prefix);
        v4_spec.hdr.next_proto_id = rule->proto;
        v4_mask.hdr.next_proto_id = rule->proto_mask;
        pattern[p].type = RTE_FLOW_ITEM_TYPE_IPV4;
        pattern[p].spec = &v4_spec;
        pattern[p].mask = &v4_mask;
        p++;
    } else {
        memset(&v6_spec, 0, sizeof(v6_spec));
        memset(&v6_mask, 0, sizeof(v6_mask));
        memcpy(v6_spec.hdr.src_addr.a, rule->addr.ipv6.src_ip, 16U);
        prefix_to_mask_v6(rule->addr.ipv6.src_prefix, v6_mask.hdr.src_addr.a);
        memcpy(v6_spec.hdr.dst_addr.a, rule->addr.ipv6.dst_ip, 16U);
        prefix_to_mask_v6(rule->addr.ipv6.dst_prefix, v6_mask.hdr.dst_addr.a);
        v6_spec.hdr.proto = rule->proto;
        v6_mask.hdr.proto = rule->proto_mask;
        pattern[p].type = RTE_FLOW_ITEM_TYPE_IPV6;
        pattern[p].spec = &v6_spec;
        pattern[p].mask = &v6_mask;
        p++;
    }

    struct rte_flow_item_tcp tcp_spec;
    struct rte_flow_item_tcp tcp_mask;
    struct rte_flow_item_udp udp_spec;
    struct rte_flow_item_udp udp_mask;
    bool has_sport = (rule->src_port_min == rule->src_port_max);
    bool has_dport = (rule->dst_port_min == rule->dst_port_max);
    if (rule->proto_mask == 0xFFU && rule->proto == IPPROTO_TCP &&
        (has_sport || has_dport || rule->tcp_flags_mask != 0U)) {
        memset(&tcp_spec, 0, sizeof(tcp_spec));
        memset(&tcp_mask, 0, sizeof(tcp_mask));
        if (has_sport) {
            tcp_spec.hdr.src_port = rte_cpu_to_be_16(rule->src_port_min);
            tcp_mask.hdr.src_port = UINT16_MAX;
        }
        if (has_dport) {
            tcp_spec.hdr.dst_port = rte_cpu_to_be_16(rule->dst_port_min);
            tcp_mask.hdr.dst_port = UINT16_MAX;
        }
        if (rule->tcp_flags_mask != 0U) {
            tcp_spec.hdr.tcp_flags = rule->tcp_flags;
            tcp_mask.hdr.tcp_flags = rule->tcp_flags_mask;
        }
        pattern[p].type = RTE_FLOW_ITEM_TYPE_TCP;
        pattern[p].spec = &tcp_spec;
        pattern[p].mask = &tcp_mask;
        p++;
    } else if (rule->proto_mask == 0xFFU && rule->proto == IPPROTO_UDP &&
               (has_sport || has_dport)) {
        memset(&udp_spec, 0, sizeof(udp_spec));
        memset(&udp_mask, 0, sizeof(udp_mask));
        if (has_sport) {
            udp_spec.hdr.src_port = rte_cpu_to_be_16(rule->src_port_min);
            udp_mask.hdr.src_port = UINT16_MAX;
        }
        if (has_dport) {
            udp_spec.hdr.dst_port = rte_cpu_to_be_16(rule->dst_port_min);
            udp_mask.hdr.dst_port = UINT16_MAX;
        }
        pattern[p].type = RTE_FLOW_ITEM_TYPE_UDP;
        pattern[p].spec = &udp_spec;
        pattern[p].mask = &udp_mask;
        p++;
    }
    pattern[p].type = RTE_FLOW_ITEM_TYPE_END;

    struct rte_flow_action_count count_conf = {.id = rule->rule_id};
    struct rte_flow_action_mark mark_conf = {.id = rule->rule_id};
    struct rte_flow_action actions[3];
    memset(actions, 0, sizeof(actions));
    unsigned int a = 0U;
    if (rule->action == DP_FILTER_ACT_DROP) {
        actions[a++].type = RTE_FLOW_ACTION_TYPE_DROP;
    } else {
        actions[a].type = RTE_FLOW_ACTION_TYPE_COUNT;
        actions[a++].conf = &count_conf;
        if (hw->caps.supports_mark) {
            actions[a].type = RTE_FLOW_ACTION_TYPE_MARK;
            actions[a++].conf = &mark_conf;
        }
    }
    actions[a].type = RTE_FLOW_ACTION_TYPE_END;

    struct rte_flow_error err;
    memset(&err, 0, sizeof(err));
    if (hw->ops.validate(hw->caps.port_id, &attr, pattern, actions, &err) != 0) {
        hw->hw_fallback_sw++;
        return DP_FILTER_HW_FALLBACK_SW;
    }

    struct rte_flow *handle = hw->ops.create(hw->caps.port_id, &attr, pattern, actions, &err);
    if (handle == NULL) {
        hw->hw_fallback_sw++;
        return DP_FILTER_HW_FALLBACK_SW;
    }

    hw->entries[slot].rule_id = rule->rule_id;
    hw->entries[slot].handle = handle;
    hw->entries[slot].is_elephant = false;
    hw->entries[slot].active = true;
    hw->active_count++;
    hw->hw_installed++;
    return DP_FILTER_HW_OK;
}

enum dp_filter_hw_status dp_filter_hw_offload_elephant(struct dp_filter_hw_mgr *hw,
                                                       uint32_t rule_id,
                                                       const struct pkt_flow_key *key)
{
    if (hw == NULL || key == NULL || (key->ip_version != 4U && key->ip_version != 6U)) {
        return DP_FILTER_HW_ERR_ARG;
    }
    struct dp_filter_rule rule;
    dp_filter_rule_init(&rule);
    rule.rule_id = rule_id;
    rule.priority = RTE_ACL_MAX_PRIORITY;
    rule.action = DP_FILTER_ACT_STATS_ONLY;
    rule.ip_version = key->ip_version;
    rule.proto = key->l4_proto;
    rule.proto_mask = 0xFFU;
    rule.src_port_min = ntohs(key->src_port);
    rule.src_port_max = rule.src_port_min;
    rule.dst_port_min = ntohs(key->dst_port);
    rule.dst_port_max = rule.dst_port_min;
    if (key->ip_version == 4U) {
        rule.addr.ipv4.src_ip = ntohl(key->address.ipv4.src);
        rule.addr.ipv4.src_prefix = 32U;
        rule.addr.ipv4.dst_ip = ntohl(key->address.ipv4.dst);
        rule.addr.ipv4.dst_prefix = 32U;
    } else {
        memcpy(rule.addr.ipv6.src_ip, key->address.ipv6.src, 16U);
        rule.addr.ipv6.src_prefix = 128U;
        memcpy(rule.addr.ipv6.dst_ip, key->address.ipv6.dst, 16U);
        rule.addr.ipv6.dst_prefix = 128U;
    }

    enum dp_filter_hw_status st = dp_filter_hw_install_rule(hw, &rule);
    if (st == DP_FILTER_HW_OK) {
        for (uint32_t i = 0U; i < hw->caps.max_rules && i < DP_FILTER_MAX_HW_RULES; ++i) {
            if (hw->entries[i].active && hw->entries[i].rule_id == rule_id) {
                hw->entries[i].is_elephant = true;
                break;
            }
        }
    }
    return st;
}

bool dp_filter_hw_remove_rule(struct dp_filter_hw_mgr *hw, uint32_t rule_id)
{
    if (hw == NULL) {
        return false;
    }
    for (uint32_t i = 0U; i < hw->caps.max_rules && i < DP_FILTER_MAX_HW_RULES; ++i) {
        if (hw->entries[i].active && hw->entries[i].rule_id == rule_id) {
            struct rte_flow_error err;
            memset(&err, 0, sizeof(err));
            if (hw->ops.destroy != NULL && hw->entries[i].handle != NULL) {
                (void)hw->ops.destroy(hw->caps.port_id, hw->entries[i].handle, &err);
            }
            hw->entries[i].active = false;
            hw->entries[i].handle = NULL;
            if (hw->active_count > 0U) {
                hw->active_count--;
            }
            hw->hw_removed++;
            return true;
        }
    }
    return false;
}

void dp_filter_hw_flush(struct dp_filter_hw_mgr *hw)
{
    if (hw == NULL) {
        return;
    }
    struct rte_flow_error err;
    memset(&err, 0, sizeof(err));
    if (hw->ops.flush != NULL && hw->active_count > 0U) {
        (void)hw->ops.flush(hw->caps.port_id, &err);
    } else if (hw->ops.destroy != NULL) {
        for (uint32_t i = 0U; i < hw->caps.max_rules && i < DP_FILTER_MAX_HW_RULES; ++i) {
            if (hw->entries[i].active && hw->entries[i].handle != NULL) {
                (void)hw->ops.destroy(hw->caps.port_id, hw->entries[i].handle, &err);
            }
        }
    }
    for (uint32_t i = 0U; i < DP_FILTER_MAX_HW_RULES; ++i) {
        hw->entries[i].active = false;
        hw->entries[i].handle = NULL;
    }
    hw->hw_removed += hw->active_count;
    hw->active_count = 0U;
}
