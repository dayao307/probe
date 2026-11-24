#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>
#include <rte_ethdev.h>

#include "dp_port.h"

/* T02 记录的 hns3 能力（最大 64 队列、32768 描述符、RETA 512、key 40 B、无硬件时间戳）。 */
static void hns3_caps(struct dp_port_caps *caps)
{
    memset(caps, 0, sizeof(*caps));
    caps->max_rx_queues = 64U;
    caps->max_tx_queues = 64U;
    caps->rx_desc_max = 32768U;
    caps->rx_desc_min = 64U;
    caps->reta_size = 512U;
    caps->hash_key_size = 40U;
    caps->max_mtu = 9702U;
    caps->max_rx_pktlen = 9728U;
    caps->rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ);
    caps->flow_type_rss_offloads = RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP;
    caps->rx_offload_capa = RTE_ETH_RX_OFFLOAD_SCATTER;
}

static void request_default(struct dp_port_request *request, uint16_t queues)
{
    request->rx_queues = queues;
    request->rx_desc = 4096U;
    request->mtu = 9600U;
    request->mbuf_data_len = 2048U;
}

static void test_symmetric_key_and_reta(void **state)
{
    uint8_t key[40];
    uint16_t reta[512];
    uint16_t i;

    (void)state;
    dp_port_rss_key_fill(key, sizeof(key));
    for (i = 0U; i < sizeof(key); i += 2U) {
        assert_int_equal(key[i], 0x6d);
        assert_int_equal(key[i + 1U], 0x5a);
    }
    assert_int_equal(dp_port_reta_fill(reta, 512U, 31U), 0);
    for (i = 0U; i < 512U; i++) {
        assert_int_equal(reta[i], i % 31U);
    }
    assert_int_not_equal(dp_port_reta_fill(reta, 512U, 0U), 0);
    assert_int_not_equal(dp_port_reta_fill(reta, DP_PORT_RETA_MAX + 1U, 4U), 0);
    assert_int_not_equal(dp_port_reta_fill(NULL, 512U, 4U), 0);
}

static void test_plan_hns3_jumbo_scatter(void **state)
{
    struct dp_port_caps caps;
    struct dp_port_request request;
    struct dp_port_plan plan;

    (void)state;
    hns3_caps(&caps);
    request_default(&request, 31U);
    assert_int_equal(dp_port_plan_build(&caps, &request, &plan, NULL, 0U), 0);
    assert_true(plan.rss_enabled);
    assert_int_equal(plan.rx_queues, 31);
    assert_int_equal(plan.tx_queues, DP_PORT_TX_QUEUES);
    assert_int_equal(plan.reta_size, 512);
    assert_int_equal(plan.rss_key_len, 40);
    assert_int_equal(plan.rss_func, 1);
    assert_int_equal(plan.mtu, 9600);
    assert_true(plan.scatter);
    assert_true((plan.rx_offloads & RTE_ETH_RX_OFFLOAD_SCATTER) != 0U);
    assert_int_equal(plan.fallbacks, DP_PORT_FB_SW_TIMESTAMP);
}

static void test_plan_fallbacks(void **state)
{
    struct dp_port_caps caps;
    struct dp_port_request request;
    struct dp_port_plan plan;
    char error[DP_PORT_ERR_MAX];

    (void)state;
    hns3_caps(&caps);
    caps.max_mtu = 1500U;
    caps.rx_desc_max = 1024U;
    caps.rx_offload_capa = RTE_ETH_RX_OFFLOAD_TIMESTAMP;
    caps.flow_type_rss_offloads = RTE_ETH_RSS_IP;
    request_default(&request, 4U);
    assert_int_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    assert_int_equal(plan.mtu, 1500);
    assert_int_equal(plan.rx_desc, 1024);
    assert_false(plan.scatter);
    assert_true((plan.fallbacks & DP_PORT_FB_MTU_CLAMPED) != 0U);
    assert_true((plan.fallbacks & DP_PORT_FB_DESC_CLAMPED) != 0U);
    assert_true((plan.fallbacks & DP_PORT_FB_RSS_HF_PARTIAL) != 0U);
    assert_true((plan.fallbacks & DP_PORT_FB_SW_TIMESTAMP) == 0U);

    /* net_pcap：无 RSS、无 SCATTER 声明 → 单队列软件后备。 */
    memset(&caps, 0, sizeof(caps));
    caps.max_rx_queues = 16U;
    caps.max_tx_queues = 16U;
    request_default(&request, 1U);
    assert_int_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    assert_false(plan.rss_enabled);
    assert_true((plan.fallbacks & DP_PORT_FB_SW_RSS) != 0U);
    assert_true((plan.fallbacks & DP_PORT_FB_NO_SCATTER) != 0U);
    request.rx_queues = 2U;
    assert_int_not_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    assert_true(error[0] != '\0');
}

static void test_plan_rejects_limits(void **state)
{
    struct dp_port_caps caps;
    struct dp_port_request request;
    struct dp_port_plan plan;
    char error[DP_PORT_ERR_MAX];

    (void)state;
    hns3_caps(&caps);
    request_default(&request, 65U);
    assert_int_not_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    request_default(&request, 0U);
    assert_int_not_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    request_default(&request, 1U);
    caps.max_tx_queues = 0U;
    assert_int_not_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    hns3_caps(&caps);
    caps.max_rx_pktlen = 60U;
    caps.max_mtu = 0U;
    assert_int_not_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    hns3_caps(&caps);
    caps.reta_size = DP_PORT_RETA_MAX * 2U;
    request_default(&request, 1U);
    assert_int_equal(dp_port_plan_build(&caps, &request, &plan, error, sizeof(error)), 0);
    assert_false(plan.rss_enabled);
    assert_int_not_equal(dp_port_plan_build(NULL, &request, &plan, error, sizeof(error)), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_symmetric_key_and_reta),
        cmocka_unit_test(test_plan_hns3_jumbo_scatter),
        cmocka_unit_test(test_plan_fallbacks),
        cmocka_unit_test(test_plan_rejects_limits),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
