#include "ftp.h"

#include <rte_byteorder.h>

struct ftp_session *ftp_attach_packet(struct ftp_worker *worker, struct pkt_meta *meta,
                                      const uint8_t *data, uint32_t length)
{
    if (worker == NULL || meta == NULL || meta->flow == NULL) {
        return NULL;
    }
    struct dp_flow *flow = meta->flow;
    struct ftp_session *s = flow->cl2.parser_state;
    const uint16_t port = meta->key.l4_proto == 6U ? 21U : 69U;
    if (s == NULL) {
        const uint16_t src = rte_be_to_cpu_16(meta->key.src_port);
        const uint16_t dst = rte_be_to_cpu_16(meta->key.dst_port);
        if (meta->key.l4_proto == 6U) {
            if (src == port || dst == port || meta->app_proto_id == FTP_APP_ID) {
                if (src == port || dst == port) {
                    meta->direction = dst == port ? 0U : 1U;
                }
                s = ftp_session_init(worker, flow, FTP_CONTROL, meta, NULL, 0U);
            } else if (meta->app_proto_id == 0U || meta->app_proto_id == FTP_DATA_APP_ID) {
                s = ftp_session_init(worker, flow, FTP_DATA, meta, NULL, 0U);
            }
        } else if (meta->key.l4_proto == 17U) {
            if (dst == port && ftp_parser_registry[1].probe(data, length, 0U)) {
                meta->direction = 0U;
                s = ftp_session_init(worker, flow, TFTP_REQUEST, meta, data, length);
            } else if (meta->app_proto_id == 0U || meta->app_proto_id == TFTP_APP_ID) {
                s = ftp_session_init(worker, flow, TFTP_DATA, meta, data, length);
            }
        }
    }
    const uint32_t app = flow->cl2.app_id;
    if (s == NULL || (app != FTP_APP_ID && app != FTP_DATA_APP_ID && app != TFTP_APP_ID) ||
        !ftp_packet_direction(s, &meta->key, &meta->direction)) {
        return NULL;
    }
    meta->app_proto_id = (uint16_t)app;
    if (app == TFTP_APP_ID) {
        struct proto_parse_ctx context = {.flow = flow, .meta = meta, .session_state = s};
        (void)proto_parser_run(ftp_parser_registry[1].parser, &context, data, length,
                               meta->direction);
    }
    return s;
}
