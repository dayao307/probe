#include "pkt_meta.h"

#include <rte_common.h>

#include <string.h>

void pkt_meta_init(struct pkt_meta *meta)
{
    RTE_BUILD_BUG_ON(sizeof(struct pkt_meta) != PKT_META_PRIV_SIZE);
    if (meta != NULL) {
        memset(meta, 0, sizeof(*meta));
    }
}
