#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <pcap/pcap.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_errno.h>
#include <rte_malloc.h>

#define BPF_SNAPLEN 65535

static pthread_mutex_t g_pcap_compile_lock = PTHREAD_MUTEX_INITIALIZER;

static void set_err(char *err, size_t cap, const char *fmt, ...)
{
    if (err == NULL || cap == 0U) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(err, cap, fmt, args);
    va_end(args);
}

bool dp_filter_bpf_compile(const struct dp_filter_bpf_rule *rule,
                           struct dp_filter_bpf_bytecode *out, char *err, size_t err_cap)
{
    if (rule == NULL || out == NULL || rule->expr[0] == '\0') {
        set_err(err, err_cap, "invalid BPF compile arguments");
        return false;
    }
    if ((unsigned int)rule->action >= (unsigned int)DP_FILTER_ACT_COUNT) {
        set_err(err, err_cap, "invalid BPF rule action: %u", (unsigned int)rule->action);
        return false;
    }
    memset(out, 0, sizeof(*out));

    pcap_t *dead = pcap_open_dead(DLT_EN10MB, BPF_SNAPLEN);
    if (dead == NULL) {
        set_err(err, err_cap, "pcap_open_dead failed");
        return false;
    }

    struct bpf_program cbpf;
    memset(&cbpf, 0, sizeof(cbpf));

    pthread_mutex_lock(&g_pcap_compile_lock);
    int rc = pcap_compile(dead, &cbpf, rule->expr, 1, PCAP_NETMASK_UNKNOWN);
    if (rc != 0) {
        set_err(err, err_cap, "pcap_compile failed: %s", pcap_geterr(dead));
        pthread_mutex_unlock(&g_pcap_compile_lock);
        pcap_close(dead);
        return false;
    }
    pthread_mutex_unlock(&g_pcap_compile_lock);

    struct rte_bpf_prm *prm = rte_bpf_convert(&cbpf);
    pcap_freecode(&cbpf);
    pcap_close(dead);

    if (prm == NULL) {
        set_err(err, err_cap, "rte_bpf_convert failed: %s", rte_strerror(rte_errno));
        return false;
    }
    if (prm->nb_ins == 0U || prm->nb_ins > DP_FILTER_BPF_MAX_INSNS || prm->ins == NULL) {
        set_err(err, err_cap, "converted eBPF instruction count out of bounds: %u", prm->nb_ins);
        rte_free(prm);
        return false;
    }

    struct ebpf_insn *copy = calloc(prm->nb_ins, sizeof(*copy));
    if (copy == NULL) {
        set_err(err, err_cap, "out of memory copying eBPF bytecode");
        rte_free(prm);
        return false;
    }
    memcpy(copy, prm->ins, prm->nb_ins * sizeof(*copy));

    out->rule_id = rule->rule_id;
    out->action = rule->action;
    out->nb_ins = prm->nb_ins;
    out->arg_type = prm->prog_arg.type;
    out->ins = copy;

    rte_free(prm);
    return true;
}

void dp_filter_bpf_bytecode_free(struct dp_filter_bpf_bytecode *bc)
{
    if (bc == NULL) {
        return;
    }
    free(bc->ins);
    memset(bc, 0, sizeof(*bc));
}

bool dp_filter_bpf_load(const struct dp_filter_bpf_bytecode *bc, struct dp_filter_bpf_prog *out,
                        char *err, size_t err_cap)
{
    if (bc == NULL || out == NULL || bc->ins == NULL || bc->nb_ins == 0U ||
        bc->nb_ins > DP_FILTER_BPF_MAX_INSNS) {
        set_err(err, err_cap, "invalid eBPF bytecode");
        return false;
    }
    memset(out, 0, sizeof(*out));

    struct rte_bpf_prm prm;
    memset(&prm, 0, sizeof(prm));
    prm.ins = bc->ins;
    prm.nb_ins = bc->nb_ins;
    prm.prog_arg.type = bc->arg_type;
    if (bc->arg_type == RTE_BPF_ARG_PTR_MBUF) {
        prm.prog_arg.size = sizeof(struct rte_mbuf);
        prm.prog_arg.buf_size = RTE_MBUF_DEFAULT_BUF_SIZE;
    } else {
        prm.prog_arg.type = RTE_BPF_ARG_PTR;
        prm.prog_arg.size = BPF_SNAPLEN;
    }

    struct rte_bpf *bpf = rte_bpf_load(&prm);
    if (bpf == NULL) {
        set_err(err, err_cap, "rte_bpf_load failed: %s", rte_strerror(rte_errno));
        return false;
    }

    struct rte_bpf_jit jit;
    memset(&jit, 0, sizeof(jit));
    bool has_jit = (rte_bpf_get_jit(bpf, &jit) == 0 && jit.func != NULL);

    out->rule_id = bc->rule_id;
    out->action = bc->action;
    out->arg_type = prm.prog_arg.type;
    out->bpf = bpf;
    out->jit_enabled = has_jit;
    return true;
}

void dp_filter_bpf_unload(struct dp_filter_bpf_prog *prog)
{
    if (prog == NULL) {
        return;
    }
    if (prog->bpf != NULL) {
        rte_bpf_destroy(prog->bpf);
    }
    memset(prog, 0, sizeof(*prog));
}
