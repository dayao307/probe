#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <yyjson.h>
#include <zlib.h>
#ifdef DP_XDR_HAVE_ZSTD
#include <zstd.h>
#endif

#include "file_sink.h"

static void make_temp_dir(char out[256])
{
    snprintf(out, 256U, "/tmp/probe-xdr-sink-XXXXXX");
    assert_non_null(mkdtemp(out));
}

static void remove_dir_recursive(const char *dir)
{
    DIR *dp = opendir(dir);
    if (dp != NULL) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            (void)unlink(path);
        }
        closedir(dp);
    }
    (void)rmdir(dir);
}

static uint8_t *read_whole_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    long sz = ftell(fp);
    assert_true(sz >= 0);
    assert_int_equal(fseek(fp, 0, SEEK_SET), 0);
    uint8_t *buf = malloc((size_t)sz + 1U);
    assert_non_null(buf);
    if (sz > 0) {
        assert_int_equal((long)fread(buf, 1U, (size_t)sz, fp), sz);
    }
    buf[sz] = '\0';
    fclose(fp);
    if (len_out != NULL) {
        *len_out = (size_t)sz;
    }
    return buf;
}

static void compute_file_sha256(const char *path, char hex_out[65])
{
    size_t len = 0U;
    uint8_t *data = read_whole_file(path, &len);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    assert_non_null(ctx);
    assert_int_equal(EVP_DigestInit_ex(ctx, EVP_sha256(), NULL), 1);
    if (len > 0U) {
        assert_int_equal(EVP_DigestUpdate(ctx, data, len), 1);
    }
    uint8_t digest[32] = {0};
    unsigned int dlen = 0U;
    assert_int_equal(EVP_DigestFinal_ex(ctx, digest, &dlen), 1);
    assert_int_equal((int)dlen, 32);
    EVP_MD_CTX_free(ctx);
    free(data);

    static const char lut[] = "0123456789abcdef";
    for (size_t i = 0U; i < 32U; i++) {
        hex_out[2U * i] = lut[digest[i] >> 4U];
        hex_out[2U * i + 1U] = lut[digest[i] & 0x0FU];
    }
    hex_out[64] = '\0';
}

struct fake_clock {
    uint64_t now_ns;
};

static uint64_t read_fake_clock(void *arg) { return ((struct fake_clock *)arg)->now_ns; }

static size_t list_ok_files(const char *dir, char names[][256], size_t max_names)
{
    DIR *dp = opendir(dir);
    assert_non_null(dp);
    size_t n = 0U;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        size_t len = strlen(de->d_name);
        if (de->d_name[0] == '.') {
            continue;
        }
        if (len > 3U && strcmp(de->d_name + len - 3U, ".ok") == 0) {
            if (n < max_names) {
                snprintf(names[n], 256U, "%s", de->d_name);
            }
            n++;
        }
    }
    closedir(dp);
    return n;
}

static void assert_no_tmp_files(const char *dir)
{
    DIR *dp = opendir(dir);
    assert_non_null(dp);
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        assert_int_not_equal(de->d_name[0], '.');
    }
    closedir(dp);
}

static void verify_ok_manifest(const char *dir, const char *ok_name, uint64_t expected_records,
                               uint64_t expected_first, uint64_t expected_last,
                               const char *expected_format, const char *expected_comp,
                               char data_path_out[512])
{
    char ok_path[512];
    snprintf(ok_path, sizeof(ok_path), "%s/%s", dir, ok_name);
    size_t ok_len = 0U;
    uint8_t *ok_raw = read_whole_file(ok_path, &ok_len);
    yyjson_doc *doc = yyjson_read((const char *)ok_raw, ok_len, 0U);
    assert_non_null(doc);
    yyjson_val *root = yyjson_doc_get_root(doc);
    assert_true(yyjson_is_obj(root));

    const char *file = yyjson_get_str(yyjson_obj_get(root, "file"));
    assert_non_null(file);
    if (file == NULL) {
        yyjson_doc_free(doc);
        free(ok_raw);
        return;
    }
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "format")), expected_format);
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "compression")), expected_comp);
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "schema_version")), "1.0.0");
    assert_int_equal((int)yyjson_get_uint(yyjson_obj_get(root, "record_count")),
                     (int)expected_records);
    assert_int_equal((int)yyjson_get_uint(yyjson_obj_get(root, "first_out_seq")),
                     (int)expected_first);
    assert_int_equal((int)yyjson_get_uint(yyjson_obj_get(root, "last_out_seq")),
                     (int)expected_last);

    char data_path[512];
    snprintf(data_path, sizeof(data_path), "%s/%s", dir, file);
    struct stat st;
    assert_int_equal(stat(data_path, &st), 0);
    assert_int_equal((int)yyjson_get_uint(yyjson_obj_get(root, "file_size")), (int)st.st_size);

    char actual_sha[65];
    compute_file_sha256(data_path, actual_sha);
    assert_string_equal(yyjson_get_str(yyjson_obj_get(root, "sha256")), actual_sha);

    if (data_path_out != NULL) {
        snprintf(data_path_out, 512U, "%s", data_path);
    }
    yyjson_doc_free(doc);
    free(ok_raw);
}

static void test_jsonl_rotation_and_ok(void **state)
{
    (void)state;
    char dir[256];
    make_temp_dir(dir);
    struct fake_clock clk = {.now_ns = UINT64_C(1700000000000000000)};

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "probe01",
        .format = DP_XDR_FORMAT_JSONL,
        .compression = DP_XDR_COMP_NONE,
        .rotate_sec = 60U,
        .max_file_bytes = 110U,
        .now_ns_fn = read_fake_clock,
        .clock_arg = &clk,
    };
    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    assert_non_null(sink);

    const char *r1 = "{\"out_seq\":1,\"record_type\":\"session\",\"src_ip\":\"10.0.0.1\"}";
    const char *r2 = "{\"out_seq\":2,\"record_type\":\"session\",\"src_ip\":\"10.0.0.2\"}";
    const char *r3 = "{\"out_seq\":3,\"record_type\":\"session\",\"src_ip\":\"10.0.0.3\"}";
    const char *r4 = "{\"out_seq\":4,\"record_type\":\"http\",\"http_host\":\"example.com\"}";

    /* 前两条触发大小切分（>=120B），第 3 条开启新文件，时间推进后 tick 切分。 */
    assert_true(dp_xdr_file_sink_write(sink, DP_XDR_SESSION, r1, strlen(r1)));
    assert_true(dp_xdr_file_sink_write(sink, DP_XDR_SESSION, r2, strlen(r2)));
    assert_true(dp_xdr_file_sink_write(sink, DP_XDR_SESSION, r3, strlen(r3)));
    assert_true(dp_xdr_file_sink_write(sink, DP_XDR_HTTP, r4, strlen(r4)));

    clk.now_ns += UINT64_C(65) * UINT64_C(1000000000);
    dp_xdr_file_sink_tick(sink);
    assert_true(dp_xdr_file_sink_flush(sink));
    assert_no_tmp_files(dir);

    struct dp_xdr_file_sink_stats st;
    dp_xdr_file_sink_stats(sink, &st);
    assert_int_equal((int)st.records_written, 4);
    assert_int_equal((int)st.files_completed, 3);
    assert_int_equal((int)st.write_errors, 0);

    char oks[8][256];
    size_t nok = list_ok_files(dir, oks, 8U);
    assert_int_equal((int)nok, 3);

    int verified_session1 = 0;
    int verified_session2 = 0;
    int verified_http = 0;
    for (size_t i = 0U; i < nok; i++) {
        if (strstr(oks[i], "probe01_session_") != NULL && strstr(oks[i], "_000001.jsonl.ok")) {
            verify_ok_manifest(dir, oks[i], 2U, 1U, 2U, "jsonl", "none", NULL);
            verified_session1++;
        } else if (strstr(oks[i], "probe01_session_") != NULL &&
                   strstr(oks[i], "_000002.jsonl.ok")) {
            verify_ok_manifest(dir, oks[i], 1U, 3U, 3U, "jsonl", "none", NULL);
            verified_session2++;
        } else if (strstr(oks[i], "probe01_http_") != NULL && strstr(oks[i], "_000001.jsonl.ok")) {
            verify_ok_manifest(dir, oks[i], 1U, 4U, 4U, "jsonl", "none", NULL);
            verified_http++;
        }
    }
    assert_int_equal(verified_session1, 1);
    assert_int_equal(verified_session2, 1);
    assert_int_equal(verified_http, 1);

    dp_xdr_file_sink_destroy(sink);
    remove_dir_recursive(dir);
}

static void test_csv_and_template(void **state)
{
    (void)state;
    char dir[256];
    make_temp_dir(dir);
    struct fake_clock clk = {.now_ns = UINT64_C(1700000000000000000)};

    const struct dp_xdr_template_field cols[] = {
        {.source = "out_seq", .alias = "seq"},
        {.source = "src_ip", .alias = "client"},
        {.source = "http_host", .alias = "host"},
        {.source = "note", .alias = "remark"},
    };
    const struct dp_xdr_template tpl = {
        .fields = cols,
        .field_count = 4U,
        .csv_delimiter = '|',
    };

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "probe02",
        .format = DP_XDR_FORMAT_CSV,
        .compression = DP_XDR_COMP_NONE,
        .now_ns_fn = read_fake_clock,
        .clock_arg = &clk,
    };
    cfg.templates[DP_XDR_HTTP] = &tpl;

    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    assert_non_null(sink);

    const char *rec =
        "{\"out_seq\":7,\"src_ip\":\"10.1.1.1\",\"http_host\":\"a|b\",\"note\":\"hi \\\"q\\\"\"}";
    assert_true(dp_xdr_file_sink_write(sink, DP_XDR_HTTP, rec, strlen(rec)));
    assert_true(dp_xdr_file_sink_flush(sink));

    char oks[4][256];
    assert_int_equal((int)list_ok_files(dir, oks, 4U), 1);
    char data_path[512];
    verify_ok_manifest(dir, oks[0], 1U, 7U, 7U, "csv", "none", data_path);

    size_t len = 0U;
    uint8_t *csv = read_whole_file(data_path, &len);
    assert_string_equal((const char *)csv, "#schema_version=1.0.0\n"
                                           "seq|client|host|remark\n"
                                           "7|10.1.1.1|\"a|b\"|\"hi \"\"q\"\"\"\n");
    free(csv);

    dp_xdr_file_sink_destroy(sink);
    remove_dir_recursive(dir);
}

static void test_gzip_compression_thread(void **state)
{
    (void)state;
    char dir[256];
    make_temp_dir(dir);
    struct fake_clock clk = {.now_ns = UINT64_C(1700000000000000000)};

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "probe-gz",
        .format = DP_XDR_FORMAT_JSONL,
        .compression = DP_XDR_COMP_GZIP,
        .compression_level = 1,
        .now_ns_fn = read_fake_clock,
        .clock_arg = &clk,
    };
    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    assert_non_null(sink);

    for (uint64_t i = 1U; i <= 50U; i++) {
        char buf[128];
        int n = snprintf(
            buf, sizeof(buf),
            "{\"out_seq\":%" PRIu64 ",\"record_type\":\"dns\",\"dns_qname\":\"a.com\"}", i);
        assert_true(n > 0);
        assert_true(dp_xdr_file_sink_write_seq(sink, DP_XDR_DNS, i, buf, (size_t)n));
    }
    assert_true(dp_xdr_file_sink_flush(sink));
    assert_no_tmp_files(dir);

    char oks[4][256];
    assert_int_equal((int)list_ok_files(dir, oks, 4U), 1);
    char gz_path[512];
    verify_ok_manifest(dir, oks[0], 50U, 1U, 50U, "jsonl", "gzip", gz_path);

    /* 用 zlib 解压回读并核对行数。 */
    gzFile gf = gzopen(gz_path, "rb");
    assert_non_null(gf);
    char line[256];
    int lines = 0;
    while (gzgets(gf, line, (int)sizeof(line)) != NULL) {
        lines++;
    }
    gzclose(gf);
    assert_int_equal(lines, 50);

    struct dp_xdr_file_sink_stats st;
    dp_xdr_file_sink_stats(sink, &st);
    assert_int_equal((int)st.compress_completed, 1);
    assert_int_equal((int)st.compress_errors, 0);

    dp_xdr_file_sink_destroy(sink);
    remove_dir_recursive(dir);
}

#ifdef DP_XDR_HAVE_ZSTD
static void test_zstd_compression_thread(void **state)
{
    (void)state;
    char dir[256];
    make_temp_dir(dir);
    struct fake_clock clk = {.now_ns = UINT64_C(1700000000000000000)};

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "probe-zst",
        .format = DP_XDR_FORMAT_JSONL,
        .compression = DP_XDR_COMP_ZSTD,
        .compression_level = 1,
        .now_ns_fn = read_fake_clock,
        .clock_arg = &clk,
    };
    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    assert_non_null(sink);

    for (uint64_t i = 1U; i <= 20U; i++) {
        char buf[128];
        int n = snprintf(buf, sizeof(buf), "{\"out_seq\":%" PRIu64 ",\"app\":\"tls\"}", i);
        assert_true(n > 0);
        assert_true(dp_xdr_file_sink_write_seq(sink, DP_XDR_TLS, i, buf, (size_t)n));
    }
    assert_true(dp_xdr_file_sink_flush(sink));
    assert_no_tmp_files(dir);

    char oks[4][256];
    assert_int_equal((int)list_ok_files(dir, oks, 4U), 1);
    char zst_path[512];
    verify_ok_manifest(dir, oks[0], 20U, 1U, 20U, "jsonl", "zstd", zst_path);

    size_t clen = 0U;
    uint8_t *cdata = read_whole_file(zst_path, &clen);
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    assert_non_null(dctx);
    uint8_t out[8192];
    ZSTD_inBuffer inb = {cdata, clen, 0U};
    ZSTD_outBuffer outb = {out, sizeof(out) - 1U, 0U};
    size_t rc = ZSTD_decompressStream(dctx, &outb, &inb);
    assert_false(ZSTD_isError(rc));
    assert_int_equal((int)rc, 0);
    out[outb.pos] = '\0';
    int lines = 0;
    for (size_t i = 0U; i < outb.pos; i++) {
        if (out[i] == '\n') {
            lines++;
        }
    }
    assert_int_equal(lines, 20);
    ZSTD_freeDCtx(dctx);
    free(cdata);

    dp_xdr_file_sink_destroy(sink);
    remove_dir_recursive(dir);
}
#endif

static void test_dir_quota_eviction(void **state)
{
    (void)state;
    char dir[256];
    make_temp_dir(dir);
    struct fake_clock clk = {.now_ns = UINT64_C(1700000000000000000)};

    struct dp_xdr_file_sink_config cfg = {
        .dir = dir,
        .device_id = "probe-cap",
        .format = DP_XDR_FORMAT_JSONL,
        .compression = DP_XDR_COMP_NONE,
        .max_file_bytes = 90U,
        .max_dir_bytes = 900U,
        .disable_sync = true,
        .now_ns_fn = read_fake_clock,
        .clock_arg = &clk,
    };
    struct dp_xdr_file_sink *sink = dp_xdr_file_sink_create(&cfg);
    assert_non_null(sink);

    for (uint64_t i = 1U; i <= 10U; i++) {
        char buf[160];
        int n = snprintf(buf, sizeof(buf),
                         "{\"out_seq\":%" PRIu64 ",\"padding\":\"012345678901234567890123456789"
                         "0123456789012345678901234567890123456789\"}",
                         i);
        assert_true(n > 0);
        clk.now_ns += UINT64_C(1000000000);
        assert_true(dp_xdr_file_sink_write_seq(sink, DP_XDR_SESSION, i, buf, (size_t)n));
    }
    assert_true(dp_xdr_file_sink_flush(sink));

    struct dp_xdr_file_sink_stats st;
    dp_xdr_file_sink_stats(sink, &st);
    assert_int_equal((int)st.files_completed, 10);
    assert_true(st.evicted_files >= 5U);
    assert_true(st.evicted_bytes > 0U);
    assert_true(st.dir_bytes <= cfg.max_dir_bytes);

    dp_xdr_file_sink_destroy(sink);
    remove_dir_recursive(dir);
}

static void test_invalid_config_rejected(void **state)
{
    (void)state;
    struct dp_xdr_file_sink_config bad = {
        .dir = "/tmp",
        .device_id = "../escape",
    };
    assert_null(dp_xdr_file_sink_create(&bad));
    bad.device_id = "";
    assert_null(dp_xdr_file_sink_create(&bad));
    bad.device_id = "ok-dev";
    bad.compression = DP_XDR_COMP_GZIP;
    bad.compression_level = 99;
    assert_null(dp_xdr_file_sink_create(&bad));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_jsonl_rotation_and_ok),
        cmocka_unit_test(test_csv_and_template),
        cmocka_unit_test(test_gzip_compression_thread),
#ifdef DP_XDR_HAVE_ZSTD
        cmocka_unit_test(test_zstd_compression_thread),
#endif
        cmocka_unit_test(test_dir_quota_eviction),
        cmocka_unit_test(test_invalid_config_rejected),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
