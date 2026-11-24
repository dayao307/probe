#include <stddef.h>
#include <string.h>

#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>

#include "event.h"
#include "gen/xdr_fields.h"

struct field_table {
    const char *name;
    const struct dp_xdr_field_desc *fields;
    size_t count;
    uint16_t first_id;
    uint16_t count_id;
};

static void test_generated_field_tables(void **state)
{
    const struct field_table tables[] = {
        {
            .name = "session",
            .fields = dp_xdr_session_fields,
            .count = dp_xdr_session_field_count,
            .first_id = DP_XDR_SESSION_FIELD_BASE,
            .count_id = DP_XDR_SESSION_FIELD_COUNT,
        },
        {
            .name = "http",
            .fields = dp_xdr_http_fields,
            .count = dp_xdr_http_field_count,
            .first_id = DP_XDR_HTTP_FIELD_BASE,
            .count_id = DP_XDR_HTTP_FIELD_COUNT,
        },
        {
            .name = "dns",
            .fields = dp_xdr_dns_fields,
            .count = dp_xdr_dns_field_count,
            .first_id = DP_XDR_DNS_FIELD_BASE,
            .count_id = DP_XDR_DNS_FIELD_COUNT,
        },
        {
            .name = "tls",
            .fields = dp_xdr_tls_fields,
            .count = dp_xdr_tls_field_count,
            .first_id = DP_XDR_TLS_FIELD_BASE,
            .count_id = DP_XDR_TLS_FIELD_COUNT,
        },
        {
            .name = "quic",
            .fields = dp_xdr_quic_fields,
            .count = dp_xdr_quic_field_count,
            .first_id = DP_XDR_QUIC_FIELD_BASE,
            .count_id = DP_XDR_QUIC_FIELD_COUNT,
        },
        {
            .name = "mail",
            .fields = dp_xdr_mail_fields,
            .count = dp_xdr_mail_field_count,
            .first_id = DP_XDR_MAIL_FIELD_BASE,
            .count_id = DP_XDR_MAIL_FIELD_COUNT,
        },
        {
            .name = "ftp",
            .fields = dp_xdr_ftp_fields,
            .count = dp_xdr_ftp_field_count,
            .first_id = DP_XDR_FTP_FIELD_BASE,
            .count_id = DP_XDR_FTP_FIELD_COUNT,
        },
        {
            .name = "smb",
            .fields = dp_xdr_smb_fields,
            .count = dp_xdr_smb_field_count,
            .first_id = DP_XDR_SMB_FIELD_BASE,
            .count_id = DP_XDR_SMB_FIELD_COUNT,
        },
        {
            .name = "remote",
            .fields = dp_xdr_remote_fields,
            .count = dp_xdr_remote_field_count,
            .first_id = DP_XDR_REMOTE_FIELD_BASE,
            .count_id = DP_XDR_REMOTE_FIELD_COUNT,
        },
        {
            .name = "db",
            .fields = dp_xdr_db_fields,
            .count = dp_xdr_db_field_count,
            .first_id = DP_XDR_DB_FIELD_BASE,
            .count_id = DP_XDR_DB_FIELD_COUNT,
        },
        {
            .name = "auth",
            .fields = dp_xdr_auth_fields,
            .count = dp_xdr_auth_field_count,
            .first_id = DP_XDR_AUTH_FIELD_BASE,
            .count_id = DP_XDR_AUTH_FIELD_COUNT,
        },
        {
            .name = "dhcp",
            .fields = dp_xdr_dhcp_fields,
            .count = dp_xdr_dhcp_field_count,
            .first_id = DP_XDR_DHCP_FIELD_BASE,
            .count_id = DP_XDR_DHCP_FIELD_COUNT,
        },
        {
            .name = "basic",
            .fields = dp_xdr_basic_fields,
            .count = dp_xdr_basic_field_count,
            .first_id = DP_XDR_BASIC_FIELD_BASE,
            .count_id = DP_XDR_BASIC_FIELD_COUNT,
        },
        {
            .name = "file",
            .fields = dp_xdr_file_fields,
            .count = dp_xdr_file_field_count,
            .first_id = DP_XDR_FILE_FIELD_BASE,
            .count_id = DP_XDR_FILE_FIELD_COUNT,
        },
        {
            .name = "alert",
            .fields = dp_xdr_alert_fields,
            .count = dp_xdr_alert_field_count,
            .first_id = DP_XDR_ALERT_FIELD_BASE,
            .count_id = DP_XDR_ALERT_FIELD_COUNT,
        },
    };

    (void)state;
    for (size_t table_index = 0; table_index < sizeof(tables) / sizeof(tables[0]); table_index++) {
        const struct field_table *table = &tables[table_index];
        assert_true(table->first_id > DP_EVENT_FILE);
        assert_int_equal(table->count, table->count_id);
        for (size_t field_index = 0; field_index < table->count; field_index++) {
            const struct dp_xdr_field_desc *field = &table->fields[field_index];
            assert_non_null(field->name);
            assert_true(field->name[0] != '\0');
            if (field->type == DP_XDR_TYPE_STRING || field->type == DP_XDR_TYPE_BYTES ||
                field->type == DP_XDR_TYPE_LIST_STRING || field->type == DP_XDR_TYPE_LIST_U16) {
                assert_true(field->max_len > 0);
            }
            for (size_t other_index = field_index + 1; other_index < table->count; other_index++) {
                assert_string_not_equal(field->name, table->fields[other_index].name);
            }
        }
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_generated_field_tables),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
