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

#define FIELD_TABLE(record, RECORD)                                                                \
    {                                                                                              \
#record, dp_xdr_##record##_fields, dp_xdr_##record##_field_count,                          \
            DP_XDR_##RECORD##_FIELD_BASE, DP_XDR_##RECORD##_FIELD_COUNT                            \
    }

static void test_generated_field_tables(void **state)
{
    const struct field_table tables[] = {
        FIELD_TABLE(session, SESSION), FIELD_TABLE(http, HTTP), FIELD_TABLE(dns, DNS),
        FIELD_TABLE(tls, TLS),         FIELD_TABLE(quic, QUIC), FIELD_TABLE(mail, MAIL),
        FIELD_TABLE(ftp, FTP),         FIELD_TABLE(smb, SMB),   FIELD_TABLE(remote, REMOTE),
        FIELD_TABLE(db, DB),           FIELD_TABLE(auth, AUTH), FIELD_TABLE(dhcp, DHCP),
        FIELD_TABLE(basic, BASIC),     FIELD_TABLE(file, FILE), FIELD_TABLE(alert, ALERT),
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
                field->type == DP_XDR_TYPE_LIST_STRING ||
                field->type == DP_XDR_TYPE_LIST_U16) {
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
