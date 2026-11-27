#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "g5sbi.h"
#include "g5sbi_h2.h"

static void count_message(void *user, const struct g5sbi_h2_message *message)
{
    unsigned *count = user;

    (void)message;
    (*count)++;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *paths[] = {
        "/nsmf-pdusession/v1/sm-contexts",
        "/nsmf-pdusession/v1/sm-contexts/abc123/modify",
        "/nsmf-pdusession/v1/sm-contexts/abc123/release",
        "/namf-comm/v1/ue-contexts/ue-1/n1-n2-messages",
    };
    struct g5sbi_config config;
    struct g5sbi_signal signal;
    struct g5sbi_h2_parser *parser;
    struct g5sbi_user_table table;
    uint8_t encoded[1024];
    size_t written = 0U;
    unsigned messages = 0U;
    uint8_t selector;

    if (data == NULL || size < 2U || size > 4096U) {
        return 0;
    }
    selector = data[0];
    g5sbi_config_init(&config, "46000");
    (void)g5sbi_parse_json(selector % 2U == 0U ? G5SBI_IF_N11 : G5SBI_IF_N16,
                           selector % 3U == 0U ? G5SBI_MSG_RESPONSE : G5SBI_MSG_REQUEST, "POST",
                           paths[selector % 4U], data + 1U, size - 1U, &config, &signal);
    g5sbi_user_table_init(&table);
    (void)g5sbi_user_table_upsert(&table, &signal, size);
    (void)g5sbi_encode_tlvs(&signal, encoded, sizeof(encoded), &written);

    parser = g5sbi_h2_parser_new(2U, 1024U);
    if (parser != NULL) {
        (void)g5sbi_h2_parser_feed(parser, data + 1U, size - 1U,
                                   selector % 2U == 0U ? G5SBI_H2_CLIENT_TO_SERVER
                                                       : G5SBI_H2_SERVER_TO_CLIENT,
                                   count_message, &messages);
        g5sbi_h2_parser_free(parser);
    }
    return 0;
}
