/* author : devin_ai */

#include "rule_file.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct conversion {
    const char *path;
    bool report_only;
    bool fatal;
    uint64_t supported;
    uint64_t unsupported;
    uint64_t invalid;
};

static void json_path(const char *path)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)path; *p != 0; p++) {
        if (*p == '"' || *p == '\\')
            printf("\\%c", *p);
        else if (*p < 0x20U || *p >= 0x7fU)
            printf("\\u%04x", (unsigned)*p);
        else
            putchar(*p);
    }
    putchar('"');
}

static void base64(const uint8_t *text, size_t length)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < length; i += 3U) {
        const size_t left = length - i;
        const unsigned a = text[i];
        const unsigned b = left > 1U ? text[i + 1U] : 0U;
        const unsigned c = left > 2U ? text[i + 2U] : 0U;
        putchar(alphabet[a >> 2U]);
        putchar(alphabet[((a & 3U) << 4U) | (b >> 4U)]);
        putchar(left > 1U ? alphabet[((b & 15U) << 2U) | (c >> 6U)] : '=');
        putchar(left > 2U ? alphabet[c & 63U] : '=');
    }
}

static void convert_record(const struct rule_record *record, void *context)
{
    struct conversion *state = context;
    if (record->status != RULE_OK) {
        fprintf(stderr, "%s:%zu: error: %s\n", state->path, record->error_line, record->reason);
        if (record->status == RULE_NOMEM)
            state->fatal = true;
        else
            state->invalid++;
        return;
    }

    const struct rule *rule = record->rule;
    if (rule->has_unsupported)
        state->unsupported++;
    else
        state->supported++;
    if (!state->report_only) {
        fputs("{\"file\":", stdout);
        json_path(state->path);
        printf(",\"line\":%zu,\"sid\":%" PRIu32 ",\"rev\":%" PRIu32
               ",\"tier\":\"T%u\",\"unsupported\":[",
               record->first_line, rule->sid, rule->rev, (unsigned)rule->tier);
    }
    bool first = true;
    for (size_t i = 0; i < rule->option_count; i++) {
        const struct rule_option *option = &rule->options[i];
        if (option->kind != RULE_KW_UNSUPPORTED)
            continue;
        const struct rule_span name = option->name;
        const char *keyword = (const char *)rule->bytes + name.offset;
        const size_t line = record->lines[name.offset];
        fprintf(stderr, "%s:%zu: unsupported keyword: %.*s (sid %" PRIu32 ", T3)\n", state->path,
                line, (int)name.length, keyword, rule->sid);
        if (!state->report_only) {
            printf("%s{\"keyword\":\"%.*s\",\"line\":%zu}", first ? "" : ",", (int)name.length,
                   keyword, line);
            first = false;
        }
    }
    if (!state->report_only) {
        fputs("],\"rule_b64\":\"", stdout);
        base64(record->text, record->length);
        puts("\"}");
    }
}

static void convert_file(FILE *input, struct conversion *state)
{
    struct rule_file file = {0};
    uint8_t chunk[8192];
    size_t length;
    while (!state->fatal && (length = fread(chunk, 1, sizeof(chunk), input)) != 0)
        rule_file_feed(&file, chunk, length, convert_record, state);
    if (ferror(input)) {
        fprintf(stderr, "%s: error: read failed\n", state->path);
        state->fatal = true;
    }
    if (!state->fatal)
        rule_file_finish(&file, convert_record, state);
}

int main(int argc, char **argv)
{
    const char *usage = "Usage: rule-convert [--report] [--] FILE... (use - for stdin)\n";
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        fputs(usage, stdout);
        return 0;
    }
    struct conversion state = {0};
    int i = 1;
    if (i < argc && strcmp(argv[i], "--report") == 0) {
        state.report_only = true;
        i++;
    }
    if (i < argc && strcmp(argv[i], "--") == 0)
        i++;
    else if (i < argc && argv[i][0] == '-' && strcmp(argv[i], "-") != 0) {
        fputs(usage, stderr);
        return 2;
    }
    if (i == argc) {
        fputs(usage, stderr);
        return 2;
    }
    for (; i < argc && !state.fatal; i++) {
        state.path = argv[i];
        FILE *input = strcmp(state.path, "-") == 0 ? stdin : fopen(state.path, "rb");
        if (input == NULL) {
            fprintf(stderr, "%s: error: %s\n", state.path, strerror(errno));
            state.fatal = true;
        } else {
            convert_file(input, &state);
            if (input != stdin)
                fclose(input);
        }
    }
    if (state.report_only && !state.fatal) {
        const uint64_t parsed = state.supported + state.unsupported;
        const uint64_t total = parsed + state.invalid;
        printf("{\"total\":%" PRIu64 ",\"parsed\":%" PRIu64 ",\"supported\":%" PRIu64
               ",\"unsupported\":%" PRIu64 ",\"invalid\":%" PRIu64 ",\"support_pct\":%.2f}\n",
               total, parsed, state.supported, state.unsupported, state.invalid,
               total == 0 ? 0.0 : (double)state.supported / (double)total * 100.0);
    }
    if (fflush(stdout) == EOF || ferror(stdout) || fflush(stderr) == EOF || ferror(stderr))
        return 2;
    return state.fatal ? 2 : state.invalid != 0;
}
