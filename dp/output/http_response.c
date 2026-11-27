#include "http_response.h"

#include <string.h>
#include <strings.h>

bool output_http_response_ok(const char *response, size_t length)
{
    if ((strncmp(response, "HTTP/1.0 200 ", 13U) != 0 &&
         strncmp(response, "HTTP/1.1 200 ", 13U) != 0) ||
        strlen(response) != length) {
        return false;
    }
    const char *header = strstr(response, "\r\n");
    if (header == NULL) {
        return false;
    }
    header += 2U;
    bool chunked = false;
    while (strncmp(header, "\r\n", 2U) != 0) {
        const char *end = strstr(header, "\r\n");
        const char *colon = strchr(header, ':');
        if (end == NULL || colon == NULL || colon >= end) {
            return false;
        }
        const size_t name_length = (size_t)(colon - header);
        const char *value = colon + 1U;
        value += strspn(value, " \t");
        const char exception[] = "X-ClickHouse-Exception-Code";
        if (name_length == sizeof(exception) - 1U &&
            strncasecmp(header, exception, sizeof(exception) - 1U) == 0) {
            return false;
        }
        if (name_length == 14U && strncasecmp(header, "Content-Length", 14U) == 0 &&
            (end - value != 1 || *value != '0')) {
            return false;
        }
        if (name_length == 17U && strncasecmp(header, "Transfer-Encoding", 17U) == 0) {
            if (end - value != 7 || strncasecmp(value, "chunked", 7U) != 0) {
                return false;
            }
            chunked = true;
        }
        header = end + 2U;
    }
    const char *body = header + 2U;
    return chunked ? strcmp(body, "0\r\n\r\n") == 0 : *body == '\0';
}
