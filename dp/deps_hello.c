#include <yyjson.h>

#include <stdio.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wzero-length-array"
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include <yara.h>
#if defined(__clang__)
#pragma clang diagnostic pop
#else
#pragma GCC diagnostic pop
#endif

int main(void)
{
    yyjson_doc *doc;

    if (yr_initialize() != ERROR_SUCCESS) {
        fputs("libyara initialization failed\n", stderr);
        return 1;
    }

    doc = yyjson_read("{}", 2, 0);
    if (doc == NULL) {
        (void)yr_finalize();
        fputs("yyjson parse failed\n", stderr);
        return 1;
    }

    yyjson_doc_free(doc);
    if (yr_finalize() != ERROR_SUCCESS) {
        fputs("libyara finalization failed\n", stderr);
        return 1;
    }

    puts("yyjson and libyara link check passed");
    return 0;
}
