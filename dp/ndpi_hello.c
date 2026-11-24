#define _DEFAULT_SOURCE

#include <ndpi_api.h>

#include <stdio.h>

int main(void)
{
    unsigned int api_version = ndpi_get_api_version();

    if (api_version == 0) {
        fputs("nDPI API version is unavailable\n", stderr);
        return 1;
    }

    printf("nDPI 6.0 API: %u\n", api_version);
    return 0;
}
