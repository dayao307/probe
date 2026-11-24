#include <stdio.h>

#include <hs/hs.h>

#ifndef PROBE_MPM_BACKEND
#define PROBE_MPM_BACKEND "libhs"
#endif

int main(void)
{
    hs_database_t *database = NULL;
    hs_compile_error_t *compile_error = NULL;
    hs_error_t status;

    status = hs_compile("probe", HS_FLAG_CASELESS, HS_MODE_BLOCK, NULL, &database, &compile_error);
    if (status != HS_SUCCESS) {
        fprintf(stderr, "MPM compile failed: %s\n",
                compile_error == NULL ? "unknown error" : compile_error->message);
        hs_free_compile_error(compile_error);
        return 1;
    }

    printf("MPM backend %s linked through libhs\n", PROBE_MPM_BACKEND);
    hs_free_database(database);
    return 0;
}
