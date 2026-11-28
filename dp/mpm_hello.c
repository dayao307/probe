#include <stdio.h>

#include <hs/hs.h>

#ifndef PROBE_MPM_VERSION
#define PROBE_MPM_VERSION "unknown"
#endif

#ifndef PROBE_MPM_PREFIX
#define PROBE_MPM_PREFIX "unknown"
#endif

/*************************************************************
 function name    : main
 function         : 多模匹配后端自检程序：用 libhs（Vectorscan/Hyperscan）编译单条忽略大小写模式
                    "probe"，并打印构建时注入的版本与前缀
                    MPM backend self-check: compile the single caseless pattern "probe" with libhs
                    (Vectorscan/Hyperscan) and print the build-time version and prefix
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : 0 - 模式编译成功 / pattern compiled successfully
                    1 - hs_compile 失败 / hs_compile failed
 Note             : PROBE_MPM_VERSION/PROBE_MPM_PREFIX 由构建系统定义，缺省为 "unknown" /
                    PROBE_MPM_VERSION and PROBE_MPM_PREFIX come from the build system, default
                    "unknown"
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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

    printf("MPM backend detected through libhs: version %s, pkg-config prefix %s\n",
           PROBE_MPM_VERSION, PROBE_MPM_PREFIX);
    hs_free_database(database);
    return 0;
}
