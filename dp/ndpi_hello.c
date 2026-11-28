#define _DEFAULT_SOURCE

#include <ndpi_api.h>

#include <stdio.h>

/*************************************************************
 function name    : main
 function         : nDPI 链接自检程序：查询并打印 nDPI 6.0 API 版本号
                    nDPI link self-check: query and print the nDPI 6.0 API version
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : 0 - 获取到非零 API 版本 / non-zero API version obtained
                    1 - API 版本为 0（不可用） / API version is 0 (unavailable)
 Note             : 不创建检测模块，仅验证 ndpi_get_api_version() 可链接调用 /
                    creates no detection module, only verifies ndpi_get_api_version() links and runs
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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
