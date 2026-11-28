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

/*************************************************************
 function name    : main
 function         : 依赖链接自检程序：初始化 libyara 并用 yyjson 解析空 JSON
                    对象，验证两库可正常链接与调用
                    Dependency link self-check: init libyara and parse an empty JSON object with
                    yyjson to verify both libraries link and work
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : 0 - 两库自检通过 / both libraries passed the check
                    1 - yr_initialize/yyjson_read/yr_finalize 任一失败 /
                        any of yr_initialize, yyjson_read or yr_finalize failed
 Note             : 失败信息输出到 stderr；yyjson 失败时先调用 yr_finalize 释放 libyara /
                    errors go to stderr; on yyjson failure yr_finalize is called first to release
                    libyara
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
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
