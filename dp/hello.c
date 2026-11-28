#include <stdio.h>

#include <rte_version.h>

/*************************************************************
 function name    : main
 function         : DPDK 链接自检程序：打印所链接的 DPDK 运行库版本号
                    DPDK link self-check: print the version string of the linked DPDK runtime
 author           : devin_ai
 input parameters : none / 无
 output parameters: none / 无
 return value     : 0 - 始终成功 / always success
 Note             : 不初始化 EAL，仅验证 rte_version() 可链接调用 /
                    does not init EAL, only verifies rte_version() links and runs
 created time     : 2026-11-28
 modified history :
 modified         :
*************************************************************/
int main(void)
{
    printf("DPDK %s\n", rte_version());
    return 0;
}
