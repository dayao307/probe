#include <stdio.h>

#include <rte_version.h>

int main(void)
{
    printf("DPDK %s\n", rte_version());
    return 0;
}
