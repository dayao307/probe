import argparse

try:
    from trex.stl.api import (STLFlowLatencyStats, STLPktBuilder, STLScVmRaw,
                              STLStream, STLTXCont, STLVmFixIpv4, STLVmFlowVar,
                              STLVmWrFlowVar)
except ImportError:
    from trex_stl_lib.api import (STLFlowLatencyStats, STLPktBuilder, STLScVmRaw,
                                  STLStream, STLTXCont, STLVmFixIpv4, STLVmFlowVar,
                                  STLVmWrFlowVar)
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether


PROFILES = {
    "64B": ((64, 1),),
    "128B": ((128, 1),),
    "IMIX": ((64, 7), (594, 4), (1518, 1)),
    "1518B": ((1518, 1),),
}


def streams(profile, port_slot=0, latency_pps=0):
    result = []
    for index, (size, weight) in enumerate(PROFILES[profile]):
        subnet = 3 * port_slot + index
        second, third = 18 + subnet // 4, 64 * (subnet % 4)
        src_net = f"198.{second}.{third}"
        packet = Ether() / IP(src=f"{src_net}.1", dst="198.19.255.1") / UDP(
            sport=12345, dport=9000, chksum=0
        )
        # 线长含 4 B FCS，由网卡生成，不在模板中填充。
        packet /= b"\x00" * (size - 4 - len(packet))
        vm = STLScVmRaw([
            STLVmFlowVar(name="src", min_value=f"{src_net}.1",
                         max_value=f"198.{second}.{third + 63}.254",
                         size=4, op="inc"),
            STLVmWrFlowVar(fv_name="src", pkt_offset="IP.src"),
            STLVmFixIpv4(offset="IP"),
        ])
        result.append(STLStream(packet=STLPktBuilder(pkt=packet, vm=vm),
                                mode=STLTXCont(pps=1000 * weight)))
    if latency_pps:
        packet = Ether() / IP(src=f"198.19.128.{port_slot + 1}", dst="198.19.255.1") / UDP(
            sport=12346, dport=9001, chksum=0
        ) / (b"\x00" * 82)
        result.append(STLStream(packet=STLPktBuilder(pkt=packet),
                                mode=STLTXCont(pps=latency_pps),
                                flow_stats=STLFlowLatencyStats(pg_id=100 + port_slot)))
    return result


class Profile:
    def get_streams(self, tunables=None, **kwargs):
        parser = argparse.ArgumentParser()
        parser.add_argument("--profile", choices=PROFILES, default="IMIX")
        return streams(parser.parse_args(tunables or []).profile)


def register():
    return Profile()
