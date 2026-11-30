if cc.get_id() != 'clang'
  error('libFuzzer 目标必须使用 Clang 编译器')
endif

fuzzer_c_args = ['-fsanitize=fuzzer,address,undefined']
fuzzer_link_args = ['-fsanitize=fuzzer,address,undefined']

if host_machine.system() == 'linux'
  fuzzer_c_args += ['-fno-pie']
  fuzzer_link_args += ['-no-pie']
endif

fuzz_decode = executable(
  'fuzz-decode',
  '../../dp/decode/fuzz_decode.c',
  decode_sources,
  include_directories: decode_includes,
  dependencies: dpdk_dep,
  c_args: fuzzer_c_args + ['-fno-sanitize-recover=all'],
  link_args: fuzzer_link_args,
  install: false,
)

# T24：过滤规则文本解析与负载不均衡边界模糊测试。
executable(
  'fuzz-filter',
  '../../dp/filter/fuzz_filter.c',
  '../../dp/filter/filter_parse.c',
  '../../dp/filter/filter_acl.c',
  '../../dp/filter/filter_bpf.c',
  '../../dp/filter/filter_elephant.c',
  '../../dp/core/flow.c',
  include_directories: filter_includes,
  dependencies: [dpdk_dep, pcap_dep],
  c_args: fuzzer_c_args + ['-fno-sanitize-recover=all'],
  link_args: fuzzer_link_args,
  install: false,
)

fuzz_decode_reasm = executable(
  'fuzz-decode-reasm',
  '../../dp/decode/fuzz_reasm.c',
  decode_sources,
  include_directories: decode_includes,
  dependencies: dpdk_dep,
  c_args: fuzzer_c_args + ['-fno-sanitize-recover=all'],
  link_args: fuzzer_link_args,
  install: false,
)

executable(
  'fuzz-tcp-reasm',
  'fuzz_tcp_reasm.c',
  tcp_reasm_sources,
  '../../dp/core/detect_buf.c',
  include_directories: tcp_reasm_includes,
  dependencies: dpdk_dep,
  c_args: fuzzer_c_args + ['-fno-sanitize-recover=all'],
  link_args: fuzzer_link_args,
  install: false,
)

executable(
  'fuzz-packet',
  'fuzz_packet.c',
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)
executable(
  'fuzz-event',
  'fuzz_event.c',
  '../../dp/core/event.c',
  include_directories: include_directories('../../dp/include'),
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)
# T20：数据面配置文本 → 校验 → EAL 参数 / lcore 规划。
executable(
  'fuzz-conf',
  'fuzz_conf.c',
  '../../dp/core/dp_conf.c',
  '../../dp/core/dp_eal.c',
  '../../dp/core/dp_lcore.c',
  '../../dp/core/dp_cfgsw.c',
  '../../dp/core/config.c',
  include_directories: include_directories('../../dp/include', '../../dp/core'),
  dependencies: dpdk_dep,
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)

# T20 第 3 部分：管理协议帧 → 热切换配置文本 → 有界 JSON 响应。
executable(
  'fuzz-mgmt',
  'fuzz_mgmt.c',
  '../../dp/core/dp_mgmt_proto.c',
  '../../dp/core/dp_cfgsw.c',
  '../../dp/core/config.c',
  include_directories: include_directories('../../dp/include', '../../dp/core'),
  dependencies: dpdk_dep,
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)

# G5SBI：5G N11/N16 JSON、用户节点与 HTTP/2 帧输入模糊测试。
executable(
  'fuzz-g5sbi',
  '../../dp/proto/g5sbi/fuzz_g5sbi_util.c',
  '../../dp/proto/g5sbi/g5sbi_util.c',
  '../../dp/proto/g5sbi/g5sbi_h2_util.c',
  '../../dp/core/event.c',
  include_directories: g5sbi_includes,
  dependencies: [yyjson_dep, g5sbi_dl_dep],
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)
