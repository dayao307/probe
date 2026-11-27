flow_inc = [dp_include_dirs, include_directories('.')]
flow_lib = static_library(
  'probe-dp-flow',
  'flow_table.c',
  include_directories: flow_inc,
  dependencies: dpdk_dep,
  link_with: dp_interfaces_lib,
)

flow_test = executable(
  'test-flow-table',
  'test_flow_table.c',
  include_directories: flow_inc,
  dependencies: [dpdk_dep, cmocka_dep],
  link_with: flow_lib,
)
test('flow-table', flow_test, timeout: 60)
test('flow-table-10m', flow_test, args: ['--capacity'], timeout: 600, is_parallel: false)

flow_pcap = executable(
  'flow-pcap',
  'flow_pcap.c',
  include_directories: flow_inc,
  dependencies: [dpdk_dep, pcap_dep],
  link_with: flow_lib,
)
flow_python = import('python').find_installation('python3')
test(
  'flow-pcap-json',
  flow_python,
  args: [
    files('compare_pcap.py'), flow_pcap,
    meson.project_source_root() / 'tests/pcap/smoke/one-flow.pcap',
    files('one-flow.expected.json'),
  ],
  timeout: 60,
)

executable(
  'bench-flow',
  'bench_flow.c',
  include_directories: flow_inc,
  dependencies: dpdk_dep,
  link_with: flow_lib,
)

if get_option('fuzzing')
  flow_fuzz = executable(
    'fuzz-flow',
    'fuzz_flow.c',
    'flow_table.c',
    '../core/flow.c',
    '../core/dp_reclaim.c',
    include_directories: flow_inc,
    dependencies: dpdk_dep,
    c_args: ['-fsanitize=fuzzer,address,undefined', '-fno-pie'],
    link_args: ['-fsanitize=fuzzer,address,undefined', '-no-pie'],
  )
  test('fuzz-flow-smoke', flow_fuzz, args: ['-runs=1000', '-max_len=256'], timeout: 60)
endif
