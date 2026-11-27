tcp_reasm_includes = include_directories('.', '../include')
tcp_reasm_sources = files('tcp_reasm.c', 'tcp_reasm_stage.c')
tcp_reasm_library = static_library(
  'probe-dp-tcp-reasm',
  tcp_reasm_sources,
  include_directories: tcp_reasm_includes,
  dependencies: dpdk_dep,
  install: false,
)
tcp_reasm_dep = declare_dependency(
  link_with: [tcp_reasm_library, dp_interfaces_lib],
  include_directories: tcp_reasm_includes,
  dependencies: dpdk_dep,
)

if not cross_configure_only
  tcp_reasm_unit = executable(
    'test-tcp-reasm',
    'test_tcp_reasm.c',
    dependencies: [tcp_reasm_dep, cmocka_dep],
  )
  test('tcp-reasm-unit', tcp_reasm_unit)

  reasm_pcap = executable(
    'probe-reasm-pcap',
    'reasm_pcap.c',
    include_directories: dp_include_dirs,
    dependencies: [tcp_reasm_dep, decode_dep, pcap_dep],
  )
  reasm_fixture = meson.project_source_root() / 'tests' / 'pcap' / 'reasm'
  reasm_python = import('python').find_installation('python3')
  test('tcp-reasm-pcap', reasm_python,
       args: [files('compare_reasm_pcap.py'), reasm_pcap, reasm_fixture],
       timeout: 300)
  test('tcp-reasm-schedules', reasm_pcap,
       args: [reasm_fixture / 'part1.pcap', 'linux', 'compare'],
       timeout: 300)
  test('tcp-reasm-part2-schedules', reasm_pcap,
       args: [reasm_fixture / 'part2.pcap', 'first', 'part2-compare'],
       timeout: 300)

  reasm_bench = executable('bench-reasm', 'bench_reasm.c',
                           dependencies: [tcp_reasm_dep, decode_dep, pcap_dep])
  benchmark('tcp-reasm', reasm_bench, args: [reasm_fixture / 'part1.pcap'])
endif

flow_inc = [dp_include_dirs, include_directories('.')]
flow_lib = static_library(
  'probe-dp-flow',
  'flow_table.c',
  'flow_record.c',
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
if not cross_configure_only
  flow_session_test = executable(
    'test-flow-session',
    'test_flow_session.c',
    include_directories: flow_inc,
    dependencies: [dpdk_dep, cmocka_dep, output_dep],
    link_with: flow_lib,
  )
  test('flow-session', flow_session_test, timeout: 60)
endif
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
    'flow_record.c',
    '../core/event.c',
    '../core/flow.c',
    '../core/dp_reclaim.c',
    include_directories: flow_inc,
    dependencies: dpdk_dep,
    c_args: ['-fsanitize=fuzzer,address,undefined', '-fno-pie'],
    link_args: ['-fsanitize=fuzzer,address,undefined', '-no-pie'],
  )
  test('fuzz-flow-smoke', flow_fuzz, args: ['-runs=1000', '-max_len=256'], timeout: 60)
endif
