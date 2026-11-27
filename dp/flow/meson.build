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

  reasm_bench = executable('bench-reasm', 'bench_reasm.c',
                           dependencies: [tcp_reasm_dep, decode_dep, pcap_dep])
  benchmark('tcp-reasm', reasm_bench, args: [reasm_fixture / 'part1.pcap'])
endif
