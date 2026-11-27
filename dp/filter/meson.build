filter_includes = include_directories('.', '../include')
filter_sources = files(
  'filter_acl.c',
  'filter_bpf.c',
  'filter_elephant.c',
  'filter_hw.c',
  'filter_mgr.c',
  'filter_parse.c',
  'filter_stage.c',
)
filter_library = static_library(
  'probe-dp-filter',
  filter_sources,
  include_directories: filter_includes,
  dependencies: [dpdk_dep, pcap_dep],
  install: false,
)
filter_dep = declare_dependency(
  link_with: filter_library,
  include_directories: filter_includes,
  dependencies: [dpdk_dep, pcap_dep],
)

if not cross_configure_only
  filter_unit = executable(
    'test-filter',
    'test_filter.c',
    include_directories: dp_include_dirs,
    link_with: dp_interfaces_lib,
    dependencies: [filter_dep, decode_dep, cmocka_dep],
    c_args: ['-D_DEFAULT_SOURCE'],
  )
  test('filter-unit', filter_unit, timeout: 180)

  filter_pcap = executable(
    'probe-filter-pcap',
    'filter_pcap.c',
    include_directories: dp_include_dirs,
    link_with: dp_interfaces_lib,
    dependencies: [filter_dep, decode_dep, pcap_dep],
  )
  filter_python = import('python').find_installation('python3')
  filter_fixture_dir = meson.project_source_root() / 'tests' / 'pcap' / 'decode'
  filter_expected_dir = meson.project_source_root() / 'dp' / 'filter'
  test(
    'filter-pcap',
    filter_python,
    args: [
      files('compare_pcap.py'),
      filter_pcap,
      filter_fixture_dir / 'part1.pcap',
      filter_expected_dir / 'part1.rules',
      filter_expected_dir / 'part1.filter.jsonl',
    ],
    timeout: 120,
  )

  filter_schedules = executable(
    'test-filter-schedules',
    'test_filter_schedules.c',
    include_directories: dp_include_dirs,
    link_with: dp_interfaces_lib,
    dependencies: [filter_dep, decode_dep, pcap_dep, cmocka_dep],
  )
  test(
    'filter-schedules',
    filter_schedules,
    args: [filter_fixture_dir / 'part1.pcap', filter_expected_dir / 'part1.rules'],
    timeout: 120,
  )

  filter_bench = executable(
    'bench-filter',
    'bench_filter.c',
    include_directories: dp_include_dirs,
    link_with: dp_interfaces_lib,
    dependencies: [filter_dep, decode_dep, pcap_dep],
  )
  benchmark(
    'filter',
    filter_bench,
    args: [filter_fixture_dir / 'part1.pcap'],
    timeout: 180,
  )
endif
