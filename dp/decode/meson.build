decode_includes = include_directories('.', '../include')
decode_sources = files('decode.c', 'decode_stage.c')
decode_library = static_library(
  'probe-dp-decode',
  decode_sources,
  include_directories: decode_includes,
  dependencies: dpdk_dep,
  install: false,
)
decode_dep = declare_dependency(
  link_with: decode_library,
  include_directories: decode_includes,
  dependencies: dpdk_dep,
)

if not cross_configure_only
  decode_unit = executable(
    'test-decode',
    'test_decode.c',
    '../core/dp_stage.c',
    dependencies: [decode_dep, cmocka_dep],
    c_args: ['-D_DEFAULT_SOURCE'],
  )
  test('decode-unit', decode_unit)

  decode_pcap = executable(
    'probe-decode-pcap',
    'decode_pcap.c',
    dependencies: [decode_dep, pcap_dep],
  )
  decode_python = import('python').find_installation('python3')
  decode_fixture_dir = meson.project_source_root() / 'tests' / 'pcap' / 'decode'
  test(
    'decode-pcap',
    decode_python,
    args: [files('compare_pcap.py'), decode_pcap, decode_fixture_dir / 'part1.pcap',
           decode_fixture_dir / 'part1.decode.jsonl'],
  )
  decode_schedules = executable(
    'test-decode-schedules',
    'test_schedules.c',
    include_directories: dp_include_dirs,
    dependencies: [decode_dep, pcap_dep, cmocka_dep],
    link_with: dp_interfaces_lib,
  )
  test('decode-schedules', decode_schedules, args: [decode_fixture_dir / 'part1.pcap'])

  decode_bench = executable(
    'bench-decode',
    'bench_decode.c',
    dependencies: [decode_dep, pcap_dep],
  )
  benchmark('decode', decode_bench, args: [decode_fixture_dir / 'part1.pcap'])
endif
