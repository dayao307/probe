traffic_math = cc.find_library('m', required: false)
traffic_includes = include_directories('.', '../include', '../core', '../io', '../flow')
traffic_sources = files('traffic_stats.c', 'traffic_aggregate.c', 'traffic_topn.c',
  'traffic_sketch.c')
traffic_library = static_library(
  'probe-dp-stats', traffic_sources,
  include_directories: traffic_includes,
  dependencies: [dpdk_dep, traffic_math],
  install: false,
)

if not cross_configure_only
  traffic_dep = declare_dependency(
    link_with: [traffic_library, dp_interfaces_lib],
    include_directories: traffic_includes,
    dependencies: [dpdk_dep, traffic_math],
  )
  traffic_tests = executable('test-traffic-stats', 'test_traffic_stats.c',
    dependencies: [traffic_dep, cmocka_dep])
  test('traffic-stats-unit', traffic_tests, timeout: 180)

  traffic_pcap = executable('traffic-pcap', 'traffic_pcap.c',
    dependencies: [traffic_dep, decode_dep, pcap_dep])
  traffic_fixture_dir = meson.project_source_root() / 'tests' / 'pcap' / 'decode'
  traffic_fixture = traffic_fixture_dir / 'part1.pcap'
  traffic_python = import('python').find_installation('python3')
  test('traffic-stats-pcap', traffic_python,
    args: [files('compare_traffic.py'), traffic_pcap, traffic_fixture,
           traffic_fixture_dir / 'part1.decode.jsonl'], timeout: 180)
  benchmark('traffic-stats', traffic_pcap, args: [traffic_fixture, 'bench'], timeout: 180)

  if get_option('fuzzing')
    traffic_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
    traffic_fuzz = executable('fuzz-traffic-stats', 'fuzz_traffic_stats.c', traffic_sources,
      include_directories: traffic_includes,
      dependencies: [dpdk_dep, traffic_math],
      link_with: dp_interfaces_lib,
      c_args: traffic_fuzz_flags + ['-fno-pie'],
      link_args: traffic_fuzz_flags + ['-no-pie'])
    test('traffic-stats-fuzz-smoke', traffic_fuzz, args: ['-runs=1000'], suite: 'fuzz')
  endif
endif
