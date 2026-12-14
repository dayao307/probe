ioc_sources = files('ioc_key.c', 'ioc_table.c', 'ioc_stage.c', 'ioc_load.c', 'ioc_rcu.c')
ioc_lib = static_library('probe-dp-ioc', ioc_sources,
  include_directories: [dp_include_dirs, http_includes],
  dependencies: dpdk_dep, c_args: ['-D_DEFAULT_SOURCE'], install: false)

ioc_dep = declare_dependency(
  include_directories: include_directories('.'),
  link_with: [ioc_lib, dp_interfaces_lib],
  dependencies: http_dep)

if not cross_configure_only
  ioc_threads_dep = dependency('threads')
  ioc_unit = executable('test-ioc', 'ioc_test.c',
    dependencies: [ioc_dep, cmocka_dep, ioc_threads_dep], c_args: ['-D_GNU_SOURCE'])
  test('ioc-unit', ioc_unit, timeout: 120)

  ioc_report = executable('ioc-report', 'ioc_report.c',
    include_directories: dp_include_dirs,
    dependencies: [ioc_dep], c_args: ['-D_GNU_SOURCE'])
  test('ioc-report-smoke', ioc_report,
    args: ['--count', '10000', '--eal-mem-mb', '256', '--max-seconds', '60'],
    timeout: 120)

  ioc_replay = executable('probe-ioc-pcap', 'ioc_pcap.c',
    include_directories: dp_include_dirs, dependencies: [ioc_dep, decode_dep, pcap_dep],
    c_args: ['-D_GNU_SOURCE'])
  ioc_fixtures = meson.project_source_root() / 'tests' / 'pcap'
  ioc_capture = ioc_fixtures / 'protocols' / 'ioc' / 't43-ioc.pcap'
  ioc_python = import('python').find_installation('python3')
  foreach mode : ['rtc', 'pipeline']
    test('ioc-pcap-' + mode, ioc_python,
      args: [files('../../decode/compare_pcap.py'), ioc_replay, mode, ioc_capture,
             ioc_fixtures / 'expected' / 'protocols' / 'ioc' / 't43-ioc.ioc.jsonl'])
  endforeach
  benchmark('ioc', ioc_replay, args: ['bench', ioc_capture])

  if get_option('fuzzing')
    ioc_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
    executable('fuzz-ioc', ['ioc_fuzz.c', 'ioc_key.c', 'ioc_load.c', 'ioc_table.c', '../../proto/http/http_uri.c'],
      include_directories: [dp_include_dirs, http_includes], dependencies: dpdk_dep,
      c_args: ioc_fuzz_flags + ['-D_DEFAULT_SOURCE', '-fno-pie'],
      link_args: ioc_fuzz_flags + ['-no-pie'])
  endif
endif
