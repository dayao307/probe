app_ndpi_sources = files('app_ndpi.c', 'ndpi_pool.c')
app_ndpi_library = static_library(
  'probe-dp-app', app_ndpi_sources,
  include_directories: dp_include_dirs,
  dependencies: [dpdk_dep, ndpi_dep],
  c_args: ['-D_DEFAULT_SOURCE'],
  install: false,
)

if not cross_configure_only
  app_ndpi_dep = declare_dependency(
    link_with: app_ndpi_library,
    include_directories: dp_include_dirs,
    dependencies: [dpdk_dep, ndpi_dep],
  )
  app_ndpi_unit = executable('test-app-ndpi', 'test_app_ndpi.c',
    dependencies: [app_ndpi_dep, cmocka_dep, decode_dep])
  test('app-ndpi-unit', app_ndpi_unit, timeout: 180)

  app_ndpi_pcap = executable('app-ndpi-pcap', 'app_pcap.c',
    dependencies: [app_ndpi_dep, decode_dep, pcap_dep],
    link_with: dp_interfaces_lib)
  app_ndpi_fixture = meson.project_source_root() / 'tests' / 'pcap'
  app_ndpi_capture = app_ndpi_fixture / 'protocols' / 'http-1x' / 't30-port-8443.pcap'
  app_ndpi_expected = app_ndpi_fixture / 'expected' / 't30-port-8443.app.jsonl'
  app_ndpi_python = import('python').find_installation('python3')
  foreach mode : ['rtc', 'pipeline']
    test('app-ndpi-pcap-' + mode, app_ndpi_python,
      args: [files('../decode/compare_pcap.py'), app_ndpi_pcap, mode,
             app_ndpi_capture, app_ndpi_expected], timeout: 180)
  endforeach
  benchmark('app-ndpi', app_ndpi_pcap, args: ['bench', app_ndpi_capture], timeout: 180)

  if get_option('fuzzing')
    app_ndpi_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
    executable('fuzz-app-ndpi', 'fuzz_app_ndpi.c', app_ndpi_sources,
      dependencies: [decode_dep, ndpi_dep],
      include_directories: dp_include_dirs,
      link_with: dp_interfaces_lib,
      c_args: app_ndpi_fuzz_flags + ['-D_DEFAULT_SOURCE', '-fno-pie'],
      link_args: app_ndpi_fuzz_flags + ['-no-pie'])
  endif
endif
