http2_inc = include_directories('.')
http2_sources = files('hpack.c', 'http2.c', 'http2_fields.c', 'http2_upgrade.c',
  'http2_proto.c', 'http2_event.c')
http2_lib = static_library('probe-dp-http2', http2_sources, include_directories: http2_inc,
  dependencies: http_dep)
http2_dep = declare_dependency(link_with: http2_lib, include_directories: http2_inc,
  dependencies: http_dep)

if not cross_configure_only
  http2_test = executable('test-http2', 'test_http2.c', dependencies: [http2_dep, cmocka_dep])
  test('http2-unit', http2_test, timeout: 120)
  http2_bench = executable('bench-http2', 'bench_http2.c', dependencies: http2_dep)
  benchmark('http2', http2_bench)
  http2_pcap = executable('http2-pcap', 'http2_pcap.c',
    include_directories: include_directories('../../core', '../../io'),
    dependencies: [http2_dep, decode_dep, pcap_dep, output_dep])
  test('http2-pcap-regression', import('python').find_installation('python3'),
    args: [files('compare_http2.py'), http2_pcap, meson.project_source_root() / 'tests/pcap'],
    timeout: 480)
endif

if not cross_configure_only and get_option('fuzzing')
  http2_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-http2', 'fuzz_http2.c', http2_sources, '../http/http_inflate.c',
    dependencies: http_dep, include_directories: http2_inc,
    c_args: http2_flags + http_c_args + ['-fno-pie'],
    link_args: http2_flags + ['-no-pie'])
endif
