# T31：HTTP/1.x 解析器。zlib-ng 原生 API 优先，缺失时退回系统 zlib（兼容 API）。
http_includes = include_directories('.', '../../include')
http_sources = files('http_parser.c', 'http_uri.c', 'http_inflate.c', 'http_event.c', 'http_proto.c')
http_c_args = ['-D_ISOC11_SOURCE']
http_deps = [dpdk_dep]
if not cross_configure_only
  http_zlib_dep = dependency('zlib-ng', required: false)
  if http_zlib_dep.found()
    http_c_args += ['-DHTTP_USE_ZLIB_NG=1']
  else
    warning('未找到 zlib-ng，HTTP 解压退回系统 zlib')
    http_zlib_dep = dependency('zlib')
  endif
  http_deps += [http_zlib_dep]
endif
http_lib = static_library(
  'probe-dp-proto-http',
  http_sources,
  include_directories: http_includes,
  dependencies: http_deps,
  c_args: http_c_args,
  install: false,
)
http_dep = declare_dependency(
  link_with: [http_lib, dp_interfaces_lib],
  include_directories: http_includes,
  dependencies: http_deps,
)

if not cross_configure_only
  http_test = executable('test-proto-http', 'test_http.c',
    dependencies: [http_dep, cmocka_dep], c_args: http_c_args)
  test('proto-http-unit', http_test, timeout: 60)
  http_norm_test = executable('test-proto-http-norm', 'test_http_norm.c',
    dependencies: [http_dep, cmocka_dep], c_args: http_c_args)
  test('proto-http-norm', http_norm_test, timeout: 60)

  http_pcap = executable('probe-http-pcap', 'http_pcap.c',
    dependencies: [http_dep, output_dep, pcap_dep], c_args: ['-D_DEFAULT_SOURCE'])
  http_python = import('python').find_installation('python3')
  http_pcap_dir = meson.project_source_root() / 'tests' / 'pcap' / 'protocols' / 'http-1x'
  test('proto-http-pcap', http_python,
    args: [files('compare_http_pcap.py'), http_pcap, http_pcap_dir], timeout: 120)

  http_bench = executable('bench-proto-http', 'bench_http.c',
    dependencies: [http_dep], c_args: http_c_args + ['-D_POSIX_C_SOURCE=200809L'])
  benchmark('proto-http', http_bench)
endif

if get_option('fuzzing') and not cross_configure_only
  http_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable(
    'fuzz-http',
    'fuzz_http.c',
    http_sources,
    '../../core/event.c',
    '../../core/detect_buf.c',
    include_directories: [http_includes, dp_include_dirs],
    dependencies: http_deps,
    c_args: http_fuzz_flags + http_c_args + ['-fno-pie'],
    link_args: http_fuzz_flags + ['-no-pie'],
  )
  executable(
    'fuzz-http-uri',
    'fuzz_http_uri.c',
    'http_uri.c',
    include_directories: [http_includes, dp_include_dirs],
    dependencies: http_deps,
    c_args: http_fuzz_flags + http_c_args + ['-fno-pie'],
    link_args: http_fuzz_flags + ['-no-pie'],
  )
endif
