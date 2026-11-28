xdr_inc = include_directories('.')
xdr_core_sources = files('xdr.c', 'tables.c')
xdr_sources = xdr_core_sources + files('file_sink.c')
xdr_c_args = ['-D_POSIX_C_SOURCE=200809L']
xdr_deps = [output_dep]
if not cross_configure_only
  xdr_zlib_dep = dependency('zlib')
  xdr_deps += [xdr_zlib_dep]
  xdr_zstd_dep = dependency('libzstd', required: false)
  if xdr_zstd_dep.found()
    xdr_deps += [xdr_zstd_dep]
    xdr_c_args += ['-DDP_XDR_HAVE_ZSTD=1']
  endif
endif

xdr_lib = static_library(
  'probe-dp-xdr',
  xdr_sources,
  include_directories: xdr_inc,
  dependencies: xdr_deps,
  c_args: xdr_c_args,
)
xdr_dep = declare_dependency(
  link_with: xdr_lib,
  include_directories: xdr_inc,
  dependencies: xdr_deps,
)
if not cross_configure_only
  xdr_test = executable('test-xdr', 'test_xdr.c', dependencies: [xdr_dep, cmocka_dep])
  test('xdr-unit', xdr_test, timeout: 60)

  xdr_file_sink_test = executable('test-xdr-file-sink', 'test_file_sink.c',
    dependencies: [xdr_dep, cmocka_dep], c_args: xdr_c_args)
  test('xdr-file-sink-unit', xdr_file_sink_test, timeout: 60)

  xdr_pcap = executable('xdr-pcap', 'xdr_pcap.c',
    include_directories: dp_include_dirs, dependencies: [xdr_dep, pcap_dep, decode_dep],
    link_with: flow_lib)
  xdr_fixture = meson.project_source_root() / 'tests/pcap/smoke/one-flow.pcap'
  test('xdr-pcap-completeness', output_python,
    args: [files('compare_pcap.py'), xdr_pcap, xdr_fixture, files('session.expected.jsonl')],
    timeout: 60)

  xdr_bench = executable('bench-xdr', 'bench_xdr.c', dependencies: xdr_dep,
    c_args: ['-D_POSIX_C_SOURCE=200809L'])
  benchmark('xdr', xdr_bench)

  xdr_file_bench = executable('bench-xdr-file', 'bench_file_sink.c', dependencies: xdr_dep,
    c_args: ['-D_POSIX_C_SOURCE=200809L'])
  benchmark('xdr-file-sink', xdr_file_bench)
endif

if get_option('fuzzing') and not cross_configure_only
  xdr_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-xdr', 'fuzz_xdr.c', xdr_core_sources, '../core/event.c', '../core/rcu.c',
    '../core/gen/xdr_fields.c',
    dependencies: [dpdk_dep, yyjson_dep], include_directories: [xdr_inc, output_includes],
    c_args: xdr_fuzz_flags + ['-D_POSIX_C_SOURCE=200809L', '-fno-pie'],
    link_args: xdr_fuzz_flags + ['-no-pie'])
endif
