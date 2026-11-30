tls_inc = include_directories('.')
tls_parser_sources = files('tls.c', 'tls_hello.c', 'tls_der.c', 'tls_digest.c')
quic_parser_sources = files('quic.c', 'quic_crypto.c')
tls_sources = tls_parser_sources + quic_parser_sources + files('tls_event.c', 'tls_cert_verify.c')
tls_c_args = ['-D_DEFAULT_SOURCE']
tls_deps = [dpdk_dep]
if not cross_configure_only
  tls_deps += [dependency('libcrypto', version: '>=3.0', static: false)]
endif
tls_lib = static_library('probe-dp-tls', tls_sources,
  include_directories: [tls_inc, dp_include_dirs], dependencies: tls_deps, c_args: tls_c_args)
tls_dep = declare_dependency(link_with: [tls_lib, dp_interfaces_lib],
  include_directories: [tls_inc, dp_include_dirs], dependencies: tls_deps, compile_args: tls_c_args)

if not cross_configure_only
  tls_test = executable('test-tls-parser', 'test_tls.c', dependencies: [tls_dep, cmocka_dep])
  test('tls-unit', tls_test)
  tls_pcap = executable('tls-pcap', 'tls_pcap.c',
    dependencies: [tls_dep, decode_dep, output_dep, pcap_dep],
    include_directories: include_directories('../../flow'))
  tls_fixture_dir = meson.project_source_root() / 'tests/pcap'
  test('tls-pcap-rtc-pipeline3', output_python,
    args: [files('compare_pcap.py'), tls_pcap, tls_fixture_dir / 'protocols/tls-ssl',
           tls_fixture_dir / 'expected/protocols/tls-t33.json'], timeout: 180)
  tls_bench = executable('bench-tls-parser', 'bench_tls.c', dependencies: tls_dep)
  benchmark('tls-parser', tls_bench)
  quic_test = executable('test-quic-parser', 'test_quic.c', dependencies: [tls_dep, cmocka_dep])
  test('quic-unit', quic_test)
  test('quic-pcap-rtc-pipeline3', output_python,
    args: [files('compare_pcap.py'), tls_pcap, tls_fixture_dir / 'protocols/quic',
           tls_fixture_dir / 'expected/protocols/quic-t33.json', '--quic'], timeout: 180)
  quic_bench = executable('bench-quic-parser', 'bench_quic.c', dependencies: tls_dep)
  benchmark('quic-parser', quic_bench)
endif

if get_option('fuzzing') and not cross_configure_only
  tls_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-tls', 'fuzz_tls.c', tls_parser_sources, '../../core/detect_buf.c',
    '../../core/proto_parser.c', dependencies: tls_deps,
    include_directories: [tls_inc, dp_include_dirs],
    c_args: tls_c_args + tls_fuzz_flags + ['-fno-pie'], link_args: tls_fuzz_flags + ['-no-pie'])
  executable('fuzz-quic', 'fuzz_quic.c', quic_parser_sources, 'tls_hello.c', 'tls_digest.c',
    '../../core/detect_buf.c', '../../core/proto_parser.c', dependencies: tls_deps,
    include_directories: [tls_inc, dp_include_dirs],
    c_args: tls_c_args + tls_fuzz_flags + ['-fno-pie'], link_args: tls_fuzz_flags + ['-no-pie'])
endif
