output_includes = include_directories('.', '../include')
output_python = import('python').find_installation('python3')
output_lookup = custom_target('output-xdr-lookup',
  input: '../include/gen/xdr_fields.h',
  output: 'output_xdr_lookup.h',
  command: [output_python, files('make_lookup.py'), '@INPUT@', '@OUTPUT@'])
output_sources = files('queue.c', 'serialize.c', 'output.c', 'syslog.c', 'kafka.c',
  'clickhouse.c', 'http_response.c', 'spool.c', 'ipfix.c') + [output_lookup]
if cross_configure_only
  output_system_deps = []
else
  output_system_deps = [
    dependency('threads'),
    dependency('openssl', version: '>=3.0', static: false),
    dependency('rdkafka', version: '>=2.6.1', static: false).as_system('system'),
  ]
endif
output_deps = [dpdk_dep, yyjson_dep] + output_system_deps
output_lib = static_library(
  'probe-dp-output',
  output_sources,
  dependencies: output_deps,
  include_directories: output_includes,
  c_args: ['-D_POSIX_C_SOURCE=200809L'],
)
output_dep = declare_dependency(
  link_with: [output_lib, dp_interfaces_lib],
  include_directories: output_includes,
  dependencies: output_deps,
)

if not cross_configure_only
  output_test = executable('test-output', 'test_output.c', dependencies: [output_dep, cmocka_dep],
    c_args: ['-D_POSIX_C_SOURCE=200809L'])
  test('output-unit', output_test)
  output_part2_test = executable('test-output-part2', 'test_part2.c',
    dependencies: [output_dep, cmocka_dep], c_args: ['-D_POSIX_C_SOURCE=200809L'])
  test('output-part2-unit', output_part2_test, timeout: 45)
  output_clickhouse_test = executable('test-output-clickhouse', 'test_clickhouse.c',
    dependencies: output_dep, c_args: ['-D_POSIX_C_SOURCE=200809L'])
  test('output-clickhouse-mock', output_python,
    args: [files('test_clickhouse.py'), output_clickhouse_test], timeout: 130)
  output_clickhouse_ddl = meson.project_source_root() / 'schema' / 'gen' / 'clickhouse.sql'
  test('output-clickhouse-docker', output_python,
    args: [files('test_clickhouse.py'), output_clickhouse_test, output_clickhouse_ddl], timeout: 240)

  output_pcap = executable('test-output-pcap', 'test_pcap.c',
    dependencies: [output_dep, pcap_dep], include_directories: dp_include_dirs)
  output_fixture = meson.project_source_root() / 'tests' / 'pcap' / 'decode' / 'part1.pcap'
  test('output-pcap', output_python,
    args: [files('compare_pcap.py'), output_pcap, output_fixture, files('expected.jsonl')])

  output_bench = executable('bench-output', 'bench_output.c', dependencies: [output_dep, pcap_dep],
    c_args: ['-D_DEFAULT_SOURCE'])
  benchmark('output', output_bench, args: [output_fixture])

  output_kafka_test = executable('test-output-kafka', 'test_kafka.c', dependencies: output_dep,
    c_args: ['-D_POSIX_C_SOURCE=200809L'])
  test('output-kafka-docker', output_python,
    args: [files('test_kafka_docker.py'), output_kafka_test], timeout: 240)

  output_tls_test = executable('test-output-tls', 'test_tls.c', dependencies: output_dep)
  test('output-syslog-tls', output_python,
    args: [files('test_tls.py'), output_tls_test], timeout: 240)
endif

if get_option('fuzzing') and not cross_configure_only
  output_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable(
    'fuzz-output',
    'fuzz_output.c',
    'serialize.c',
    'http_response.c',
    output_lookup,
    '../core/event.c',
    '../core/gen/xdr_fields.c',
    dependencies: [dpdk_dep, yyjson_dep],
    include_directories: output_includes,
    c_args: output_fuzz_flags + ['-fno-pie'],
    link_args: output_fuzz_flags + ['-no-pie'],
  )
endif
