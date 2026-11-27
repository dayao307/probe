pcap_store_includes = include_directories('.', '../include', '../filter')
pcap_store_sources = files('pcap_policy.c', 'pcap_stage.c', 'pcap_writer.c', 'pcapng.c')
pcap_store_args = ['-D_GNU_SOURCE']
pcap_store_lib = static_library(
  'probe-dp-pcap',
  pcap_store_sources,
  include_directories: pcap_store_includes,
  dependencies: [dpdk_dep, dependency('threads')],
  c_args: pcap_store_args,
  install: false,
)
pcap_store_dep = declare_dependency(
  link_with: [pcap_store_lib, dp_interfaces_lib],
  include_directories: pcap_store_includes,
  dependencies: [dpdk_dep, dependency('threads')],
)

if cross_configure_only
  pcap_http_deps = []
else
  pcap_http_deps = [
    dependency('libevent', version: '>=2.1.12', static: false),
    dependency('libevent_openssl', version: '>=2.1.12', static: false),
    dependency('openssl', version: '>=3.0', static: false),
  ]
endif
pcap_archive_tool = executable(
  'probe-pcap-archive',
  'pcap_archive_main.c', 'pcap_archive.c', 'pcap_index.c', 'pcap_clickhouse.c',
  dependencies: [pcap_store_dep] + pcap_http_deps,
  c_args: pcap_store_args,
  install: true,
)
install_data('pcap_index.sql', install_dir: get_option('datadir') / 'probe')

if not cross_configure_only
  pcap_store_unit = executable('test-pcap-store', 'test_pcap_store.c',
    dependencies: [pcap_store_dep, cmocka_dep, pcap_dep], c_args: pcap_store_args)
  test('pcap-store-unit', pcap_store_unit, timeout: 180)
  pcap_index_unit = executable('test-pcap-index', 'test_pcap_index.c', 'pcap_index.c',
    dependencies: [pcap_store_dep, cmocka_dep], c_args: pcap_store_args)
  test('pcap-index-unit', pcap_index_unit, timeout: 180)

  pcap_store_tool = executable('probe-pcap-store', 'pcap_regress.c',
    dependencies: [pcap_store_dep, pcap_dep], c_args: pcap_store_args)
  pcap_store_python = import('python').find_installation('python3')
  test('pcap-store-regress', pcap_store_python,
    args: [files('compare_pcap.py'), pcap_store_tool, files('make_fixture.py'),
      files('part1.store.jsonl')],
    timeout: 180)
  test('pcap-archive', pcap_store_python,
    args: [files('test_archive.py'), pcap_archive_tool, pcap_store_tool, files('make_fixture.py'),
      files('part1.store.jsonl')],
    timeout: 180)

  pcap_store_bench = executable('bench-pcap-store', 'bench_pcap.c',
    dependencies: [pcap_store_dep], c_args: pcap_store_args)
  benchmark('pcap-store', pcap_store_bench, timeout: 180)
endif

if get_option('fuzzing') and not cross_configure_only
  pcap_store_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable(
    'fuzz-pcap-store',
    'fuzz_pcap.c',
    'pcap_policy.c',
    'pcapng.c',
    'pcap_index.c',
    dependencies: [dpdk_dep],
    include_directories: pcap_store_includes,
    c_args: pcap_store_fuzz_flags + pcap_store_args + ['-fno-pie'],
    link_args: pcap_store_fuzz_flags + ['-no-pie'],
  )
endif
