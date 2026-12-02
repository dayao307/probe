db_inc = include_directories('.', '../../include')
db_sources = files('db.c', 'db_event.c', '../mysql/mysql.c', '../pgsql/pgsql.c', '../tds/tds.c',
  '../tns/tns.c', '../redis/redis.c', '../mongodb/mongodb.c')
db_lib = static_library('probe-dp-db', db_sources, include_directories: db_inc,
  dependencies: dpdk_dep)
db_dep = declare_dependency(include_directories: db_inc, dependencies: dpdk_dep,
  link_with: [db_lib, dp_interfaces_lib])

if not cross_configure_only
  db_unit = executable('test-db', 'test_db.c', dependencies: [db_dep, cmocka_dep])
  test('db-unit', db_unit, timeout: 120)
  db_pcap = executable('db-pcap', 'db_pcap.c',
    include_directories: include_directories('../../core', '../../io'),
    dependencies: [db_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  db_python = import('python').find_installation('python3')
  test('db-pcap-regression', db_python,
    args: [files('compare_db.py'), db_pcap, meson.project_source_root() / 'tests/pcap'],
    timeout: 480)
  db_bench = executable('bench-db', 'bench_db.c', dependencies: db_dep)
  benchmark('db', db_bench)
endif

if not cross_configure_only and get_option('fuzzing')
  db_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  foreach name : ['mysql', 'pgsql', 'tds', 'tns', 'redis', 'mongodb']
    executable('fuzz-' + name, 'fuzz_db.c', db_sources, dependencies: dpdk_dep,
      include_directories: db_inc, link_with: dp_interfaces_lib,
      c_args: db_flags + ['-fno-pie', '-DFUZZ_DB_PROTO=DB_' + name.to_upper()],
      link_args: db_flags + ['-no-pie'])
  endforeach
endif
