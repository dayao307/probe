ftp_includes = include_directories('.', '../../include')
ftp_sources = files('ftp.c', 'ftp_control.c', 'ftp_expect.c', 'ftp_event.c', 'ftp_stage.c', 'tftp.c')
ftp_lib = static_library('probe-dp-ftp', ftp_sources,
  include_directories: ftp_includes, dependencies: dpdk_dep, install: false)
ftp_dep = declare_dependency(include_directories: ftp_includes,
  dependencies: dpdk_dep, link_with: [ftp_lib, dp_interfaces_lib])

if not cross_configure_only
  ftp_pcap = executable('ftp-pcap', 'ftp_pcap.c',
    include_directories: include_directories('.', '../../include', '../../core', '../../io'),
    dependencies: [ftp_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  ftp_python = import('python').find_installation('python3')
  ftp_pcap_root = meson.project_source_root() / 'tests' / 'pcap'
  test('ftp-pcap-regression', ftp_python,
    args: [files('compare_ftp.py'), ftp_pcap, ftp_pcap_root / 'protocols',
           ftp_pcap_root / 'expected/protocols'], timeout: 480)
  ftp_unit = executable('test-ftp', 'test_ftp.c',
    include_directories: include_directories('.'), dependencies: [ftp_dep, cmocka_dep])
  test('ftp-unit', ftp_unit, timeout: 120)
  ftp_bench = executable('bench-ftp', 'bench_ftp.c', dependencies: ftp_dep)
  benchmark('ftp', ftp_bench)
endif

if not cross_configure_only and get_option('fuzzing')
  ftp_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-ftp', 'fuzz_ftp.c', ftp_sources,
    include_directories: ftp_includes, dependencies: dpdk_dep, link_with: dp_interfaces_lib,
    c_args: ftp_fuzz_flags + ['-fno-pie'], link_args: ftp_fuzz_flags + ['-no-pie'])
endif
