basic_inc = include_directories('.', '../../include')
basic_sources = files('basic.c', 'basic_event.c', '../common/ber.c', '../dhcp/dhcp.c',
  '../arp/arp.c', '../icmp/icmp.c', '../ntp/ntp.c', '../snmp/snmp.c')
basic_lib = static_library('probe-dp-basic', basic_sources, include_directories: basic_inc,
  dependencies: dpdk_dep)
basic_dep = declare_dependency(include_directories: basic_inc, dependencies: dpdk_dep,
  link_with: [basic_lib, dp_interfaces_lib])

if not cross_configure_only
  basic_unit = executable('test-basic', 'test_basic.c', dependencies: [basic_dep, cmocka_dep])
  test('basic-unit', basic_unit, timeout: 120)
  executable('bench-basic', 'bench_basic.c', dependencies: basic_dep)
  basic_pcap = executable('basic-pcap', 'basic_pcap.c',
    include_directories: include_directories('../../core', '../../io'),
    dependencies: [basic_dep, decode_dep, pcap_dep, output_dep])
  test('basic-pcap-regression', import('python').find_installation('python3'),
    args: [files('compare_basic.py'), basic_pcap, meson.project_source_root() / 'tests/pcap'],
    timeout: 480)
endif

if not cross_configure_only and get_option('fuzzing')
  basic_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-basic', 'fuzz_basic.c', basic_sources, dependencies: dpdk_dep,
    include_directories: basic_inc, link_with: dp_interfaces_lib,
    c_args: basic_flags + ['-fno-pie'], link_args: basic_flags + ['-no-pie'])
endif
