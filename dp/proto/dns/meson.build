dns_includes = include_directories('.', '../../include')
dns_sources = files('dns.c', 'dns_wire.c', 'dns_event.c')
dns_library = static_library('probe-dp-dns', dns_sources,
  include_directories: dns_includes, dependencies: dpdk_dep, install: false)
dns_dep = declare_dependency(include_directories: dns_includes,
  link_with: [dns_library, dp_interfaces_lib], dependencies: dpdk_dep)

if not cross_configure_only
  dns_unit = executable('test-dns', 'test_dns.c', dependencies: [dns_dep, cmocka_dep])
  test('dns-unit', dns_unit, timeout: 120)
  dns_pcap = executable('dns-pcap', 'dns_pcap.c',
    include_directories: dp_include_dirs,
    dependencies: [dns_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  dns_python = import('python').find_installation('python3')
  dns_pcap_root = meson.project_source_root() / 'tests' / 'pcap'
  test('dns-pcap-regression', dns_python,
    args: [files('compare_dns.py'), dns_pcap, dns_pcap_root / 'protocols/dns',
           dns_pcap_root / 'expected/protocols/dns'], timeout: 240)
  dns_bench = executable('bench-dns', 'bench_dns.c', dependencies: dns_dep)
  benchmark('dns', dns_bench)

  if get_option('fuzzing')
    dns_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
    executable('fuzz-dns', 'fuzz_dns.c', dns_sources,
      include_directories: dns_includes, dependencies: dpdk_dep,
      link_with: dp_interfaces_lib,
      c_args: dns_fuzz_flags + ['-fno-pie'], link_args: dns_fuzz_flags + ['-no-pie'])
  endif
endif
