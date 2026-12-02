smb_includes = include_directories('.', '../../include')
smb_sources = files('smb.c', 'smb_cmd.c', 'smb_event.c', 'smb_file.c')
smb_lib = static_library('probe-dp-smb', smb_sources,
  include_directories: smb_includes, dependencies: dpdk_dep, install: false)
smb_dep = declare_dependency(include_directories: smb_includes,
  dependencies: dpdk_dep, link_with: [smb_lib, dp_interfaces_lib])

if not cross_configure_only
  smb_pcap = executable('smb-pcap', 'smb_pcap.c',
    include_directories: include_directories('.', '../../include', '../../core', '../../io'),
    dependencies: [smb_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  smb_python = import('python').find_installation('python3')
  smb_pcap_root = meson.project_source_root() / 'tests' / 'pcap'
  test('smb-pcap-regression', smb_python,
    args: [files('compare_smb.py'), smb_pcap, smb_pcap_root / 'protocols',
           smb_pcap_root / 'expected/protocols'], timeout: 480)
  smb_unit = executable('test-smb', 'test_smb.c',
    include_directories: include_directories('.'), dependencies: [smb_dep, cmocka_dep])
  test('smb-unit', smb_unit, timeout: 120)
  smb_bench = executable('bench-smb', 'bench_smb.c', dependencies: smb_dep)
  benchmark('smb', smb_bench)
endif

if not cross_configure_only and get_option('fuzzing')
  smb_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-smb', 'fuzz_smb.c', smb_sources,
    include_directories: smb_includes, dependencies: dpdk_dep, link_with: dp_interfaces_lib,
    c_args: smb_fuzz_flags + ['-fno-pie'], link_args: smb_fuzz_flags + ['-no-pie'])
endif
