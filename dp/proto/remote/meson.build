remote_includes = include_directories('.', '../../include')
remote_deps = [dpdk_dep]
if not cross_configure_only
  remote_deps += [dependency('libcrypto', version: '>=3.0', static: false)]
endif
remote_sources = files('remote.c', 'remote_event.c', '../ssh/ssh.c', '../telnet/telnet.c',
  '../rdp/rdp.c', '../vnc/vnc.c')
remote_lib = static_library('probe-dp-remote', remote_sources,
  include_directories: remote_includes, dependencies: remote_deps)
remote_dep = declare_dependency(include_directories: remote_includes, dependencies: remote_deps,
  link_with: [remote_lib, dp_interfaces_lib])

if not cross_configure_only
  remote_unit = executable('test-remote', 'test_remote.c', dependencies: [remote_dep, cmocka_dep])
  test('remote-unit', remote_unit, timeout: 120)
  remote_pcap = executable('remote-pcap', 'remote_pcap.c',
    include_directories: include_directories('../../core', '../../io'),
    dependencies: [remote_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  remote_python = import('python').find_installation('python3')
  test('remote-pcap-regression', remote_python,
    args: [files('compare_remote.py'), remote_pcap, meson.project_source_root() / 'tests/pcap'],
    timeout: 480)
  remote_bench = executable('bench-remote', 'bench_remote.c', dependencies: [remote_dep, pcap_dep])
  benchmark('remote', remote_bench, args: [meson.project_source_root() / 'tests/pcap/protocols'])
endif

if not cross_configure_only and get_option('fuzzing')
  remote_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  foreach name : ['ssh', 'telnet', 'rdp', 'vnc']
    executable('fuzz-' + name, 'fuzz_remote.c', remote_sources, dependencies: remote_deps,
      include_directories: remote_includes, link_with: dp_interfaces_lib,
      c_args: remote_flags + ['-fno-pie', '-DFUZZ_REMOTE_PROTO=REMOTE_' + name.to_upper()],
      link_args: remote_flags + ['-no-pie'])
  endforeach
endif
