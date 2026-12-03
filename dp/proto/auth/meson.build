auth_inc = include_directories('.', '../../include')
auth_sources = files('auth.c', 'auth_event.c', '../common/ber.c', '../ldap/ldap.c',
  '../kerberos/kerberos.c', '../ntlm/ntlm.c', '../radius/radius.c')
auth_lib = static_library('probe-dp-auth', auth_sources, include_directories: auth_inc,
  dependencies: dpdk_dep)
auth_dep = declare_dependency(include_directories: auth_inc, dependencies: dpdk_dep,
  link_with: [auth_lib, dp_interfaces_lib])

if not cross_configure_only
  auth_unit = executable('test-auth', 'test_auth.c', dependencies: [auth_dep, cmocka_dep])
  test('auth-unit', auth_unit, timeout: 120)
  executable('bench-auth', 'bench_auth.c', dependencies: auth_dep)
  auth_pcap = executable('auth-pcap', 'auth_pcap.c',
    include_directories: include_directories('../../core', '../../io'),
    dependencies: [auth_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  auth_python = import('python').find_installation('python3')
  test('auth-pcap-regression', auth_python,
    args: [files('compare_auth.py'), auth_pcap, meson.project_source_root() / 'tests/pcap'],
    timeout: 480)
endif

if not cross_configure_only and get_option('fuzzing')
  auth_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  foreach name : ['ldap', 'kerberos', 'ntlm', 'radius']
    executable('fuzz-' + name, 'fuzz_auth.c', auth_sources, dependencies: dpdk_dep,
      include_directories: auth_inc, link_with: dp_interfaces_lib,
      c_args: auth_flags + ['-fno-pie', '-DFUZZ_AUTH_PROTO=AUTH_' + name.to_upper()],
      link_args: auth_flags + ['-no-pie'])
  endforeach
endif
