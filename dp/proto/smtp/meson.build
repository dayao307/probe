# 邮件协议解析库：SMTP 状态机与共用核心在本目录，POP3/IMAP 状态机在相邻目录。
mail_includes = include_directories('.', '../../include')
mail_sources = (files('mail_core.c', 'mail_text.c', 'mail_mime.c', 'mail_event.c', 'smtp.c') +
  pop3_sources + imap_sources)
mail_library = static_library('probe-dp-mail', mail_sources,
  include_directories: mail_includes, dependencies: dpdk_dep, install: false)
mail_dep = declare_dependency(include_directories: mail_includes,
  link_with: [mail_library, dp_interfaces_lib], dependencies: dpdk_dep)

if not cross_configure_only
  foreach unit : [['smtp', files('test_smtp.c')], ['mime', files('test_mime.c')],
                  ['pop3', pop3_unit_source], ['imap', imap_unit_source]]
    mail_unit = executable('test-' + unit[0], unit[1],
      include_directories: include_directories('.'), dependencies: [mail_dep, cmocka_dep])
    test(unit[0] + '-unit', mail_unit, timeout: 120)
  endforeach
  mail_pcap = executable('mail-pcap', 'mail_pcap.c',
    include_directories: dp_include_dirs,
    dependencies: [mail_dep, decode_dep, tcp_reasm_dep, pcap_dep, output_dep])
  mail_python = import('python').find_installation('python3')
  mail_pcap_root = meson.project_source_root() / 'tests' / 'pcap'
  test('mail-pcap-regression', mail_python,
    args: [files('compare_mail.py'), mail_pcap, mail_pcap_root / 'protocols',
           mail_pcap_root / 'expected/protocols'], timeout: 480)
  mail_bench = executable('bench-mail', 'bench_mail.c', dependencies: mail_dep)
  benchmark('mail', mail_bench)

  if get_option('fuzzing')
    mail_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
    executable('fuzz-mail', 'fuzz_mail.c', mail_sources,
      include_directories: mail_includes, dependencies: dpdk_dep,
      link_with: dp_interfaces_lib,
      c_args: mail_fuzz_flags + ['-fno-pie'], link_args: mail_fuzz_flags + ['-no-pie'])
  endif
endif
