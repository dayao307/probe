file_sources = files('file_restore.c', 'file_hooks.c', 'file_magic.c', 'file_hash.c',
  'file_repository.c')
file_deps = [dpdk_dep]
if not cross_configure_only
  file_deps += [dependency('libcrypto', version: '>=3.0', static: false)]
endif
file_lib = static_library('probe-dp-file', file_sources,
  include_directories: dp_include_dirs, dependencies: file_deps, install: false)
file_dep = declare_dependency(link_with: file_lib, dependencies: file_deps,
  include_directories: include_directories('.'))

if not cross_configure_only
  file_test = executable('test-file', 'test_file.c',
    include_directories: dp_include_dirs, dependencies: [file_dep, cmocka_dep])
  test('file-unit', file_test, timeout: 120)
  file_bench = executable('bench-file', 'bench_file.c',
    include_directories: dp_include_dirs, dependencies: file_dep)
  benchmark('file', file_bench)
  file_replays = []
  foreach replay : [
      ['http', 'http_worker_init', 'http_worker_fini', http_dep, '../proto/http/http_pcap.c'],
      ['mail', 'mail_worker_create', 'rte_eal_cleanup', mail_dep, '../proto/smtp/mail_pcap.c'],
      ['ftp', 'ftp_worker_create', 'rte_eal_cleanup', ftp_dep, '../proto/ftp/ftp_pcap.c'],
      ['smb', 'smb_worker_create', 'rte_eal_cleanup', smb_dep, '../proto/smb/smb_pcap.c'],
    ]
    file_replays += [executable('file-pcap-' + replay[0], [replay[4], 'file_pcap.c'],
      include_directories: dp_include_dirs,
      dependencies: [file_dep, replay[3], decode_dep, tcp_reasm_dep, pcap_dep, output_dep],
      c_args: ['-D_DEFAULT_SOURCE', '-DFILE_PCAP_' + replay[0].to_upper()],
      link_args: ['-Wl,--wrap=' + replay[1], '-Wl,--wrap=' + replay[2]])]
  endforeach
  file_python = import('python').find_installation('python3')
  test('file-pcap-regression', file_python,
    args: [files('compare_file.py'), meson.project_source_root() / 'tests/pcap', file_replays],
    timeout: 480)
endif

if get_option('fuzzing') and not cross_configure_only
  file_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-file', 'fuzz_file.c', file_sources,
    include_directories: dp_include_dirs, dependencies: file_deps,
    c_args: file_fuzz_flags + ['-fno-pie'], link_args: file_fuzz_flags + ['-no-pie'])
endif
