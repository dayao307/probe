rule_sources = files('rule_parse.c', 'rule_header.c', 'rule_options.c', 'rule_tier.c', 'rule_file.c')
rule_lib = static_library('probe-dp-rule', rule_sources, install: false)
rule_convert = executable('rule-convert', '../../tools/rule-convert/main.c',
  link_with: rule_lib)

mpm_engine_sources = files(
  'mpm_backend.c',
  'mpm_group.c',
  'mpm_serialize.c',
  'mpm_scratch.c',
  'mpm_stream.c',
  'mpm_rules.c',
)
mpm_engine_deps = []
mpm_engine_c_args = []
if mpm_dep.found() and not cross_configure_only
  mpm_engine_deps += [mpm_dep]
  mpm_engine_c_args += ['-DMPM_HAVE_LIBHS=1']
  if mpm_choice == 'vectorscan' or (
    mpm_choice == 'auto'
    and (
      host_machine.cpu_family() == 'aarch64'
      or mpm_version.version_compare('>=5.4.11')
      or mpm_prefix.to_lower().contains('vectorscan')
    )
  )
    mpm_engine_c_args += ['-DMPM_USE_VECTORSCAN=1']
  else
    mpm_engine_c_args += ['-DMPM_USE_HYPERSCAN=1']
  endif
endif

mpm_engine_lib = static_library(
  'probe-dp-mpm',
  mpm_engine_sources,
  include_directories: dp_include_dirs,
  link_with: rule_lib,
  dependencies: mpm_engine_deps,
  c_args: mpm_engine_c_args,
  install: false,
)

engine_sources = files('engine_compile.c', 'engine_scan.c', 'engine_pcre.c', 'engine_state.c')
if cross_configure_only
  engine_pcre_dep = declare_dependency()
else
  engine_pcre_dep = dependency('libpcre2-8', version: '>=10.39', static: false)
endif

engine_lib = static_library('probe-dp-detect', engine_sources,
  include_directories: dp_include_dirs, dependencies: [dpdk_dep, engine_pcre_dep],
  install: false)
engine_dep = declare_dependency(
  include_directories: [dp_include_dirs, include_directories('.')],
  link_with: [engine_lib, mpm_engine_lib, rule_lib, dp_interfaces_lib],
  dependencies: [dpdk_dep, engine_pcre_dep] + mpm_engine_deps)

if not cross_configure_only
  engine_unit = executable('test-engine', 'engine_test.c', dependencies: [engine_dep, cmocka_dep])
  test('detect-engine-unit', engine_unit, timeout: 120)
  if mpm_dep.found()
    engine_pcap = executable('engine-pcap', 'engine_pcap.c',
      dependencies: [engine_dep, decode_dep, pcap_dep, pcap_store_dep])
    engine_pcap_root = meson.project_source_root() / 'tests/pcap'
    engine_capture = engine_pcap_root / 'protocols/http-1x/sample-01.pcap'
    test('detect-engine-pcap', find_program('python3'),
      args: [files('engine_pcap_test.py'), engine_pcap, engine_capture,
        engine_pcap_root / 'expected/protocols/http-1x/sample-01.engine.jsonl'], timeout: 120)
    benchmark('detect-engine', engine_pcap, args: [engine_capture, 'bench'])
    if get_option('b_sanitize') == 'none'
      test('detect-engine-profile', engine_pcap, args: [engine_capture, 'bench'],
        is_parallel: false, timeout: 120)
    endif
  endif

  rule_test = executable('test-rule', 'rule_test.c', link_with: rule_lib, dependencies: cmocka_dep)
  test('rule-unit', rule_test)
  rule_python = find_program('python3')
  test('rule-convert', rule_python,
    args: [files('../../tools/rule-convert/test_rule_convert.py'), rule_convert],
    timeout: 300)

  threads_dep = dependency('threads')
  mpm_test = executable(
    'test-mpm',
    'mpm_test.c',
    include_directories: dp_include_dirs,
    link_with: [mpm_engine_lib, rule_lib, dp_interfaces_lib],
    dependencies: [cmocka_dep, threads_dep, dpdk_dep] + mpm_engine_deps,
    c_args: mpm_engine_c_args,
  )
  test('mpm-unit', mpm_test, timeout: 60)

  mpm_consistency = executable(
    'test-mpm-consistency',
    'mpm_consistency.c',
    include_directories: dp_include_dirs,
    link_with: [mpm_engine_lib],
    dependencies: mpm_engine_deps,
    c_args: mpm_engine_c_args,
  )
  test('mpm-consistency', mpm_consistency,
    args: ['--expected', files('mpm_consistency.expected')],
    timeout: 120)

  mpm_compile_report = executable(
    'mpm-compile-report',
    'mpm_report.c',
    include_directories: dp_include_dirs,
    link_with: [mpm_engine_lib],
    dependencies: mpm_engine_deps,
    c_args: mpm_engine_c_args,
  )
  test('mpm-compile-report-smoke', mpm_compile_report,
    args: ['--count', '2000', '--max-seconds', '120', '--max-rss-mb', '2048'],
    timeout: 300)

  executable(
    'bench-mpm',
    'mpm_bench.c',
    include_directories: dp_include_dirs,
    link_with: [mpm_engine_lib],
    dependencies: mpm_engine_deps,
    c_args: mpm_engine_c_args,
  )
endif

subdir('ioc_match')

if get_option('fuzzing')
  rule_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-rule', 'rule_fuzz.c', rule_sources,
    c_args: rule_fuzz_flags + ['-fno-pie'], link_args: rule_fuzz_flags + ['-no-pie'])
  executable(
    'fuzz-mpm',
    'mpm_fuzz.c',
    mpm_engine_sources,
    rule_sources,
    include_directories: dp_include_dirs,
    dependencies: mpm_engine_deps,
    c_args: rule_fuzz_flags + mpm_engine_c_args + ['-fno-pie'],
    link_args: rule_fuzz_flags + ['-no-pie'],
  )
  if not cross_configure_only and mpm_dep.found()
    executable('fuzz-engine', 'engine_fuzz.c', engine_sources, rule_sources, mpm_engine_sources,
      include_directories: dp_include_dirs, dependencies: [dpdk_dep, engine_pcre_dep] + mpm_engine_deps,
      link_with: dp_interfaces_lib,
      c_args: rule_fuzz_flags + mpm_engine_c_args + ['-fno-pie'],
      link_args: rule_fuzz_flags + ['-no-pie'])
  endif
endif
