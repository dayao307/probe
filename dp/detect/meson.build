rule_sources = files('rule_parse.c', 'rule_header.c', 'rule_options.c')
rule_lib = static_library('probe-dp-rule', rule_sources, install: false)

if not cross_configure_only
  rule_test = executable('test-rule', 'rule_test.c', link_with: rule_lib, dependencies: cmocka_dep)
  test('rule-unit', rule_test)
endif

subdir('ioc_match')

if get_option('fuzzing')
  rule_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-rule', 'rule_fuzz.c', rule_sources,
    c_args: rule_fuzz_flags + ['-fno-pie'], link_args: rule_fuzz_flags + ['-no-pie'])
endif
