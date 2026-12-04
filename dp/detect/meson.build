rule_sources = files('rule_parse.c', 'rule_header.c', 'rule_options.c', 'rule_tier.c', 'rule_file.c')
rule_lib = static_library('probe-dp-rule', rule_sources, install: false)
rule_convert = executable('rule-convert', '../../tools/rule-convert/main.c',
  link_with: rule_lib)

if not cross_configure_only
  rule_test = executable('test-rule', 'rule_test.c', link_with: rule_lib, dependencies: cmocka_dep)
  test('rule-unit', rule_test)
  rule_python = find_program('python3')
  test('rule-convert', rule_python,
    args: [files('../../tools/rule-convert/test_rule_convert.py'), rule_convert],
    timeout: 300)
endif

subdir('ioc_match')

if get_option('fuzzing')
  rule_fuzz_flags = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']
  executable('fuzz-rule', 'rule_fuzz.c', rule_sources,
    c_args: rule_fuzz_flags + ['-fno-pie'], link_args: rule_fuzz_flags + ['-no-pie'])
endif
