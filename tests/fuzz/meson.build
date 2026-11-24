if cc.get_id() != 'clang'
  error('libFuzzer 目标必须使用 Clang 编译器')
endif

fuzzer_flags = ['-fsanitize=fuzzer,address,undefined']
executable(
  'fuzz-packet',
  'fuzz_packet.c',
  c_args: fuzzer_flags,
  link_args: fuzzer_flags,
  install: false,
)
