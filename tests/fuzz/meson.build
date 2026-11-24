if cc.get_id() != 'clang'
  error('libFuzzer 目标必须使用 Clang 编译器')
endif

fuzzer_c_args = ['-fsanitize=fuzzer,address,undefined']
fuzzer_link_args = ['-fsanitize=fuzzer,address,undefined']

if host_machine.system() == 'linux'
  fuzzer_c_args += ['-fno-pie']
  fuzzer_link_args += ['-no-pie']
endif

executable(
  'fuzz-packet',
  'fuzz_packet.c',
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)
executable(
  'fuzz-event',
  'fuzz_event.c',
  '../../dp/core/event.c',
  include_directories: include_directories('../../dp/include'),
  c_args: fuzzer_c_args,
  link_args: fuzzer_link_args,
  install: false,
)
