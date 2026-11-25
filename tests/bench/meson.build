# T20：RTC 调度开销微基准（ci_local.sh 中以 < 3% 为门限）。
executable(
  'bench-rtc',
  'bench_rtc.c',
  include_directories: dp_include_dirs,
  link_with: dp_interfaces_lib,
  dependencies: interface_dependencies,
  c_args: interface_c_args + ['-D_DEFAULT_SOURCE'],
  install: false,
)
