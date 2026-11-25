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

# T20：pipeline 级间调度（分发 + rte_ring 一跳）开销微基准，门限为每跳 ns/包。
executable(
  'bench-pipeline',
  'bench_pipeline.c',
  include_directories: dp_include_dirs,
  link_with: dp_interfaces_lib,
  dependencies: interface_dependencies,
  c_args: interface_c_args + ['-D_DEFAULT_SOURCE'],
  install: false,
)
