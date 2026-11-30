g5sbi_includes = include_directories('.', '../../include')
g5sbi_python = import('python').find_installation('python3')
g5sbi_dl_dep = cc.find_library('dl', required: false)
g5sbi_lib = static_library(
  'probe-dp-g5sbi',
  files('g5sbi_util.c', 'g5sbi_h2_util.c'),
  include_directories: g5sbi_includes,
  dependencies: [yyjson_dep, g5sbi_dl_dep],
  install: false,
)
g5sbi_dep = declare_dependency(
  link_with: [g5sbi_lib, dp_interfaces_lib],
  include_directories: g5sbi_includes,
  dependencies: [yyjson_dep, g5sbi_dl_dep],
)

if not cross_configure_only
  g5sbi_replay = executable(
    'probe-g5sbi-replay',
    'probe_g5sbi_replay_util.c',
    dependencies: g5sbi_dep,
    install: false,
  )

  g5sbi_unit = executable(
    'test-g5sbi',
    'test_g5sbi_util.c',
    dependencies: [g5sbi_dep, cmocka_dep],
  )
  test('g5sbi-unit', g5sbi_unit)

  test(
    'g5sbi-replay',
    g5sbi_python,
    args: [files('test_replay_util.py'), g5sbi_replay],
  )
endif
