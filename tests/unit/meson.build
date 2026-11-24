python = import('python').find_installation('python3')
unit_runner = files('run_tests.py')

test(
  'unit-auto-discovery',
  python,
  args: [
    unit_runner,
    '--build-dir', meson.current_build_dir() / 'unit-runner',
    '--compiler', cc.get_id(),
    '--sanitize', get_option('b_sanitize'),
  ],
  timeout: 600,
)
