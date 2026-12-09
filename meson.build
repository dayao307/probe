project(
  'probe',
  'c',
  version: '0.1.0',
  meson_version: '>=1.3',
  default_options: [
    'c_std=c11',
    'warning_level=3',
    'werror=true',
    'buildtype=debugoptimized',
  ],
)

cc = meson.get_compiler('c')
cross_configure_only = get_option('cross_configure_only')
if cross_configure_only
  dpdk_dep = declare_dependency()
  pcap_dep = declare_dependency()
  cmocka_dep = declare_dependency()
  ndpi_dep = declare_dependency()
  yyjson_dep = declare_dependency()
  yara_dep = declare_dependency()
  message('交叉 configure-only：只验证工具链与目标图，不探测目标架构依赖')
else
  dpdk_dep = dependency('libdpdk', version: '>=24.11')
  pcap_dep = dependency('libpcap')
  cmocka_dep = dependency('cmocka')
  ndpi_dep = dependency('libndpi', version: '>=6.0', static: false)
  yyjson_dep = dependency('yyjson', version: '>=0.10.0', static: false)
  yara_dep = dependency('yara', version: '>=4.5.2', static: false)
endif

mpm_choice = get_option('mpm_lib')
if cross_configure_only
  mpm_dep = declare_dependency()
else
  mpm_dep = dependency('libhs', required: false)
endif
if cross_configure_only
  message('MPM 依赖检查跳过（configure-only）')
elif mpm_dep.found()
  mpm_version = mpm_dep.version()
  mpm_prefix = mpm_dep.get_variable(pkgconfig: 'prefix', default_value: '')
  mpm_prefix_lower = mpm_prefix.to_lower()
  if mpm_choice == 'vectorscan'
    if not mpm_version.version_compare('>=5.4.11') and not mpm_prefix_lower.contains('vectorscan')
      error('mpm_lib=vectorscan 要求 libhs version >= 5.4.11 或 pkg-config prefix 包含 vectorscan')
    endif
  endif
  if mpm_choice == 'hyperscan'
    if not mpm_version.version_compare('<5.4.11') or mpm_prefix_lower.contains('vectorscan')
      error('mpm_lib=hyperscan 要求 libhs version < 5.4.11 且 pkg-config prefix 不包含 vectorscan')
    endif
  endif
  message('MPM backend detected: libhs version ' + mpm_version +
    ', pkg-config prefix ' + mpm_prefix)
else
  if mpm_choice != 'auto'
    error('mpm_lib=' + mpm_choice + ' 需要安装匹配的 libhs pkg-config 开发依赖')
  endif
  message('MPM 后端未安装；跳过独立的 libhs hello 目标')
endif

subdir('dp')
subdir('offline')
subdir('tests/unit')
subdir('tests/bench')
if get_option('fuzzing')
  subdir('tests/fuzz')
endif
