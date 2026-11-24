executable(
  'probe-dp-hello',
  'hello.c',
  dependencies: dpdk_dep,
  install: false,
)

executable(
  'probe-pcap-dump',
  'probe-pcap-dump.c',
  dependencies: [dpdk_dep, pcap_dep],
  install: false,
)

executable(
  'probe-ndpi-hello',
  'ndpi_hello.c',
  dependencies: ndpi_dep,
  install: false,
)

executable(
  'probe-deps-hello',
  'deps_hello.c',
  dependencies: [yyjson_dep, yara_dep],
  install: false,
)

if mpm_dep.found() and not cross_configure_only
  executable(
    'probe-mpm-hello',
    'mpm_hello.c',
    dependencies: mpm_dep,
    c_args: [
      '-DPROBE_MPM_VERSION="' + mpm_version + '"',
      '-DPROBE_MPM_PREFIX="' + mpm_prefix + '"',
    ],
    install: false,
  )
endif
