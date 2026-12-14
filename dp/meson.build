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

interface_sources = files(
  'core/config.c',
  'core/dp_cfgsw.c',
  'core/dp_mgmt.c',
  'core/dp_mgmt_proto.c',
  'core/detect_buf.c',
  'core/dp_conf.c',
  'core/dp_eal.c',
  'core/dp_lcore.c',
  'core/dp_overload.c',
  'core/dp_pipeline.c',
  'core/dp_reclaim.c',
  'core/dp_rtc.c',
  'core/dp_stage.c',
  'core/event.c',
  'core/flow.c',
  'core/log.c',
  'core/mempool_limits.c',
  'core/mpm.c',
  'core/pkt_meta.c',
  'core/proto_parser.c',
  'core/rcu.c',
  'core/stats.c',
  'core/dp_symhash.c',
  'core/gen/xdr_fields.c',
  'io/dp_port.c',
)
interface_dependencies = [dpdk_dep]
interface_c_args = []
if mpm_dep.found() and not cross_configure_only
  interface_dependencies += [mpm_dep]
  interface_c_args += ['-DMPM_HAVE_LIBHS=1']
endif
dp_include_dirs = include_directories('include', 'core', 'io')
dp_interfaces_lib = static_library(
  'probe-dp-interfaces',
  interface_sources,
  include_directories: dp_include_dirs,
  dependencies: interface_dependencies,
  c_args: interface_c_args,
  install: false,
)

subdir('decode')
subdir('filter')
subdir('output')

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

subdir('flow')
subdir('pcap')
subdir('xdr')
subdir('stats')
subdir('proto')
subdir('app')
subdir('proto/tls')
subdir('detect')
subdir('file')

probe_dp = executable(
  'probe-dp',
  ['core/main/probe_dp.c', 'core/main/dp_service.c', 'core/main/dp_ioc.c'],
  include_directories: [dp_include_dirs, flow_inc, include_directories('detect')],
  link_with: [dp_interfaces_lib, flow_lib, app_ndpi_library],
  dependencies: interface_dependencies + [decode_dep, xdr_dep, tcp_reasm_dep, dns_dep, mail_dep,
                                           basic_dep, engine_dep, file_dep, http2_dep, ndpi_dep,
                                           tls_dep, remote_dep, db_dep, auth_dep, ftp_dep, smb_dep,
                                           yyjson_dep, ioc_dep],
  c_args: interface_c_args,
  install: false,
)

if not cross_configure_only
  xdr_replay_args = [files('../tests/netpcap/xdr.py'), probe_dp]
  if get_option('b_sanitize') == 'none'
    test('netpcap-xdr', output_python,
      args: xdr_replay_args + ['--manifest', meson.project_source_root() / 'tests/pcap/MANIFEST.yaml'],
      is_parallel: false, timeout: 900)
    test('netpcap-xdr-smoke', output_python,
      args: xdr_replay_args, is_parallel: false, timeout: 120)
  else
    test('netpcap-xdr', output_python,
      args: xdr_replay_args + ['--sanitizer-subset'], is_parallel: false, timeout: 120)
  endif
endif
