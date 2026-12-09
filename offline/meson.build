if not cross_configure_only and mpm_dep.found()
  offline_replay = executable('probe-offline-replay', 'native/replay.c',
    include_directories: flow_inc,
    dependencies: [engine_dep, decode_dep, yyjson_dep, pcap_dep],
    link_with: flow_lib)
  test('offline-replay', find_program('python3'),
    args: [files('replay_test.py'), offline_replay, engine_pcap, engine_capture],
    timeout: 120)
endif
