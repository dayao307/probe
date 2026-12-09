-- author : devin_ai
SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(start_ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app, toString(dst_ip) AS value
FROM probe_xdr_session
WHERE start_ts >= fromUnixTimestamp64Nano({since:Int64}) AND start_ts < fromUnixTimestamp64Nano({until:Int64}) AND is_final AND direction = 'out'
  AND duration_ms >= {duration_ms:UInt64}
  AND toFloat64(up_bytes) + toFloat64(down_bytes) > 0
  AND (toFloat64(up_bytes) + toFloat64(down_bytes)) * 1000 <= toFloat64({max_rate:UInt64}) * duration_ms
ORDER BY ts_ns, device_id, record_id
FORMAT JSONEachRow
