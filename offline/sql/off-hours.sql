-- author : devin_ai
SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(start_ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app, asset_dst AS value
FROM probe_xdr_session
WHERE start_ts >= fromUnixTimestamp64Nano({since:Int64}) AND start_ts < fromUnixTimestamp64Nano({until:Int64}) AND is_final AND asset_dst = {asset:String}
  AND (toDayOfWeek(start_ts, 0, {timezone:String}) >= 6
       OR toHour(start_ts, {timezone:String}) < {work_start:UInt8}
       OR toHour(start_ts, {timezone:String}) >= {work_end:UInt8})
ORDER BY ts_ns, device_id, record_id
FORMAT JSONEachRow
