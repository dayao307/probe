-- author : devin_ai
SELECT device_id, record_id, session_id, ts_ns, src_ip, dst_ip, src_port, dst_port, proto, app, domain AS value
FROM
(
    SELECT device_id, record_id, session_id, ts_ns, src_ip, dst_ip, src_port, dst_port, proto, app, domain
    FROM
    (
        SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app, replaceRegexpOne(lower(dns_qname), '\\.$', '') AS domain
        FROM probe_xdr_dns
        WHERE ts >= fromUnixTimestamp64Nano({baseline:Int64}) AND ts < fromUnixTimestamp64Nano({until:Int64})
          AND direction = 'out' AND dns_qname != ''
    )
    ORDER BY ts_ns, record_id, session_id, src_ip, dst_ip
    LIMIT 1 BY device_id, domain
)
WHERE ts_ns >= {since:Int64}
ORDER BY ts_ns, device_id, record_id
FORMAT JSONEachRow
