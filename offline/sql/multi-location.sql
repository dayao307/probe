-- author : devin_ai
WITH logins AS
(
    SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app, auth_domain, auth_user, geo_src
    FROM probe_xdr_auth
    WHERE ts >= fromUnixTimestamp64Nano({since:Int64}) AND ts < fromUnixTimestamp64Nano({until:Int64}) AND auth_result = 'success' AND auth_user != '' AND geo_src != ''
),
accounts AS
(
    SELECT device_id, auth_domain, auth_user
    FROM logins
    GROUP BY device_id, auth_domain, auth_user
    HAVING uniqExact(geo_src) >= {locations:UInt16}
)
SELECT l.device_id AS device_id, l.record_id AS record_id, l.session_id AS session_id, l.ts_ns AS ts_ns, l.src_ip AS src_ip, l.dst_ip AS dst_ip, l.src_port AS src_port, l.dst_port AS dst_port, l.proto AS proto, l.app AS app, concat(l.auth_domain, '/', l.auth_user) AS value
FROM logins AS l
INNER JOIN accounts AS a
  ON l.device_id = a.device_id AND l.auth_domain = a.auth_domain AND l.auth_user = a.auth_user
ORDER BY ts_ns DESC, device_id, record_id, session_id, src_ip, dst_ip
LIMIT 1 BY l.device_id, l.auth_domain, l.auth_user
FORMAT JSONEachRow
