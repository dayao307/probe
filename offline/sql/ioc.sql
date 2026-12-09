-- author : devin_ai
WITH observations AS
(
    SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(start_ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app,
           arrayJoin([('ip', replaceRegexpOne(toString(src_ip), '^::ffff:', '')), ('ip', replaceRegexpOne(toString(dst_ip), '^::ffff:', ''))]) AS indicator
    FROM probe_xdr_session WHERE start_ts >= fromUnixTimestamp64Nano({since:Int64}) AND start_ts < fromUnixTimestamp64Nano({until:Int64}) AND is_final
    UNION ALL
    SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app,
           arrayJoin(arrayConcat([('domain', replaceRegexpOne(lower(dns_qname), '\\.$', ''))],
               arrayMap(x -> ('ip', replaceRegexpOne(toString(toIPv6OrDefault(x)), '^::ffff:', '')), arrayFilter(x -> isNotNull(toIPv6OrNull(x)), dns_answer_ips)))) AS indicator
    FROM probe_xdr_dns WHERE ts >= fromUnixTimestamp64Nano({since:Int64}) AND ts < fromUnixTimestamp64Nano({until:Int64})
    UNION ALL
    SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app,
           arrayJoin([('domain', replaceRegexpOne(lower(replaceRegexpOne(lower(http_host), ':[0-9]+$', '')), '\\.$', '')),
                      ('url', if(startsWith(http_uri, 'http://') OR startsWith(http_uri, 'https://'),
                                 concat(lower(extract(http_uri, '^https?://[^/?#]+')),
                                        if(empty(extract(http_uri, '^https?://[^/?#]+(.*)$')), '/', extract(http_uri, '^https?://[^/?#]+(.*)$'))),
                                 if(notEmpty(http_host) AND startsWith(http_uri, '/'), concat('http://', lower(http_host), http_uri), '')))]) AS indicator
    FROM probe_xdr_http WHERE ts >= fromUnixTimestamp64Nano({since:Int64}) AND ts < fromUnixTimestamp64Nano({until:Int64})
    UNION ALL
    SELECT device_id, record_id, session_id, toUnixTimestamp64Nano(ts) AS ts_ns,
       toString(src_ip) AS src_ip, toString(dst_ip) AS dst_ip, src_port, dst_port, proto, app,
           arrayJoin([('domain', replaceRegexpOne(lower(tls_sni), '\\.$', '')), ('ja3', lower(tls_ja3)),
                      ('cert_sha1', lower(replaceAll(tls_cert_sha1, ':', ''))),
                      ('cert_sha256', lower(replaceAll(tls_cert_sha256, ':', '')))]) AS indicator
    FROM probe_xdr_tls WHERE ts >= fromUnixTimestamp64Nano({since:Int64}) AND ts < fromUnixTimestamp64Nano({until:Int64})
)
SELECT device_id, record_id, session_id, ts_ns, src_ip, dst_ip, src_port, dst_port, proto, app, i.value AS value, i.type AS kind, i.source AS source,
       i.confidence AS confidence, i.threat_type AS threat_type, i.family AS family, i.tags AS tags
FROM observations AS o
INNER JOIN offline_ioc AS i ON o.indicator.1 = i.type AND o.indicator.2 = i.value
ORDER BY ts_ns, device_id, record_id, session_id, src_ip, dst_ip, src_port, dst_port, proto, app,
         i.confidence DESC, i.threat_type, i.family, i.tags
LIMIT 1 BY i.type, i.value, i.source
FORMAT JSONEachRow
