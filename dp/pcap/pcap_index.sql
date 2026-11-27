-- 在部署侧选择数据库后执行，表由存储管理进程独立写入。
CREATE TABLE IF NOT EXISTS pcap_index
(
    store_id String,
    shard String,
    ts_ns UInt64,
    session_id UInt64,
    packet_offset UInt64,
    block_len UInt32,
    orig_len UInt32,
    src_ip IPv6,
    dst_ip IPv6,
    src_port UInt16,
    dst_port UInt16,
    ip_version UInt8,
    l4_proto UInt8,
    direction UInt8,
    reason UInt8,
    worker UInt16,
    port_id UInt16,
    caplen UInt32,
    pcap_ref String ALIAS concat('pcap://', store_id, '/', shard, '.pcapng#', toString(packet_offset)),
    INDEX by_session session_id TYPE bloom_filter GRANULARITY 4,
    INDEX by_shard (store_id, shard) TYPE bloom_filter GRANULARITY 4
)
ENGINE = ReplacingMergeTree
PARTITION BY intDiv(ts_ns, 86400000000000)
ORDER BY (ts_ns, src_ip, dst_ip, src_port, dst_port, l4_proto, store_id, shard, packet_offset);
