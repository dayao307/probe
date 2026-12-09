-- author : devin_ai
CREATE TABLE IF NOT EXISTS ip_user
(
    ip IPv6,
    ts DateTime64(9, 'UTC'),
    account String,
    expires_at DateTime64(9, 'UTC'),
    source LowCardinality(String)
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ip, ts)
TTL toDateTime(ts) + INTERVAL 30 DAY;
