CREATE TABLE IF NOT EXISTS benchmark_runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    total_payloads INTEGER NOT NULL,
    sensitive_payloads INTEGER NOT NULL,
    benign_payloads INTEGER NOT NULL,
    true_positives INTEGER NOT NULL,
    false_negatives INTEGER NOT NULL,
    false_positives INTEGER NOT NULL,
    true_negatives INTEGER NOT NULL,
    recall_pct REAL NOT NULL,
    precision_pct REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS payloads (
    payload_id TEXT PRIMARY KEY,
    channel TEXT NOT NULL,
    is_sensitive INTEGER NOT NULL,
    entity_type TEXT NOT NULL,
    evasion_class TEXT NOT NULL,
    mode TEXT NOT NULL,
    detected INTEGER NOT NULL,
    outcome TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    evasion_view TEXT NOT NULL,
    matched_snippet TEXT NOT NULL,
    luhn_checked INTEGER NOT NULL,
    FOREIGN KEY (payload_id) REFERENCES payloads(payload_id)
);

CREATE VIEW IF NOT EXISTS v_evasion_miss_rates AS
SELECT
    evasion_class,
    COUNT(*) AS total_sensitive,
    SUM(CASE WHEN detected = 1 THEN 1 ELSE 0 END) AS detected_count,
    SUM(CASE WHEN detected = 0 THEN 1 ELSE 0 END) AS missed_count,
    ROUND(100.0 * SUM(CASE WHEN detected = 0 THEN 1 ELSE 0 END) / COUNT(*), 2) AS miss_rate_pct
FROM payloads
WHERE is_sensitive = 1
GROUP BY evasion_class
ORDER BY miss_rate_pct DESC, evasion_class ASC;

CREATE VIEW IF NOT EXISTS v_channel_leak_summary AS
SELECT
    channel,
    COUNT(*) AS total_payloads,
    SUM(CASE WHEN is_sensitive = 1 THEN 1 ELSE 0 END) AS sensitive_payloads,
    SUM(CASE WHEN is_sensitive = 1 AND detected = 1 THEN 1 ELSE 0 END) AS blocked_leaks,
    SUM(CASE WHEN is_sensitive = 1 AND detected = 0 THEN 1 ELSE 0 END) AS missed_leaks,
    SUM(CASE WHEN is_sensitive = 0 AND detected = 1 THEN 1 ELSE 0 END) AS false_positives
FROM payloads
GROUP BY channel
ORDER BY missed_leaks DESC, channel ASC;

CREATE VIEW IF NOT EXISTS v_false_positive_audit AS
SELECT
    evasion_class AS benign_category,
    COUNT(*) AS total_benign,
    SUM(CASE WHEN detected = 1 THEN 1 ELSE 0 END) AS false_positives,
    ROUND(100.0 * SUM(CASE WHEN detected = 1 THEN 1 ELSE 0 END) / COUNT(*), 2) AS fp_rate_pct
FROM payloads
WHERE is_sensitive = 0
GROUP BY evasion_class
ORDER BY false_positives DESC, benign_category ASC;
