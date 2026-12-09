PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
    queried_at TEXT NOT NULL,
    status TEXT NOT NULL,
    family TEXT,
    confidence TEXT NOT NULL,
    model_provider TEXT,
    model_name TEXT,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_sha256_date
    ON scans(sha256, queried_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    relationship TEXT NOT NULL,
    classification TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence TEXT NOT NULL,
    observed_at TEXT,
    UNIQUE(scan_id, type, value, source, relationship)
);

CREATE INDEX IF NOT EXISTS idx_indicators_type_value
    ON indicators(type, value);
CREATE INDEX IF NOT EXISTS idx_indicators_value
    ON indicators(value);

CREATE TABLE IF NOT EXISTS analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    executive_summary TEXT NOT NULL,
    technical_analysis TEXT NOT NULL,
    ttps_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    conclusion TEXT NOT NULL
);
