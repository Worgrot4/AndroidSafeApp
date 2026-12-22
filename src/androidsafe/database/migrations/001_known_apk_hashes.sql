CREATE TABLE known_apk_hashes (
    sha256 CHAR(64) PRIMARY KEY,
    label TEXT NOT NULL,
    added_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    CONSTRAINT sha256_format
        CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT hash_label
        CHECK (label IN ('benign', 'malicious', 'unknown'))
);