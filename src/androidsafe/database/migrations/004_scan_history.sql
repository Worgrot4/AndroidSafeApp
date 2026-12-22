CREATE TABLE IF NOT EXISTS androidsafe_scan_history (
    scan_id UUID PRIMARY KEY,
    owner_id TEXT NOT NULL,
    sha256 CHAR(64) NOT NULL REFERENCES known_apk_hashes(sha256),
    snapshot JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT scan_history_owner_valid CHECK (owner_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
    CONSTRAINT scan_history_snapshot_object CHECK (jsonb_typeof(snapshot) = 'object')
);
CREATE INDEX IF NOT EXISTS androidsafe_scan_history_owner_created
    ON androidsafe_scan_history (owner_id, created_at DESC);
