CREATE TABLE privacy_scans (
    sha256 CHAR(64) PRIMARY KEY
        REFERENCES known_apk_hashes(sha256),

    scan_api_version TEXT NOT NULL,
    scan_id UUID NOT NULL,
    sample_size_bytes BIGINT NOT NULL,
    scan_created_at TIMESTAMPTZ NOT NULL,
    scan_updated_at TIMESTAMPTZ NOT NULL,
    scan_status TEXT NOT NULL,
    scan_error_code TEXT,

    privacy_schema_version TEXT,
    privacy_schema_fingerprint CHAR(64),
    location_requested BOOLEAN,
    location_permissions JSONB,
    camera_requested BOOLEAN,
    camera_permissions JSONB,
    microphone_requested BOOLEAN,
    microphone_permissions JSONB,

    CONSTRAINT privacy_sha256_format
        CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT privacy_sample_size_positive
        CHECK (sample_size_bytes > 0),
    CONSTRAINT privacy_scan_status_valid
        CHECK (scan_status IN ('queued', 'analyzing', 'completed', 'failed')),
    CONSTRAINT privacy_scan_error_valid
        CHECK (scan_error_code IS NULL OR scan_error_code IN (
            'parse_failed', 'runtime_failed', 'invalid_result', 'scan_timeout'
        )),
    CONSTRAINT privacy_schema_fingerprint_format
        CHECK (
            privacy_schema_fingerprint IS NULL
            OR privacy_schema_fingerprint ~ '^[0-9a-f]{64}$'
        ),
    CONSTRAINT privacy_location_permissions_valid
        CHECK (
            location_permissions IS NULL
            OR jsonb_typeof(location_permissions) = 'array'
        ),
    CONSTRAINT privacy_camera_permissions_valid
        CHECK (
            camera_permissions IS NULL
            OR jsonb_typeof(camera_permissions) = 'array'
        ),
    CONSTRAINT privacy_microphone_permissions_valid
        CHECK (
            microphone_permissions IS NULL
            OR jsonb_typeof(microphone_permissions) = 'array'
        )
);
