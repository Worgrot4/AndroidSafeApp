CREATE TABLE llm_identification_apk_hashes (
    sha256 CHAR(64) PRIMARY KEY
        REFERENCES known_apk_hashes(sha256),

    scan_api_version TEXT,
    scan_id UUID,
    sample_size_bytes BIGINT,
    scan_created_at TIMESTAMPTZ,
    scan_updated_at TIMESTAMPTZ,
    scan_status TEXT,
    scan_error_code TEXT,

    feature_schema_version TEXT,
    feature_schema_fingerprint CHAR(64),

    classification_verdict TEXT,
    classification_score_kind TEXT,
    classification_score DOUBLE PRECISION,
    classification_positive_label TEXT,
    classification_threshold DOUBLE PRECISION,
    classification_threshold_policy_version TEXT,
    classification_calibration_version TEXT,
    classification_model_name TEXT,
    classification_model_version TEXT,
    classification_model_artifact_sha256 CHAR(64),

    explanation_status TEXT,
    explanation_text TEXT,
    explanation_error_code TEXT,

    CONSTRAINT sha256_format
        CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT sample_size_positive
        CHECK (sample_size_bytes IS NULL OR sample_size_bytes > 0),
    CONSTRAINT scan_status_valid
        CHECK (scan_status IS NULL OR scan_status IN ('queued', 'analyzing', 'completed', 'failed')),
    CONSTRAINT scan_error_valid
        CHECK (scan_error_code IS NULL OR scan_error_code IN (
            'parse_failed', 'runtime_failed', 'invalid_result',
            'model_unavailable', 'scan_timeout', 'internal_error'
        )),
    CONSTRAINT feature_schema_fingerprint_format
        CHECK (
            feature_schema_fingerprint IS NULL
            OR feature_schema_fingerprint ~ '^[0-9a-f]{64}$'
        ),
    CONSTRAINT classification_verdict_valid
        CHECK (classification_verdict IS NULL OR classification_verdict IN ('benign', 'malicious')),
    CONSTRAINT classification_score_kind_valid
        CHECK (
            classification_score_kind IS NULL
            OR classification_score_kind IN ('decision_score', 'calibrated_probability')
        ),
    CONSTRAINT classification_positive_label_valid
        CHECK (
            classification_positive_label IS NULL
            OR classification_positive_label = 'malicious'
        ),
    CONSTRAINT classification_score_range
        CHECK (
            classification_score IS NULL
            OR classification_score > '-Infinity'::DOUBLE PRECISION
               AND classification_score < 'Infinity'::DOUBLE PRECISION
        ),
    CONSTRAINT classification_threshold_range
        CHECK (
            classification_threshold IS NULL
            OR classification_threshold > '-Infinity'::DOUBLE PRECISION
               AND classification_threshold < 'Infinity'::DOUBLE PRECISION
        ),
    CONSTRAINT classification_model_valid
        CHECK (
            classification_model_name IS NULL
            OR classification_model_name IN (
                'random_forest', 'rbf_svm', 'gaussian_nb', 'logistic_regression'
            )
        ),
    CONSTRAINT classification_model_artifact_hash_format
        CHECK (
            classification_model_artifact_sha256 IS NULL
            OR classification_model_artifact_sha256 ~ '^[0-9a-f]{64}$'
        ),
    CONSTRAINT explanation_status_valid
        CHECK (
            explanation_status IS NULL
            OR explanation_status IN ('not_requested', 'pending', 'completed', 'failed')
        ),
    CONSTRAINT explanation_error_valid
        CHECK (
            explanation_error_code IS NULL
            OR explanation_error_code IN (
                'provider_unavailable', 'timeout', 'budget_exceeded',
                'invalid_response', 'internal_error'
            )
        )
);
