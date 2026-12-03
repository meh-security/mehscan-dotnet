CREATE TABLE IF NOT EXISTS review_lead_matches (
    repository_id TEXT NOT NULL,
    source_fingerprint TEXT NOT NULL,
    stream TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (repository_id, source_fingerprint, stream, batch_id)
);
