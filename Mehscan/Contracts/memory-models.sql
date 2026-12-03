CREATE TABLE IF NOT EXISTS review_threat_model_revisions (
    repository_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    parent_revision TEXT,
    sha256 TEXT NOT NULL,
    source_fingerprint TEXT NOT NULL,
    original BLOB NOT NULL,
    is_head INTEGER NOT NULL,
    PRIMARY KEY (repository_id, model_id, revision)
);
CREATE UNIQUE INDEX IF NOT EXISTS review_threat_model_head
    ON review_threat_model_revisions(repository_id, model_id) WHERE is_head = 1;
CREATE TABLE IF NOT EXISTS review_threat_model_artifacts (
    repository_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    original BLOB NOT NULL,
    PRIMARY KEY (repository_id, sha256)
);
CREATE TABLE IF NOT EXISTS review_threat_check_revisions (
    repository_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    PRIMARY KEY (repository_id, model_id, check_id, revision)
);
CREATE TABLE IF NOT EXISTS review_threat_model_decisions (
    repository_id TEXT NOT NULL,
    deployment TEXT NOT NULL,
    model_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (repository_id, decision_id)
);
CREATE INDEX IF NOT EXISTS review_threat_model_decision_scope
    ON review_threat_model_decisions(repository_id, deployment, model_id, check_id);
CREATE TABLE IF NOT EXISTS review_threat_model_source_ranges (
    repository_id TEXT NOT NULL,
    file_sha256 TEXT NOT NULL,
    first_line INTEGER NOT NULL,
    last_line INTEGER NOT NULL,
    range_sha256 TEXT NOT NULL,
    PRIMARY KEY (repository_id, file_sha256, first_line, last_line)
);
