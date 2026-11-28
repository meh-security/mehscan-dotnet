CREATE TABLE IF NOT EXISTS upstream_repository (
    singleton INTEGER NOT NULL UNIQUE CHECK (singleton = 1),
    repository_key TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS assessment_batches (
    id TEXT PRIMARY KEY NOT NULL,
    repository_key TEXT NOT NULL REFERENCES upstream_repository(repository_key),
    repository_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    inventory_fingerprint TEXT NOT NULL,
    stream TEXT NOT NULL,
    publisher_label TEXT NOT NULL,
    attempt_status TEXT NOT NULL CHECK (attempt_status IN ('finished', 'incomplete'))
);
CREATE INDEX IF NOT EXISTS upstream_batch_scope
    ON assessment_batches(repository_id, snapshot_id, inventory_fingerprint, stream, id);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT NOT NULL PRIMARY KEY,
    decision_id TEXT NOT NULL,
    review_id TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    basis_fingerprint TEXT NOT NULL,
    response_fingerprint TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS batch_assessments (
    batch_id TEXT NOT NULL REFERENCES assessment_batches(id),
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    PRIMARY KEY (batch_id, assessment_id)
);
CREATE TABLE IF NOT EXISTS assessment_questions (
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    kind TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    question TEXT NOT NULL,
    PRIMARY KEY (assessment_id, kind, ordinal)
);
CREATE TABLE IF NOT EXISTS assessment_evidence (
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    kind TEXT NOT NULL,
    reference TEXT NOT NULL,
    path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    start_byte INTEGER NOT NULL,
    end_byte INTEGER NOT NULL,
    excerpt_sha256 TEXT,
    PRIMARY KEY (assessment_id, kind, reference)
);

CREATE TABLE IF NOT EXISTS published_inputs (
    snapshot_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT,
    PRIMARY KEY (snapshot_id, path)
);
CREATE TABLE IF NOT EXISTS published_file_dependencies (
    publication_id TEXT NOT NULL REFERENCES assessment_batches(id),
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    snapshot_id TEXT NOT NULL,
    role TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (publication_id, assessment_id, role, path),
    FOREIGN KEY (snapshot_id, path) REFERENCES published_inputs(snapshot_id, path)
);
