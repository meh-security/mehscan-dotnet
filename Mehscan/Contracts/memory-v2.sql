CREATE TABLE assessment_batches (
    id TEXT NOT NULL PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    inventory_fingerprint TEXT NOT NULL,
    stream TEXT NOT NULL,
    generation INTEGER NOT NULL,
    native_attempt TEXT NOT NULL,
    attempt_status TEXT NOT NULL,
    FOREIGN KEY (snapshot_id, inventory_fingerprint)
        REFERENCES inventory_bindings(snapshot_id, inventory_fingerprint)
);
CREATE INDEX assessment_batch_inventory
    ON assessment_batches(snapshot_id, inventory_fingerprint, stream, generation, id);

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
UPDATE review_memory_schema SET version = 2;
