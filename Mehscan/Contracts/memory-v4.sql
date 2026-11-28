CREATE TABLE dependency_batches (
    batch_id TEXT PRIMARY KEY NOT NULL REFERENCES assessment_batches(id)
);
CREATE TABLE assessment_file_dependencies (
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    role TEXT NOT NULL,
    path TEXT NOT NULL,
    PRIMARY KEY (assessment_id, role, path)
);
CREATE TABLE snapshot_reference_observations (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    symbol TEXT NOT NULL,
    membership_sha256 TEXT NOT NULL,
    inputs_sha256 TEXT NOT NULL,
    member_count INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, symbol)
);
CREATE TABLE assessment_reference_dependencies (
    assessment_id TEXT NOT NULL REFERENCES assessments(id),
    snapshot_id TEXT NOT NULL,
    symbol TEXT NOT NULL,
    PRIMARY KEY (assessment_id, symbol),
    FOREIGN KEY (snapshot_id, symbol)
        REFERENCES snapshot_reference_observations(snapshot_id, symbol)
);
UPDATE review_memory_schema SET version = 4;
