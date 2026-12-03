CREATE TABLE IF NOT EXISTS review_portable_cases (
    repository_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    deployment TEXT NOT NULL,
    archive_id TEXT NOT NULL,
    history_json TEXT NOT NULL,
    PRIMARY KEY (repository_id, stream, deployment)
);
