CREATE TABLE IF NOT EXISTS review_sarif_artifacts (
    repository_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    original BLOB NOT NULL,
    result_count INTEGER NOT NULL,
    PRIMARY KEY (repository_id, sha256)
);
