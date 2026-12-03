CREATE TABLE IF NOT EXISTS review_batch_deployments (
    batch_id TEXT PRIMARY KEY REFERENCES assessment_batches(id),
    deployment TEXT NOT NULL
);
