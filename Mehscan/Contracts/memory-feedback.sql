CREATE TABLE IF NOT EXISTS review_detection_feedback (
    repository_id TEXT NOT NULL,
    stream TEXT NOT NULL,
    deployment TEXT NOT NULL,
    feedback_id TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (repository_id, stream, deployment, feedback_id)
);
