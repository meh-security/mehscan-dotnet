CREATE TABLE IF NOT EXISTS review_knowledge (
    repository_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    revision_json TEXT NOT NULL,
    is_head INTEGER NOT NULL,
    PRIMARY KEY (repository_id, item_id, revision_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS review_knowledge_head
    ON review_knowledge(repository_id, item_id) WHERE is_head = 1;
