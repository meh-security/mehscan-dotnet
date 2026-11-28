CREATE TABLE IF NOT EXISTS review_sharing (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    enrollment TEXT NOT NULL,
    database_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shared_fact_revisions (
    sequence INTEGER PRIMARY KEY,
    item_id TEXT NOT NULL,
    revision_id TEXT NOT NULL UNIQUE,
    is_head INTEGER NOT NULL,
    revision_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS shared_fact_head ON shared_fact_revisions(item_id) WHERE is_head = 1;
