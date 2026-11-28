CREATE TABLE IF NOT EXISTS publication_lineage (
    publication_id TEXT PRIMARY KEY NOT NULL REFERENCES assessment_batches(id),
    prepared_inventory TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS upstream_prepared_inventory ON publication_lineage(prepared_inventory);

CREATE TABLE IF NOT EXISTS review_resolutions (
    publication_id TEXT PRIMARY KEY NOT NULL REFERENCES assessment_batches(id),
    body TEXT NOT NULL
);
