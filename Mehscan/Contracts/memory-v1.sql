CREATE TABLE review_memory_schema (
    version INTEGER PRIMARY KEY
);
INSERT INTO review_memory_schema VALUES (1);
CREATE TABLE repositories (
    id TEXT NOT NULL PRIMARY KEY,
    repository_key TEXT NOT NULL,
    source_repository_key TEXT,
    path_prefix TEXT NOT NULL
);
CREATE TABLE snapshots (
    id TEXT NOT NULL PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repositories(id),
    source_fingerprint TEXT NOT NULL
);
CREATE TABLE snapshot_inputs (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, path)
);
CREATE TABLE inventory_bindings (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    inventory_fingerprint TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, inventory_fingerprint)
);
