CREATE TABLE IF NOT EXISTS verified_block_digests (
    resource_id TEXT PRIMARY KEY REFERENCES managed_blocks(resource_id) ON DELETE CASCADE,
    bundle_digest TEXT NOT NULL REFERENCES runtime_bundles(bundle_digest),
    spec_digest TEXT NOT NULL,
    descriptor_digest TEXT NOT NULL,
    capacity_bytes INTEGER NOT NULL CHECK (capacity_bytes > 0),
    file_bytes INTEGER NOT NULL CHECK (file_bytes > 0),
    content_sha256 TEXT NOT NULL,
    durable_identity TEXT NOT NULL CHECK (durable_identity LIKE 'handle-v1:%'),
    ctime_sec INTEGER NOT NULL,
    ctime_nsec INTEGER NOT NULL,
    mtime_sec INTEGER NOT NULL,
    mtime_nsec INTEGER NOT NULL
);
