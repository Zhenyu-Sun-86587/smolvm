CREATE TABLE IF NOT EXISTS machine_migration_prewarms (
    migration_id TEXT PRIMARY KEY REFERENCES machine_migrations(migration_id),
    source_proof TEXT NOT NULL,
    vcpus INTEGER NOT NULL CHECK(vcpus > 0),
    memory_mib INTEGER NOT NULL CHECK(memory_mib > 0),
    storage_bytes INTEGER NOT NULL CHECK(storage_bytes >= 0),
    reserved_until INTEGER NOT NULL,
    import_json TEXT CHECK(import_json IS NULL OR json_valid(import_json))
);
CREATE INDEX IF NOT EXISTS machine_migration_prewarm_deadline
    ON machine_migration_prewarms(reserved_until);
