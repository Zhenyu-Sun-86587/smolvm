CREATE TABLE IF NOT EXISTS migration_volume_returns (
    migration_id TEXT NOT NULL REFERENCES machine_migrations(migration_id),
    volume_id TEXT NOT NULL,
    departure_id TEXT NOT NULL REFERENCES machine_migrations(migration_id),
    prior_head TEXT REFERENCES resources(resource_id),
    prior_identity TEXT,
    prior_product TEXT CHECK (prior_product IS NULL OR json_valid(prior_product)),
    PRIMARY KEY (migration_id, volume_id),
    UNIQUE (departure_id, volume_id),
    CHECK ((prior_head IS NULL) = (prior_identity IS NULL)),
    CHECK (prior_head IS NOT NULL OR prior_product IS NULL)
);
