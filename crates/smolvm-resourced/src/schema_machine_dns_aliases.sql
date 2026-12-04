CREATE TABLE IF NOT EXISTS machine_dns_aliases (
    instance_id TEXT PRIMARY KEY,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 17 AND 79)
) STRICT;
