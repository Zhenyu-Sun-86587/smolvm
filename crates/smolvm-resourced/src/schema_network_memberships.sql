CREATE TABLE IF NOT EXISTS network_memberships (
    instance_id TEXT PRIMARY KEY,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 2),
    networks TEXT NOT NULL CHECK (json_valid(networks) AND json_type(networks) = 'array'),
    isolated INTEGER NOT NULL DEFAULT 0 CHECK (isolated IN (0,1))
) STRICT;
