-- Groups, stored as the encrypted Group protobuf of the current version.
CREATE TABLE groups (
    -- Group ID, derived from the group's public parameters.
    id BLOB PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL,
    -- Encoded Group protobuf.
    state BLOB NOT NULL
) STRICT;

-- Every change of a group, with the state of the group after it.
CREATE TABLE group_changes (
    group_id BLOB NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    -- Encoded GroupChange protobuf, with the signed actions.
    change BLOB NOT NULL,
    -- Encoded Group protobuf after the change.
    state BLOB NOT NULL,
    PRIMARY KEY (group_id, version)
) STRICT;
