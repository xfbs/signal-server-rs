-- Encrypted storage of an account's contacts and settings. The manifest lists
-- the keys of the current records, and its version increases with each write.
CREATE TABLE storage_manifests (
    aci TEXT PRIMARY KEY NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    -- Encrypted manifest.
    value BLOB NOT NULL
) STRICT;

-- Encrypted records, addressed by random keys that the clients choose.
CREATE TABLE storage_items (
    aci TEXT NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    key BLOB NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (aci, key)
) STRICT;
