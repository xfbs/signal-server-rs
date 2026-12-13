-- Username hashes and who may use them. Clients only ever send the hash of a
-- username, so the server never learns the username itself.
CREATE TABLE usernames (
    hash BLOB PRIMARY KEY NOT NULL,
    aci TEXT NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    -- NULL for the account's confirmed username. Otherwise the hash is
    -- reserved or held for the account until then, in milliseconds since the
    -- epoch, and free for others afterwards.
    expires_at INTEGER,
    -- Whether this is a recently used username that the account holds for a
    -- while, so that nobody else can take it right away.
    hold INTEGER NOT NULL DEFAULT 0,
    -- Whether the account was re-registered while it had this username, and
    -- may confirm it again with its old username link.
    reclaimable INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX usernames_aci ON usernames (aci);

-- The hash the account reserved last, which it may confirm.
ALTER TABLE accounts ADD COLUMN reserved_username_hash BLOB;
-- Random handle under which others find the encrypted username.
ALTER TABLE accounts ADD COLUMN username_link_handle TEXT;
-- The username, encrypted with a key that only the username link holds.
ALTER TABLE accounts ADD COLUMN encrypted_username BLOB;

CREATE UNIQUE INDEX accounts_username_link_handle ON accounts (username_link_handle);
