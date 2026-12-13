-- Tokens that let a new device join an account. Only a hash of each token is
-- stored. A token can be used once, and remembers the device that used it so
-- that the device which issued it can wait for the link to complete.
CREATE TABLE link_tokens (
    -- URL-safe base64 SHA-256 hash of the token.
    identifier TEXT PRIMARY KEY NOT NULL,
    aci TEXT NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    -- Device linked with the token, once used.
    device_id INTEGER,
    linked_at INTEGER
) STRICT;
