-- Resumable uploads in progress. The bytes received so far live in a file,
-- and move to their final place once the upload is complete.
CREATE TABLE uploads (
    -- Object name of the finished file.
    name TEXT PRIMARY KEY NOT NULL,
    -- Total length in bytes, or NULL while the client defers it.
    length INTEGER,
    created_at INTEGER NOT NULL
) STRICT;
