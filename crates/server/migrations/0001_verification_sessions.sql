-- Phone number verification sessions, created before registration.
CREATE TABLE verification_sessions (
    -- Random session ID, URL-safe base64 encoded.
    id TEXT PRIMARY KEY NOT NULL,
    -- E.164 phone number being verified.
    number TEXT NOT NULL,
    -- Code issued for this session, if the verification mode generates codes.
    code TEXT,
    -- When the client last requested a code, in milliseconds since the epoch.
    code_requested_at INTEGER,
    -- Number of wrong codes submitted.
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX verification_sessions_expires_at ON verification_sessions (expires_at);
