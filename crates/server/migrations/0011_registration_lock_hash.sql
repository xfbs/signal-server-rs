-- Registration locks are stored as salted hashes, like device passwords. The
-- registration_lock column now holds the hash. Locks stored before this
-- migration are hashed when the database is opened.
ALTER TABLE accounts ADD COLUMN registration_lock_salt TEXT;
