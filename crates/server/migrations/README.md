# Migrations

SQLite schema migrations, embedded into the binary and applied on startup. Files
are named `<VERSION>_<DESCRIPTION>.sql` and must never be changed once committed.
