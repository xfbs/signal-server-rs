-- Phone number identifiers (PNIs) are stable per phone number, so that an
-- account that is deleted and registered again keeps its PNI.
CREATE TABLE phone_number_identifiers (
    number TEXT PRIMARY KEY NOT NULL,
    pni TEXT NOT NULL UNIQUE
) STRICT;

CREATE TABLE accounts (
    -- Account identifier (ACI), a UUID.
    aci TEXT PRIMARY KEY NOT NULL,
    pni TEXT NOT NULL UNIQUE,
    number TEXT NOT NULL UNIQUE,
    aci_identity_key BLOB NOT NULL,
    pni_identity_key BLOB NOT NULL,
    unidentified_access_key BLOB,
    unrestricted_unidentified_access INTEGER NOT NULL,
    discoverable_by_phone_number INTEGER NOT NULL,
    registration_lock TEXT,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE devices (
    aci TEXT NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    device_id INTEGER NOT NULL,
    -- Encrypted device name, set by the client.
    name BLOB,
    auth_token_hash TEXT NOT NULL,
    auth_token_salt TEXT NOT NULL,
    registration_id INTEGER NOT NULL,
    pni_registration_id INTEGER NOT NULL,
    -- JSON array of capability names.
    capabilities TEXT NOT NULL,
    fetches_messages INTEGER NOT NULL,
    user_agent TEXT,
    created_at INTEGER NOT NULL,
    -- Start of the day the device was last seen, in milliseconds.
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (aci, device_id)
) STRICT;

-- Signed elliptic curve pre-keys, one per device and identity.
CREATE TABLE ec_signed_pre_keys (
    aci TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    identity TEXT NOT NULL CHECK (identity IN ('aci', 'pni')),
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (aci, device_id, identity),
    FOREIGN KEY (aci, device_id) REFERENCES devices (aci, device_id) ON DELETE CASCADE
) STRICT;

-- Signed Kyber last resort pre-keys, one per device and identity.
CREATE TABLE kem_last_resort_keys (
    aci TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    identity TEXT NOT NULL CHECK (identity IN ('aci', 'pni')),
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (aci, device_id, identity),
    FOREIGN KEY (aci, device_id) REFERENCES devices (aci, device_id) ON DELETE CASCADE
) STRICT;
