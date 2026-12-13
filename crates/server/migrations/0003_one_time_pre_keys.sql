-- One-time elliptic curve pre-keys. Each is handed out once and then deleted.
CREATE TABLE ec_one_time_pre_keys (
    aci TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    identity TEXT NOT NULL CHECK (identity IN ('aci', 'pni')),
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    PRIMARY KEY (aci, device_id, identity, key_id),
    FOREIGN KEY (aci, device_id) REFERENCES devices (aci, device_id) ON DELETE CASCADE
) STRICT;

-- One-time signed Kyber pre-keys. When none are left, the last resort key is
-- handed out instead.
CREATE TABLE kem_one_time_pre_keys (
    aci TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    identity TEXT NOT NULL CHECK (identity IN ('aci', 'pni')),
    key_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (aci, device_id, identity, key_id),
    FOREIGN KEY (aci, device_id) REFERENCES devices (aci, device_id) ON DELETE CASCADE
) STRICT;
