-- Versions of an account's encrypted profile. Clients address a profile by a
-- version derived from the profile key, so that only holders of the key can
-- find it.
CREATE TABLE profiles (
    aci TEXT NOT NULL REFERENCES accounts (aci) ON DELETE CASCADE,
    -- Hex encoded version, 64 characters.
    version TEXT NOT NULL,
    name BLOB,
    about_emoji BLOB,
    about BLOB,
    payment_address BLOB,
    phone_number_sharing BLOB,
    -- Object name of the avatar, if the profile has one.
    avatar TEXT,
    -- Serialized zkgroup profile key commitment.
    commitment BLOB NOT NULL,
    PRIMARY KEY (aci, version)
) STRICT;

-- The version the account's own devices last set.
ALTER TABLE accounts ADD COLUMN current_profile_version TEXT;
