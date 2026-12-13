-- Messages waiting to be delivered to a device. A message is deleted once the
-- device acknowledges it.
CREATE TABLE messages (
    -- Increasing ID, which gives the delivery order.
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Server-assigned message GUID, also stored in the envelope.
    guid TEXT NOT NULL UNIQUE,
    aci TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    server_timestamp INTEGER NOT NULL,
    -- Serialized Envelope protobuf.
    envelope BLOB NOT NULL,
    FOREIGN KEY (aci, device_id) REFERENCES devices (aci, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX messages_device ON messages (aci, device_id, id);
