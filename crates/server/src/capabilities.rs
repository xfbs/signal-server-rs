//! Device capabilities and how they add up to account capabilities.
//!
//! Each device reports the features it supports. Whether an account as a whole
//! has a feature depends on the feature: some need every device, some only the
//! primary device, and some any device. Capabilities the server does not know
//! are stored but never reported.

use crate::db::Device;
use std::collections::BTreeMap;

/// A capability the server knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// Supports the storage service.
    Storage,
    /// Can transfer its data to a new device.
    Transfer,
    /// Can backfill attachments for linked devices.
    AttachmentBackfill,
    /// Understands username change sync messages.
    UsernameChangeSyncMessage,
    /// Works with accounts that hide their phone number.
    OptionalPhoneNumber,
    /// Supports replying privately to group messages.
    ReplyPrivately,
    /// Syncs deleted contacts.
    ContactDelete,
    /// Supports group admins removing and deleting members.
    AdminRemoveAndDelete,
}

/// How device capabilities combine into an account capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    PrimaryDevice,
    AnyDevice,
    AllDevices,
    Always,
}

impl Capability {
    /// All known capabilities.
    pub const ALL: [Self; 8] = [
        Self::Storage,
        Self::Transfer,
        Self::AttachmentBackfill,
        Self::UsernameChangeSyncMessage,
        Self::OptionalPhoneNumber,
        Self::ReplyPrivately,
        Self::ContactDelete,
        Self::AdminRemoveAndDelete,
    ];

    /// Name of the capability in requests and responses.
    pub fn name(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Transfer => "transfer",
            Self::AttachmentBackfill => "attachmentBackfill",
            Self::UsernameChangeSyncMessage => "usernameChangeSyncMessage",
            Self::OptionalPhoneNumber => "optionalPhoneNumber",
            Self::ReplyPrivately => "replyPrivately",
            Self::ContactDelete => "contactDelete",
            Self::AdminRemoveAndDelete => "adminRemoveAndDelete",
        }
    }

    fn mode(self) -> Mode {
        match self {
            Self::Storage => Mode::AnyDevice,
            Self::Transfer | Self::AttachmentBackfill => Mode::PrimaryDevice,
            Self::UsernameChangeSyncMessage => Mode::Always,
            Self::OptionalPhoneNumber
            | Self::ReplyPrivately
            | Self::ContactDelete
            | Self::AdminRemoveAndDelete => Mode::AllDevices,
        }
    }

    /// Whether clients get to see the capability. The others only matter to
    /// the server.
    fn is_visible(self) -> bool {
        !matches!(
            self,
            Self::Storage | Self::Transfer | Self::OptionalPhoneNumber
        )
    }

    /// Whether a device reports the capability.
    pub fn device_has(self, device: &Device) -> bool {
        device
            .settings
            .capabilities
            .iter()
            .any(|name| name == self.name())
    }

    /// Whether an account with `devices` has the capability.
    pub fn account_has(self, devices: &[Device]) -> bool {
        match self.mode() {
            Mode::PrimaryDevice => devices
                .iter()
                .any(|device| device.device_id.is_primary() && self.device_has(device)),
            Mode::AnyDevice => devices.iter().any(|device| self.device_has(device)),
            Mode::AllDevices => devices.iter().all(|device| self.device_has(device)),
            Mode::Always => true,
        }
    }
}

/// Account capabilities as shown in profiles.
pub fn profile_capabilities(devices: &[Device]) -> BTreeMap<&'static str, bool> {
    Capability::ALL
        .into_iter()
        .filter(|capability| capability.is_visible())
        .map(|capability| (capability.name(), capability.account_has(devices)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DeviceSettings;
    use crate::identifiers::DeviceId;
    use serde_json::json;

    fn device(id: u8, capabilities: &[&str]) -> Device {
        Device {
            aci: uuid::Uuid::nil(),
            device_id: DeviceId::new(id).unwrap(),
            auth_token: crate::auth::SaltedTokenHash::generate("password", &mut rand::rng()),
            settings: DeviceSettings {
                name: None,
                registration_id: 1,
                pni_registration_id: 2,
                capabilities: capabilities.iter().map(|name| name.to_string()).collect(),
                fetches_messages: true,
                user_agent: None,
            },
            created_at: 0,
            last_seen: 0,
        }
    }

    #[test]
    fn modes_combine_devices() {
        let devices = [
            device(1, &["transfer", "replyPrivately"]),
            device(2, &["storage", "attachmentBackfill", "replyPrivately"]),
        ];
        assert!(Capability::Storage.account_has(&devices));
        assert!(Capability::Transfer.account_has(&devices));
        assert!(!Capability::AttachmentBackfill.account_has(&devices));
        assert!(Capability::ReplyPrivately.account_has(&devices));
        assert!(!Capability::ContactDelete.account_has(&devices));
        assert!(Capability::UsernameChangeSyncMessage.account_has(&devices));
        assert!(!Capability::Storage.account_has(&devices[..1]));
    }

    #[test]
    fn profile_shows_visible_capabilities() {
        let devices = [device(1, &["storage", "contactDelete", "unknown"])];
        assert_eq!(
            json!(profile_capabilities(&devices)),
            json!({
                "attachmentBackfill": false,
                "usernameChangeSyncMessage": true,
                "replyPrivately": false,
                "contactDelete": true,
                "adminRemoveAndDelete": false,
            })
        );
    }
}
