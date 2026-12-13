//! Groups whose contents the server cannot read.
//!
//! Clients encrypt everything about a group with a key the server never sees:
//! the title, the avatar, and the identity of each member. The server stores the
//! encrypted group and its history, and decides which changes to accept. It
//! identifies the requesting user by the encrypted user ID in their zkgroup
//! credential presentation, and compares it against the encrypted user IDs in
//! the group.
//!
//! Every accepted change gets the next version number and the server's
//! signature, and is kept in a log so that members can catch up on changes they
//! missed. The rules for which changes are allowed follow the reference storage
//! service, since clients predict the result of their own changes.

mod access;
mod apply;
mod change;
mod credentials;
mod validate;

pub use access::{
    can_modify_attributes, can_start_call, is_banned, is_invite_link_password, is_member,
    is_pending_admin_approval, is_pending_profile_key, member,
};
pub use change::{Modification, create, modify};
pub use credentials::{
    Credentials, MIN_ENDORSEMENT_LIFETIME, Presented, ZkCredentials, authenticate,
    endorsement_expiration, external_credential, send_endorsements, sign_change,
};
pub use validate::is_valid_avatar_url;

use subtle::ConstantTimeEq;

pub use signal_proto::signal::{
    AccessControl, Group, GroupChange, Member, MemberBanned, MemberPendingAdminApproval,
    MemberPendingProfileKey, access_control::AccessRequired, group_change::Actions, member::Role,
};

/// Most members a group can have, counting invited members.
pub const MAX_GROUP_SIZE: usize = 1001;

/// Largest encrypted group title, in bytes.
pub const MAX_TITLE_SIZE: usize = 1024;

/// Largest encrypted group description, in bytes.
pub const MAX_DESCRIPTION_SIZE: usize = 8192;

/// Largest encrypted disappearing message timer, in bytes.
pub const MAX_TIMER_SIZE: usize = 42;

/// Size of an invite link password, in bytes.
pub const INVITE_LINK_PASSWORD_SIZE: usize = 16;

/// Largest encrypted member label emoji, in bytes.
pub const MAX_LABEL_EMOJI_SIZE: usize = 64;

/// Largest encrypted member label text, in bytes.
pub const MAX_LABEL_STRING_SIZE: usize = 512;

/// Size of a group ID, in bytes.
pub const GROUP_ID_SIZE: usize = 32;

/// Why a group operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    /// The request is malformed or would leave the group in an invalid state.
    BadRequest(&'static str),
    /// The user is not allowed to do this.
    Forbidden,
    /// The change is not based on the current version of the group.
    Conflict,
    /// The group was terminated and accepts no more changes.
    Terminated,
}

/// Result of a group operation.
pub type GroupResult<T> = Result<T, GroupError>;

/// The user making a request, as identified by their auth credential
/// presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupUser {
    /// The user's ACI, encrypted with the group's key.
    pub aci: Vec<u8>,
    /// The user's PNI, encrypted with the group's key.
    pub pni: Option<Vec<u8>>,
    /// Serialized public parameters of the group.
    pub public_key: Vec<u8>,
    /// ID of the group, derived from its public parameters.
    pub group_id: [u8; GROUP_ID_SIZE],
}

impl GroupUser {
    /// Returns whether `user_id` is this user's encrypted ACI or PNI in `group`.
    pub fn is(&self, group: &Group, user_id: &[u8]) -> bool {
        let same_group: bool = self.public_key.ct_eq(&group.public_key).into();
        same_group && (self.is_aci(user_id) || self.is_pni(user_id))
    }

    /// Returns whether `user_id` is this user's encrypted ACI.
    pub fn is_aci(&self, user_id: &[u8]) -> bool {
        self.aci.ct_eq(user_id).into()
    }

    /// Returns whether `user_id` is this user's encrypted PNI.
    pub fn is_pni(&self, user_id: &[u8]) -> bool {
        self.pni
            .as_deref()
            .is_some_and(|pni| bool::from(pni.ct_eq(user_id)))
    }
}

/// Returns the role of a member, or `None` if it is unknown.
fn role(value: i32) -> Option<Role> {
    Role::try_from(value)
        .ok()
        .filter(|role| *role != Role::Unknown)
}

/// Returns the access control of `group`, with defaults for missing values.
fn access_control(group: &Group) -> AccessControl {
    group.access_control.unwrap_or_default()
}

/// Parses an access level, or returns `None` if the value is unrecognized.
fn access_required(value: i32) -> Option<AccessRequired> {
    AccessRequired::try_from(value).ok()
}

/// Returns whether any item occurs more than once.
fn has_duplicates<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> bool {
    let mut seen = std::collections::HashSet::new();
    items.into_iter().any(|item| !seen.insert(item))
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
