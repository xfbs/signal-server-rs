//! Who may do what in a group.
//!
//! The answers depend on the user's place in the group before the change, and
//! on the group's access control settings.

use super::{AccessRequired, Group, GroupUser, Member, Role, access_control, role};
use subtle::ConstantTimeEq;

/// Returns the user's entry among the full members of `group`.
pub fn member<'a>(user: &GroupUser, group: &'a Group) -> Option<&'a Member> {
    group
        .members
        .iter()
        .find(|member| user.is(group, &member.user_id))
}

/// Returns whether the user is a full member of `group`.
pub fn is_member(user: &GroupUser, group: &Group) -> bool {
    member(user, group).is_some()
}

/// Returns whether the user is invited to `group` and has yet to accept.
pub fn is_pending_profile_key(user: &GroupUser, group: &Group) -> bool {
    group.members_pending_profile_key.iter().any(|pending| {
        pending
            .member
            .as_ref()
            .is_some_and(|member| user.is(group, &member.user_id))
    })
}

/// Returns whether the user asked to join `group` and awaits approval.
pub fn is_pending_admin_approval(user: &GroupUser, group: &Group) -> bool {
    group
        .members_pending_admin_approval
        .iter()
        .any(|pending| user.is(group, &pending.user_id))
}

/// Returns whether the user is banned from `group`.
pub fn is_banned(user: &GroupUser, group: &Group) -> bool {
    group
        .members_banned
        .iter()
        .any(|banned| user.is(group, &banned.user_id))
}

/// Returns whether the user is an administrator of `group`.
pub fn is_admin(user: &GroupUser, group: &Group) -> bool {
    member(user, group).is_some_and(|member| role(member.role) == Some(Role::Administrator))
}

/// Returns whether `required` is satisfied by a member with `role`.
/// Administrators satisfy every level.
fn satisfied_by(required: AccessRequired, role: Option<Role>) -> bool {
    role == Some(Role::Administrator)
        || (role.is_some() && matches!(required, AccessRequired::Any | AccessRequired::Member))
}

/// Returns the access level stored in `value`, treating unrecognized values as
/// unsatisfiable.
fn level(value: i32) -> AccessRequired {
    super::access_required(value).unwrap_or(AccessRequired::Unsatisfiable)
}

/// Returns whether `password` is the invite link password of `group`.
pub fn is_invite_link_password(group: &Group, password: Option<&[u8]>) -> bool {
    match password {
        Some(password) if !group.invite_link_password.is_empty() => {
            group.invite_link_password.ct_eq(password).into()
        }
        _ => false,
    }
}

/// Returns whether the user may change the title, description, avatar and
/// disappearing message timer.
pub fn can_modify_attributes(user: &GroupUser, group: &Group) -> bool {
    let role = member(user, group).and_then(|member| super::role(member.role));
    satisfied_by(level(access_control(group).attributes), role)
}

/// Returns whether the user may invite members whose profile key the group
/// does not know yet.
pub fn can_add_pending_profile_key(user: &GroupUser, group: &Group) -> bool {
    let role = member(user, group).and_then(|member| super::role(member.role));
    satisfied_by(level(access_control(group).members), role)
}

/// Returns whether the user may add the members in `added`.
///
/// Members may add others if the access control allows it. Anyone else may only
/// add themselves, if the group lets anyone join or they have the invite link
/// and the link does not require approval.
pub fn can_add_members(
    user: &GroupUser,
    group: &Group,
    password: Option<&[u8]>,
    added: &[&[u8]],
) -> bool {
    if is_member(user, group) {
        return can_add_pending_profile_key(user, group);
    }
    let access = access_control(group);
    let by_link = level(access.add_from_invite_link) == AccessRequired::Any
        && is_invite_link_password(group, password);
    (level(access.members) == AccessRequired::Any || by_link)
        && matches!(added, [only] if user.is(group, only))
}

/// Returns whether the user may remove `deleted` from the group or from one of
/// its pending lists. Administrators may remove anyone, and others only
/// themselves.
pub fn can_remove(user: &GroupUser, group: &Group, deleted: &[&[u8]]) -> bool {
    is_admin(user, group) || matches!(deleted, [only] if user.is(group, only))
}

/// Returns whether the user may ask to join with the invite link.
pub fn can_request_to_join(group: &Group, password: Option<&[u8]>) -> bool {
    level(access_control(group).add_from_invite_link) == AccessRequired::Administrator
        && is_invite_link_password(group, password)
}

/// Returns whether a member with `role` may set a label on a member.
///
/// Members may set their own label if the access control allows it, and clear
/// it in any case. Only administrators may touch the labels of others, and only
/// to clear them.
pub fn can_modify_member_label(group: &Group, role: Role, is_self: bool, is_clear: bool) -> bool {
    if !is_self {
        return role == Role::Administrator && is_clear;
    }
    role == Role::Administrator
        || is_clear
        || level(access_control(group).member_label) != AccessRequired::Administrator
}

/// Returns whether the user may lift bans.
pub fn can_unban(user: &GroupUser, group: &Group) -> bool {
    can_add_pending_profile_key(user, group)
}

/// Returns whether the user may start a group call.
pub fn can_start_call(user: &GroupUser, group: &Group) -> bool {
    !group.announcements_only || is_admin(user, group)
}

/// Picks the encrypted user ID to record as the source of a change.
///
/// This is the user's entry in the group before the change, or if they were not
/// part of it, their entry afterwards, such as when joining by invite link.
pub fn change_source(user: &GroupUser, before: &Group, after: &Group) -> Option<Vec<u8>> {
    let before_ids = member(user, before)
        .map(|member| &member.user_id)
        .or_else(|| {
            before
                .members_pending_profile_key
                .iter()
                .filter_map(|pending| pending.member.as_ref())
                .map(|member| &member.user_id)
                .find(|id| user.is(before, id) && user.is_aci(id))
        })
        .or_else(|| {
            before
                .members_pending_admin_approval
                .iter()
                .map(|pending| &pending.user_id)
                .find(|id| user.is(before, id))
        });
    let after_ids = || {
        member(user, after)
            .map(|member| &member.user_id)
            .or_else(|| {
                after
                    .members_pending_admin_approval
                    .iter()
                    .map(|pending| &pending.user_id)
                    .find(|id| user.is(after, id))
            })
    };
    before_ids.or_else(after_ids).cloned()
}
