//! Creating groups and turning submitted changes into new group versions.

use super::access;
use super::apply::{Applier, ensure_admins};
use super::validate::{self, Request};
use super::{
    AccessRequired, Actions, Credentials, Group, GroupError, GroupResult, GroupUser,
    MAX_TIMER_SIZE, Role, access_control, access_required, has_duplicates, role,
};

use GroupError::{BadRequest, Forbidden};

/// Change epochs, which tell clients which kinds of actions a change contains.
/// Clients that do not understand an epoch fetch the full group state instead
/// of applying the change.
mod epoch {
    pub const INVITE_LINKS: u32 = 1;
    pub const DESCRIPTION: u32 = 2;
    pub const ANNOUNCEMENTS_ONLY: u32 = 3;
    pub const BANNED_USERS: u32 = 4;
    pub const JOIN_BY_PNI: u32 = 5;
    pub const MEMBER_LABEL: u32 = 6;
    pub const GROUP_TERMINATION: u32 = 7;
}

/// Validates a new group submitted by `user`.
///
/// Returns the group to store, with members replaced by what their
/// presentations prove, and the actions of the initial change, which records
/// the creator.
pub fn create<C: Credentials>(
    user: &GroupUser,
    credentials: &C,
    now_millis: u64,
    group: Group,
) -> GroupResult<(Group, Actions)> {
    if group.version != 0 {
        return Err(BadRequest("version must be 0"));
    }
    if group.public_key.is_empty() {
        return Err(BadRequest("missing public key"));
    }
    if group.title.is_empty() {
        return Err(BadRequest("missing title"));
    }
    if group.disappearing_messages_timer.len() > MAX_TIMER_SIZE {
        return Err(BadRequest("disappearing message timer too long"));
    }
    let access = access_control(&group);
    let known =
        |value| access_required(value).is_some_and(|level| level != AccessRequired::Unknown);
    if !known(access.attributes) || !known(access.members) {
        return Err(BadRequest("missing access control"));
    }
    if user.public_key != group.public_key {
        return Err(Forbidden);
    }
    if !validate::is_valid_avatar_url(&group.avatar_url, &user.group_id) {
        return Err(BadRequest("invalid avatar url"));
    }

    let request = Request {
        user,
        credentials,
        now_millis,
        password: None,
    };
    let members = group
        .members
        .iter()
        .map(|member| request.member(&group, member))
        .collect::<GroupResult<Vec<_>>>()?;
    let mut group = Group { members, ..group };
    let source = access::member(user, &group)
        .filter(|member| role(member.role) == Some(Role::Administrator))
        .ok_or(BadRequest("creator must be an administrator"))?
        .clone();
    group.members_pending_profile_key = group
        .members_pending_profile_key
        .iter()
        .map(|pending| request.member_pending_profile_key(&source, &group, pending))
        .collect::<GroupResult<Vec<_>>>()?;

    let ids = group
        .members
        .iter()
        .map(|member| member.user_id.as_slice())
        .chain(
            group
                .members_pending_profile_key
                .iter()
                .filter_map(|pending| pending.member.as_ref())
                .map(|member| member.user_id.as_slice()),
        );
    if has_duplicates(ids) {
        return Err(BadRequest("duplicate members"));
    }
    if !group.members_pending_admin_approval.is_empty() {
        return Err(BadRequest(
            "cannot create a group with members pending approval",
        ));
    }
    if !group.members_banned.is_empty() {
        return Err(BadRequest("cannot create a group with banned members"));
    }
    validate::final_state(&group)?;
    let actions = Actions {
        version: 0,
        source_user_id: source.user_id,
        ..Default::default()
    };
    Ok((group, actions))
}

/// A validated change, ready to be signed and stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Modification {
    /// The actions as the server accepted them.
    pub actions: Actions,
    /// Change epoch, the newest kind of action the change contains.
    pub epoch: u32,
    /// The group after the change.
    pub group: Group,
}

/// Applies the change `submitted` by `user` to `group`.
///
/// The change must be based on the current version of the group. `password` is
/// the invite link password the user supplied, if any.
pub fn modify<C: Credentials>(
    user: &GroupUser,
    credentials: &C,
    now_millis: u64,
    password: Option<&[u8]>,
    group: &Group,
    submitted: &Actions,
) -> GroupResult<Modification> {
    if submitted.version != group.version.wrapping_add(1) {
        return Err(GroupError::Conflict);
    }
    if !submitted.group_id.is_empty() {
        return Err(BadRequest("actions must not set the group id"));
    }
    if group.terminated {
        return Err(GroupError::Terminated);
    }
    validate::terminate_group(submitted)?;
    let pni_source = validate::pni_change_source(user, group, submitted)?;

    let request = Request {
        user,
        credentials,
        now_millis,
        password,
    };
    let unbanned: Vec<&[u8]> = submitted
        .delete_members_banned
        .iter()
        .map(|action| action.deleted_user_id.as_slice())
        .collect();
    let mut actions = Actions {
        group_id: user.group_id.to_vec(),
        add_members: request.add_members(group, &submitted.add_members)?,
        add_members_pending_profile_key: request
            .add_members_pending_profile_key(group, &submitted.add_members_pending_profile_key)?,
        add_members_pending_admin_approval: request.add_members_pending_admin_approval(
            group,
            &submitted.add_members_pending_admin_approval,
        )?,
        add_members_banned: request.add_members_banned(
            group,
            &submitted.add_members_banned,
            &unbanned,
        )?,
        modify_member_profile_keys: request
            .modify_member_profile_keys(group, &submitted.modify_member_profile_keys)?,
        promote_members_pending_profile_key: request.promote_members_pending_profile_key(
            group,
            &submitted.promote_members_pending_profile_key,
        )?,
        promote_members_pending_pni_aci_profile_key: request
            .promote_members_pending_pni_aci_profile_key(
                group,
                &submitted.promote_members_pending_pni_aci_profile_key,
            )?,
        ..submitted.clone()
    };

    let applier = Applier {
        user,
        before: group,
        password,
        now_millis,
    };
    let mut modified = group.clone();
    let mut epoch = 0;
    let mut raise = |level: u32| epoch = epoch.max(level);

    if applier.delete_members_banned(&mut modified, &actions.delete_members_banned)? {
        raise(epoch::BANNED_USERS);
    }
    if applier.add_members_banned(&mut modified, &actions.add_members_banned)? {
        raise(epoch::BANNED_USERS);
    }
    applier.add_members(&mut modified, &actions.add_members)?;
    applier.delete_members(&mut modified, &actions.delete_members)?;
    applier.modify_member_roles(&mut modified, &actions.modify_member_roles)?;
    if !actions.modify_member_labels.is_empty() {
        applier.modify_member_labels(&mut modified, &actions.modify_member_labels)?;
        raise(epoch::MEMBER_LABEL);
    }
    applier.modify_member_profile_keys(&mut modified, &actions.modify_member_profile_keys)?;
    applier
        .add_members_pending_profile_key(&mut modified, &actions.add_members_pending_profile_key)?;
    applier.delete_members_pending_profile_key(
        &mut modified,
        &actions.delete_members_pending_profile_key,
    )?;
    applier.promote_members_pending_profile_key(
        &mut modified,
        &actions.promote_members_pending_profile_key,
    )?;
    if let Some(action) = &actions.modify_title {
        applier.modify_title(&mut modified, &action.title)?;
    }
    if let Some(action) = &actions.modify_avatar {
        applier.modify_avatar(&mut modified, &action.avatar)?;
    }
    if let Some(action) = &actions.modify_disappearing_message_timer {
        applier.modify_disappearing_message_timer(&mut modified, &action.timer)?;
    }
    if let Some(action) = &actions.modify_attributes_access {
        applier.modify_attributes_access(&mut modified, action.attributes_access)?;
    }
    if let Some(action) = &actions.modify_member_access {
        applier.modify_members_access(&mut modified, action.members_access)?;
    }
    if let Some(action) = &actions.modify_add_from_invite_link_access {
        applier.modify_add_from_invite_link_access(
            &mut modified,
            action.add_from_invite_link_access,
        )?;
        raise(epoch::INVITE_LINKS);
    }
    if let Some(action) = &actions.modify_member_label_access {
        applier.modify_member_label_access(&mut modified, action.member_label_access)?;
        raise(epoch::MEMBER_LABEL);
    }
    if !actions.add_members_pending_admin_approval.is_empty() {
        applier.add_members_pending_admin_approval(
            &mut modified,
            &actions.add_members_pending_admin_approval,
        )?;
        raise(epoch::INVITE_LINKS);
    }
    if !actions.delete_members_pending_admin_approval.is_empty() {
        applier.delete_members_pending_admin_approval(
            &mut modified,
            &actions.delete_members_pending_admin_approval,
        )?;
        raise(epoch::INVITE_LINKS);
    }
    if !actions.promote_members_pending_admin_approval.is_empty() {
        applier.promote_members_pending_admin_approval(
            &mut modified,
            &actions.promote_members_pending_admin_approval,
        )?;
        raise(epoch::INVITE_LINKS);
    }
    if let Some(action) = &actions.modify_invite_link_password {
        applier.modify_invite_link_password(&mut modified, &action.invite_link_password)?;
        raise(epoch::INVITE_LINKS);
    }
    if let Some(action) = &actions.modify_description {
        applier.modify_description(&mut modified, &action.description)?;
        raise(epoch::DESCRIPTION);
    }
    if let Some(action) = &actions.modify_announcements_only {
        applier.modify_announcements_only(&mut modified, action.announcements_only)?;
        raise(epoch::ANNOUNCEMENTS_ONLY);
    }
    if let Some(action) = actions.terminate_group {
        applier.terminate(&mut modified, &action)?;
        raise(epoch::GROUP_TERMINATION);
        // The log records the termination, but not the cleared membership.
        actions.terminate_group = Some(Default::default());
    }
    if !actions
        .promote_members_pending_pni_aci_profile_key
        .is_empty()
    {
        applier.promote_members_pending_pni_aci_profile_key(&mut modified, &mut actions)?;
        raise(epoch::JOIN_BY_PNI);
    }
    ensure_admins(&mut modified, &mut actions);

    let source = match pni_source {
        Some(pni) => pni,
        None => access::change_source(user, group, &modified).ok_or(Forbidden)?,
    };
    actions.source_user_id = source;
    modified.version = actions.version;
    validate::final_state(&modified)?;
    Ok(Modification {
        actions,
        epoch,
        group: modified,
    })
}
