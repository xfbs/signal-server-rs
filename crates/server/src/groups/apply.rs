//! Applying validated change actions to a group.
//!
//! Each kind of action checks whether the user may perform it, based on the
//! group before the change, and then updates the group after the change. The
//! actions of one change are applied in a fixed order.

use super::access;
use super::{
    AccessRequired, Actions, Group, GroupError, GroupResult, GroupUser, MAX_LABEL_EMOJI_SIZE,
    MAX_LABEL_STRING_SIZE, MAX_TIMER_SIZE, Member, MemberPendingProfileKey, Role, access_required,
    has_duplicates, role,
};
use signal_proto::signal::group_change::actions::{
    AddMemberAction, AddMemberBannedAction, AddMemberPendingAdminApprovalAction,
    AddMemberPendingProfileKeyAction, DeleteMemberAction, DeleteMemberBannedAction,
    DeleteMemberPendingAdminApprovalAction, DeleteMemberPendingProfileKeyAction,
    ModifyMemberLabelAction, ModifyMemberProfileKeyAction, ModifyMemberRoleAction,
    PromoteMemberPendingAdminApprovalAction, PromoteMemberPendingProfileKeyAction,
    TerminateGroupAction,
};
use std::collections::HashSet;

use GroupError::{BadRequest, Forbidden};

/// Applies the actions of one change.
pub struct Applier<'a> {
    /// The user making the change.
    pub user: &'a GroupUser,
    /// The group before the change.
    pub before: &'a Group,
    /// Invite link password the user supplied, if any.
    pub password: Option<&'a [u8]>,
    /// Current time in milliseconds since the Unix epoch.
    pub now_millis: u64,
}

/// Returns the user ID of an invited member.
fn pending_id(pending: &MemberPendingProfileKey) -> &[u8] {
    pending
        .member
        .as_ref()
        .map_or(&[][..], |member| member.user_id.as_slice())
}

fn ids<T>(items: &[T], id: impl Fn(&T) -> &[u8]) -> Vec<&[u8]> {
    items.iter().map(id).collect()
}

impl Applier<'_> {
    fn is_admin(&self) -> bool {
        access::is_admin(self.user, self.before)
    }

    /// Version that the change creates.
    fn next_version(&self) -> u32 {
        self.before.version + 1
    }

    pub fn add_members(&self, group: &mut Group, actions: &[AddMemberAction]) -> GroupResult<()> {
        if actions.is_empty() {
            return Ok(());
        }
        let added: Vec<&Member> = actions.iter().filter_map(|a| a.added.as_ref()).collect();
        let added_ids = ids(&added, |member| &member.user_id);
        if added.len() != actions.len()
            || !access::can_add_members(self.user, self.before, self.password, &added_ids)
        {
            return Err(Forbidden);
        }
        if added
            .iter()
            .any(|member| role(member.role) == Some(Role::Administrator))
            && !self.is_admin()
        {
            return Err(Forbidden);
        }
        if has_duplicates(added_ids.iter().copied()) {
            return Err(BadRequest("duplicate members to add"));
        }
        let existing: HashSet<&[u8]> = ids(&self.before.members, |m| &m.user_id)
            .into_iter()
            .collect();
        if added_ids.iter().any(|id| existing.contains(id)) {
            return Err(BadRequest("adding member already in group"));
        }
        for member in added {
            if member.user_id.is_empty() {
                return Err(BadRequest("adding member without user id"));
            }
            if member.profile_key.is_empty() {
                return Err(BadRequest("adding member without profile key"));
            }
            if role(member.role).is_none() {
                return Err(BadRequest("adding member with unknown role"));
            }
            group.members.push(Member {
                user_id: member.user_id.clone(),
                role: member.role,
                profile_key: member.profile_key.clone(),
                joined_at_version: self.next_version(),
                ..Default::default()
            });
            group
                .members_pending_profile_key
                .retain(|pending| pending_id(pending) != member.user_id);
            group
                .members_pending_admin_approval
                .retain(|pending| pending.user_id != member.user_id);
        }
        Ok(())
    }

    pub fn delete_members(
        &self,
        group: &mut Group,
        actions: &[DeleteMemberAction],
    ) -> GroupResult<()> {
        if actions.is_empty() {
            return Ok(());
        }
        let deleted = ids(actions, |a| &a.deleted_user_id);
        if has_duplicates(deleted.iter().copied()) {
            return Err(BadRequest("duplicate members to delete"));
        }
        if !access::can_remove(self.user, self.before, &deleted) {
            return Err(Forbidden);
        }
        let deleted: HashSet<&[u8]> = deleted.into_iter().collect();
        let current: HashSet<&[u8]> = ids(&group.members, |m| &m.user_id).into_iter().collect();
        if !deleted.is_subset(&current) {
            return Err(BadRequest("deleting user not in group"));
        }
        let deleted: HashSet<Vec<u8>> = deleted.into_iter().map(<[u8]>::to_vec).collect();
        group
            .members
            .retain(|member| !deleted.contains(&member.user_id));
        Ok(())
    }

    pub fn modify_member_roles(
        &self,
        group: &mut Group,
        actions: &[ModifyMemberRoleAction],
    ) -> GroupResult<()> {
        if actions.is_empty() {
            return Ok(());
        }
        if actions.iter().any(|action| action.user_id.is_empty()) {
            return Err(BadRequest("modifying user without user id"));
        }
        if actions.iter().any(|action| role(action.role).is_none()) {
            return Err(BadRequest("modifying user to unknown role"));
        }
        if has_duplicates(actions.iter().map(|a| a.user_id.as_slice())) {
            return Err(BadRequest("duplicate members to modify"));
        }
        if !self.is_admin() {
            return Err(Forbidden);
        }
        for action in actions {
            let member = group
                .members
                .iter_mut()
                .find(|member| member.user_id == action.user_id)
                .ok_or(BadRequest("modifying user not in group"))?;
            member.role = action.role;
        }
        Ok(())
    }

    pub fn modify_member_labels(
        &self,
        group: &mut Group,
        actions: &[ModifyMemberLabelAction],
    ) -> GroupResult<()> {
        let own_role = access::member(self.user, self.before)
            .and_then(|member| role(member.role))
            .ok_or(Forbidden)?;
        for action in actions {
            if action.user_id.is_empty() {
                return Err(BadRequest("modifying user without user id"));
            }
            if action.label_string.is_empty() && !action.label_emoji.is_empty() {
                return Err(BadRequest("label emoji without label string"));
            }
            if action.label_emoji.len() > MAX_LABEL_EMOJI_SIZE {
                return Err(BadRequest("label emoji too long"));
            }
            if action.label_string.len() > MAX_LABEL_STRING_SIZE {
                return Err(BadRequest("label string too long"));
            }
            let is_self = self.user.is_aci(&action.user_id);
            let is_clear = action.label_string.is_empty();
            if !access::can_modify_member_label(self.before, own_role, is_self, is_clear) {
                return Err(Forbidden);
            }
            let member = group
                .members
                .iter_mut()
                .find(|member| member.user_id == action.user_id)
                .ok_or(Forbidden)?;
            member.label_emoji.clone_from(&action.label_emoji);
            member.label_string.clone_from(&action.label_string);
        }
        Ok(())
    }

    pub fn modify_member_profile_keys(
        &self,
        group: &mut Group,
        actions: &[ModifyMemberProfileKeyAction],
    ) -> GroupResult<()> {
        for action in actions {
            let member = group
                .members
                .iter_mut()
                .find(|member| member.user_id == action.user_id)
                .ok_or(Forbidden)?;
            member.presentation.clear();
            member.profile_key.clone_from(&action.profile_key);
        }
        Ok(())
    }

    pub fn add_members_pending_profile_key(
        &self,
        group: &mut Group,
        actions: &[AddMemberPendingProfileKeyAction],
    ) -> GroupResult<()> {
        if actions.is_empty() {
            return Ok(());
        }
        if !access::can_add_pending_profile_key(self.user, self.before) {
            return Err(Forbidden);
        }
        let added: Vec<&Member> = actions
            .iter()
            .map(|action| {
                action
                    .added
                    .as_ref()
                    .and_then(|added| added.member.as_ref())
                    .ok_or(BadRequest("no member"))
            })
            .collect::<GroupResult<_>>()?;
        if added
            .iter()
            .any(|member| role(member.role) == Some(Role::Administrator))
            && !self.is_admin()
        {
            return Err(Forbidden);
        }
        let added_ids = ids(&added, |member| &member.user_id);
        if has_duplicates(added_ids.iter().copied()) {
            return Err(BadRequest("duplicate members to invite"));
        }
        let existing: HashSet<&[u8]> = ids(&self.before.members, |m| &m.user_id)
            .into_iter()
            .chain(ids(&self.before.members_pending_profile_key, pending_id))
            .collect();
        if added_ids.iter().any(|id| existing.contains(id)) {
            return Err(BadRequest("member already present"));
        }
        let added_by = access::member(self.user, self.before).ok_or(Forbidden)?;
        for member in added {
            if member.user_id.is_empty() {
                return Err(BadRequest("no user id"));
            }
            if !member.profile_key.is_empty() {
                return Err(BadRequest("profile key present for invitation"));
            }
            if !member.presentation.is_empty() {
                return Err(BadRequest("presentation present for invitation"));
            }
            if role(member.role).is_none() {
                return Err(BadRequest("inviting member with unknown role"));
            }
            group
                .members_pending_profile_key
                .push(MemberPendingProfileKey {
                    member: Some(Member {
                        user_id: member.user_id.clone(),
                        role: member.role,
                        joined_at_version: self.next_version(),
                        ..Default::default()
                    }),
                    added_by_user_id: added_by.user_id.clone(),
                    timestamp: self.now_millis,
                });
        }
        Ok(())
    }

    pub fn delete_members_pending_profile_key(
        &self,
        group: &mut Group,
        actions: &[DeleteMemberPendingProfileKeyAction],
    ) -> GroupResult<()> {
        if actions.is_empty() {
            return Ok(());
        }
        let deleted = ids(actions, |a| &a.deleted_user_id);
        if has_duplicates(deleted.iter().copied()) {
            return Err(BadRequest("duplicate invitations to delete"));
        }
        if !access::can_remove(self.user, self.before, &deleted) {
            return Err(Forbidden);
        }
        let deleted: HashSet<Vec<u8>> = deleted.into_iter().map(<[u8]>::to_vec).collect();
        let current: HashSet<Vec<u8>> = group
            .members_pending_profile_key
            .iter()
            .map(|pending| pending_id(pending).to_vec())
            .collect();
        if !deleted.is_subset(&current) {
            return Err(BadRequest("deleting invitation not in group"));
        }
        group
            .members_pending_profile_key
            .retain(|pending| !deleted.contains(pending_id(pending)));
        Ok(())
    }

    pub fn promote_members_pending_profile_key(
        &self,
        group: &mut Group,
        actions: &[PromoteMemberPendingProfileKeyAction],
    ) -> GroupResult<()> {
        for action in actions {
            let index = group
                .members_pending_profile_key
                .iter()
                .position(|pending| pending_id(pending) == action.user_id)
                .ok_or(Forbidden)?;
            let pending = group.members_pending_profile_key.remove(index);
            group.members.push(Member {
                presentation: Vec::new(),
                profile_key: action.profile_key.clone(),
                joined_at_version: self.next_version(),
                ..pending.member.unwrap_or_default()
            });
        }
        Ok(())
    }

    /// Accepts invitations sent to a PNI, which turns the invited PNI into a
    /// member with the user's ACI.
    ///
    /// If the ACI was banned, the ban is lifted, and an action that records
    /// this is added to `actions`.
    pub fn promote_members_pending_pni_aci_profile_key(
        &self,
        group: &mut Group,
        actions: &mut Actions,
    ) -> GroupResult<()> {
        let promotions = &actions.promote_members_pending_pni_aci_profile_key;
        let pnis = ids(promotions, |action| &action.pni);
        let pending: HashSet<&[u8]> = ids(&group.members_pending_profile_key, pending_id)
            .into_iter()
            .collect();
        if has_duplicates(pnis.iter().copied()) || pnis.iter().any(|pni| !pending.contains(pni)) {
            return Err(Forbidden);
        }
        let mut unbanned = Vec::new();
        for action in promotions {
            let index = group
                .members_pending_profile_key
                .iter()
                .position(|pending| pending_id(pending) == action.pni)
                .ok_or(Forbidden)?;
            let pending = group.members_pending_profile_key.remove(index);
            group.members.push(Member {
                presentation: Vec::new(),
                user_id: action.user_id.clone(),
                profile_key: action.profile_key.clone(),
                joined_at_version: self.next_version(),
                ..pending.member.unwrap_or_default()
            });
            // An invitation to the ACI is fulfilled too.
            group
                .members_pending_profile_key
                .retain(|pending| pending_id(pending) != action.user_id);
            let banned = group.members_banned.len();
            group
                .members_banned
                .retain(|banned| banned.user_id != action.user_id);
            if group.members_banned.len() != banned {
                unbanned.push(DeleteMemberBannedAction {
                    deleted_user_id: action.user_id.clone(),
                });
            }
        }
        actions.delete_members_banned.extend(unbanned);
        Ok(())
    }

    fn check_modify_attributes(&self) -> GroupResult<()> {
        if access::can_modify_attributes(self.user, self.before) {
            Ok(())
        } else {
            Err(Forbidden)
        }
    }

    fn check_admin(&self) -> GroupResult<()> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(Forbidden)
        }
    }

    pub fn modify_title(&self, group: &mut Group, title: &[u8]) -> GroupResult<()> {
        if title.is_empty() {
            return Err(BadRequest("empty title"));
        }
        self.check_modify_attributes()?;
        group.title = title.to_vec();
        Ok(())
    }

    pub fn modify_description(&self, group: &mut Group, description: &[u8]) -> GroupResult<()> {
        self.check_modify_attributes()?;
        group.description = description.to_vec();
        Ok(())
    }

    pub fn modify_avatar(&self, group: &mut Group, avatar: &str) -> GroupResult<()> {
        self.check_modify_attributes()?;
        if !super::is_valid_avatar_url(avatar, &self.user.group_id) {
            return Err(BadRequest("invalid avatar url"));
        }
        group.avatar_url = avatar.to_owned();
        Ok(())
    }

    pub fn modify_disappearing_message_timer(
        &self,
        group: &mut Group,
        timer: &[u8],
    ) -> GroupResult<()> {
        if timer.len() > MAX_TIMER_SIZE {
            return Err(BadRequest("disappearing message timer too long"));
        }
        self.check_modify_attributes()?;
        group.disappearing_messages_timer = timer.to_vec();
        Ok(())
    }

    /// Sets one of the access levels, if `value` is one of `allowed`.
    fn modify_access(
        &self,
        group: &mut Group,
        value: i32,
        allowed: &[AccessRequired],
        set: impl FnOnce(&mut super::AccessControl, i32),
    ) -> GroupResult<()> {
        if !access_required(value).is_some_and(|level| allowed.contains(&level)) {
            return Err(BadRequest("invalid access level"));
        }
        self.check_admin()?;
        let mut access = super::access_control(group);
        set(&mut access, value);
        group.access_control = Some(access);
        Ok(())
    }

    pub fn modify_attributes_access(&self, group: &mut Group, value: i32) -> GroupResult<()> {
        use AccessRequired::{Administrator, Member};
        self.modify_access(group, value, &[Administrator, Member], |a, v| {
            a.attributes = v;
        })
    }

    pub fn modify_members_access(&self, group: &mut Group, value: i32) -> GroupResult<()> {
        use AccessRequired::{Administrator, Member};
        self.modify_access(group, value, &[Administrator, Member], |a, v| a.members = v)
    }

    pub fn modify_add_from_invite_link_access(
        &self,
        group: &mut Group,
        value: i32,
    ) -> GroupResult<()> {
        use AccessRequired::{Administrator, Any, Unsatisfiable};
        self.check_admin()?;
        self.modify_access(
            group,
            value,
            &[Any, Administrator, Unsatisfiable],
            |a, v| {
                a.add_from_invite_link = v;
            },
        )
    }

    pub fn modify_member_label_access(&self, group: &mut Group, value: i32) -> GroupResult<()> {
        use AccessRequired::{Administrator, Member};
        self.check_admin()?;
        self.modify_access(group, value, &[Administrator, Member], |a, v| {
            a.member_label = v;
        })
    }

    pub fn add_members_pending_admin_approval(
        &self,
        group: &mut Group,
        actions: &[AddMemberPendingAdminApprovalAction],
    ) -> GroupResult<()> {
        if !access::can_request_to_join(self.before, self.password) {
            return Err(Forbidden);
        }
        let added: Vec<_> = actions.iter().filter_map(|a| a.added.as_ref()).collect();
        let added_ids = ids(&added, |pending| &pending.user_id);
        let in_list = |list: Vec<&[u8]>| {
            let list: HashSet<&[u8]> = list.into_iter().collect();
            added_ids.iter().any(|id| list.contains(id))
        };
        if in_list(ids(&group.members, |m| &m.user_id)) {
            return Err(BadRequest("already in group"));
        }
        if in_list(ids(&group.members_pending_profile_key, pending_id)) {
            return Err(BadRequest("already invited"));
        }
        if in_list(ids(&group.members_pending_admin_approval, |m| &m.user_id)) {
            return Err(BadRequest("already asked to join"));
        }
        if has_duplicates(added_ids.iter().copied()) {
            return Err(BadRequest("duplicate user ids"));
        }
        if !matches!(added_ids.as_slice(), [only] if self.user.is(self.before, only))
            || added.len() != actions.len()
        {
            return Err(BadRequest("request contains other users"));
        }
        group
            .members_pending_admin_approval
            .extend(added.into_iter().cloned());
        Ok(())
    }

    pub fn delete_members_pending_admin_approval(
        &self,
        group: &mut Group,
        actions: &[DeleteMemberPendingAdminApprovalAction],
    ) -> GroupResult<()> {
        let deleted = ids(actions, |a| &a.deleted_user_id);
        if !access::can_remove(self.user, self.before, &deleted) {
            return Err(Forbidden);
        }
        if has_duplicates(deleted.iter().copied()) {
            return Err(BadRequest("duplicate user ids"));
        }
        let deleted: HashSet<Vec<u8>> = deleted.into_iter().map(<[u8]>::to_vec).collect();
        let current: HashSet<Vec<u8>> = group
            .members_pending_admin_approval
            .iter()
            .map(|pending| pending.user_id.clone())
            .collect();
        if !deleted.is_subset(&current) {
            return Err(BadRequest("user not pending approval"));
        }
        group
            .members_pending_admin_approval
            .retain(|pending| !deleted.contains(&pending.user_id));
        Ok(())
    }

    pub fn promote_members_pending_admin_approval(
        &self,
        group: &mut Group,
        actions: &[PromoteMemberPendingAdminApprovalAction],
    ) -> GroupResult<()> {
        self.check_admin()?;
        if has_duplicates(actions.iter().map(|a| a.user_id.as_slice())) {
            return Err(BadRequest("duplicate user ids"));
        }
        if actions
            .iter()
            .any(|action| group.members.iter().any(|m| m.user_id == action.user_id))
        {
            return Err(BadRequest("already a member"));
        }
        for action in actions {
            let index = group
                .members_pending_admin_approval
                .iter()
                .position(|pending| pending.user_id == action.user_id)
                .ok_or(BadRequest("user not pending approval"))?;
            let pending = group.members_pending_admin_approval.remove(index);
            group.members.push(Member {
                user_id: action.user_id.clone(),
                role: action.role,
                profile_key: pending.profile_key,
                joined_at_version: self.next_version(),
                ..Default::default()
            });
        }
        Ok(())
    }

    pub fn modify_invite_link_password(
        &self,
        group: &mut Group,
        password: &[u8],
    ) -> GroupResult<()> {
        self.check_admin()?;
        group.invite_link_password = password.to_vec();
        Ok(())
    }

    pub fn modify_announcements_only(
        &self,
        group: &mut Group,
        announcements_only: bool,
    ) -> GroupResult<()> {
        self.check_admin()?;
        group.announcements_only = announcements_only;
        Ok(())
    }

    /// Lifts bans. Returns whether there were any.
    pub fn delete_members_banned(
        &self,
        group: &mut Group,
        actions: &[DeleteMemberBannedAction],
    ) -> GroupResult<bool> {
        if actions.is_empty() {
            return Ok(false);
        }
        if !access::can_unban(self.user, self.before) {
            return Err(Forbidden);
        }
        let deleted = ids(actions, |a| &a.deleted_user_id);
        if has_duplicates(deleted.iter().copied()) {
            return Err(BadRequest("duplicate user ids"));
        }
        let deleted: HashSet<Vec<u8>> = deleted.into_iter().map(<[u8]>::to_vec).collect();
        let current: HashSet<Vec<u8>> = group
            .members_banned
            .iter()
            .map(|banned| banned.user_id.clone())
            .collect();
        if !deleted.is_subset(&current) {
            return Err(BadRequest("user not banned"));
        }
        group
            .members_banned
            .retain(|banned| !deleted.contains(&banned.user_id));
        Ok(true)
    }

    /// Bans users. Returns whether there were any.
    pub fn add_members_banned(
        &self,
        group: &mut Group,
        actions: &[AddMemberBannedAction],
    ) -> GroupResult<bool> {
        if actions.is_empty() {
            return Ok(false);
        }
        self.check_admin()?;
        let added: Vec<_> = actions.iter().filter_map(|a| a.added.as_ref()).collect();
        let added_ids = ids(&added, |banned| &banned.user_id);
        if has_duplicates(added_ids.iter().copied()) {
            return Err(BadRequest("duplicate user ids"));
        }
        if added_ids
            .iter()
            .any(|id| group.members_banned.iter().any(|b| b.user_id == *id))
        {
            return Err(BadRequest("user already banned"));
        }
        group.members_banned.extend(added.into_iter().cloned());
        Ok(true)
    }

    pub fn terminate(&self, group: &mut Group, action: &TerminateGroupAction) -> GroupResult<()> {
        self.check_admin()?;
        group.terminated = true;
        if action.clear_membership {
            group.members.clear();
            group.members_pending_profile_key.clear();
            group.members_pending_admin_approval.clear();
        }
        Ok(())
    }
}

/// Makes sure that a group with members has an administrator.
///
/// If the change removed the last administrator, every member who was in the
/// group before the change and whose role the change did not set becomes an
/// administrator. If there are no such members, all members do. The promotions
/// are added to `actions`.
pub fn ensure_admins(group: &mut Group, actions: &mut Actions) {
    let is_admin = |member: &Member| role(member.role) == Some(Role::Administrator);
    if group.members.is_empty() || group.members.iter().any(is_admin) {
        return;
    }
    let promote = |member: &mut Member, actions: &mut Actions| {
        member.role = Role::Administrator as i32;
        actions.modify_member_roles.push(ModifyMemberRoleAction {
            user_id: member.user_id.clone(),
            role: Role::Administrator as i32,
        });
    };
    for member in &mut group.members {
        let joined_now = member.joined_at_version == actions.version;
        let role_set = actions
            .modify_member_roles
            .iter()
            .any(|action| action.user_id == member.user_id);
        if !joined_now && !role_set {
            promote(member, actions);
        }
    }
    if !group.members.iter().any(is_admin) {
        for member in &mut group.members {
            promote(member, actions);
        }
    }
}
