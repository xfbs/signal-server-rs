//! Checks on submitted members and on the state of a group after a change.
//!
//! Submitted members carry a presentation instead of their encrypted user ID and
//! profile key. Validation checks the presentation and replaces it with the
//! values it proves, so that only proven values end up in the group.

use super::access::{self, is_invite_link_password};
use super::{
    AccessRequired, Actions, Credentials, GROUP_ID_SIZE, Group, GroupError, GroupResult, GroupUser,
    INVITE_LINK_PASSWORD_SIZE, MAX_DESCRIPTION_SIZE, MAX_GROUP_SIZE, MAX_TIMER_SIZE,
    MAX_TITLE_SIZE, Member, MemberBanned, MemberPendingAdminApproval, MemberPendingProfileKey,
    Presented, access_control, access_required, has_duplicates, role,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use signal_proto::signal::group_change::actions::{
    AddMemberAction, AddMemberBannedAction, AddMemberPendingAdminApprovalAction,
    AddMemberPendingProfileKeyAction, ModifyMemberProfileKeyAction,
    PromoteMemberPendingPniAciProfileKeyAction, PromoteMemberPendingProfileKeyAction,
};
use std::collections::HashSet;

use GroupError::{BadRequest, Forbidden};

/// Inputs shared by the checks of one request.
pub struct Request<'a, C> {
    /// The user making the request.
    pub user: &'a GroupUser,
    /// Checks presentations.
    pub credentials: &'a C,
    /// Current time in milliseconds since the Unix epoch.
    pub now_millis: u64,
    /// Invite link password the user supplied, if any.
    pub password: Option<&'a [u8]>,
}

impl<C: Credentials> Request<'_, C> {
    fn verify(&self, group: &Group, presentation: &[u8]) -> GroupResult<Presented> {
        self.credentials
            .profile_key(&group.public_key, presentation)
            .ok_or(BadRequest("invalid presentation"))
    }

    /// Checks a presentation with which the user updates their own entry.
    fn verify_own(&self, group: &Group, presentation: &[u8]) -> GroupResult<Presented> {
        if presentation.is_empty() {
            return Err(BadRequest("empty profile key presentation"));
        }
        let presented = self.verify(group, presentation)?;
        if !self.user.is(group, &presented.user_id) {
            return Err(Forbidden);
        }
        Ok(presented)
    }

    /// Checks a full member, replacing its presentation with the proven user
    /// ID and profile key.
    pub fn member(&self, group: &Group, member: &Member) -> GroupResult<Member> {
        if role(member.role).is_none() {
            return Err(BadRequest("unknown member role"));
        }
        if member.presentation.is_empty() {
            return Err(BadRequest("missing presentation"));
        }
        let presented = self.verify(group, &member.presentation)?;
        Ok(Member {
            presentation: Vec::new(),
            profile_key: presented.profile_key,
            user_id: presented.user_id,
            joined_at_version: group.version,
            ..member.clone()
        })
    }

    /// Checks an invited member, which names a user ID but has no profile key.
    pub fn member_pending_profile_key(
        &self,
        added_by: &Member,
        group: &Group,
        pending: &MemberPendingProfileKey,
    ) -> GroupResult<MemberPendingProfileKey> {
        let member = pending
            .member
            .as_ref()
            .ok_or(BadRequest("missing member"))?;
        if member.user_id.is_empty() {
            return Err(BadRequest("missing member user id"));
        }
        if role(member.role).is_none() {
            return Err(BadRequest("unknown member role"));
        }
        if !member.presentation.is_empty() {
            return Err(BadRequest("presentation for a pending member"));
        }
        if !member.profile_key.is_empty() {
            return Err(BadRequest("profile key for a pending member"));
        }
        Ok(MemberPendingProfileKey {
            member: Some(Member {
                joined_at_version: group.version,
                ..member.clone()
            }),
            added_by_user_id: added_by.user_id.clone(),
            timestamp: self.now_millis,
        })
    }

    /// Checks the additions of full members.
    ///
    /// An addition by someone who is not yet a member, of themselves, with the
    /// invite link, is marked as joining from the invite link.
    pub fn add_members(
        &self,
        group: &Group,
        actions: &[AddMemberAction],
    ) -> GroupResult<Vec<AddMemberAction>> {
        let access = access_control(group);
        actions
            .iter()
            .map(|action| {
                let added = action
                    .added
                    .as_ref()
                    .filter(|added| !added.presentation.is_empty())
                    .ok_or(BadRequest("bad member construction"))?;
                if action.join_from_invite_link {
                    return Err(BadRequest("invalid field set on action"));
                }
                let added = self.member(group, added)?;
                let join_from_invite_link = !access::is_member(self.user, group)
                    && self.user.is(group, &added.user_id)
                    && access_required(access.members) != Some(AccessRequired::Any)
                    && access_required(access.add_from_invite_link) == Some(AccessRequired::Any)
                    && is_invite_link_password(group, self.password);
                Ok(AddMemberAction {
                    added: Some(added),
                    join_from_invite_link,
                })
            })
            .collect()
    }

    /// Checks the invitations of members.
    pub fn add_members_pending_profile_key(
        &self,
        group: &Group,
        actions: &[AddMemberPendingProfileKeyAction],
    ) -> GroupResult<Vec<AddMemberPendingProfileKeyAction>> {
        if actions.is_empty() {
            return Ok(Vec::new());
        }
        let added_by = access::member(self.user, group).ok_or(Forbidden)?;
        actions
            .iter()
            .map(|action| {
                let added = action
                    .added
                    .as_ref()
                    .filter(|added| added.member.is_some())
                    .ok_or(BadRequest("bad member construction"))?;
                Ok(AddMemberPendingProfileKeyAction {
                    added: Some(self.member_pending_profile_key(added_by, group, added)?),
                })
            })
            .collect()
    }

    /// Checks requests to join with the invite link.
    pub fn add_members_pending_admin_approval(
        &self,
        group: &Group,
        actions: &[AddMemberPendingAdminApprovalAction],
    ) -> GroupResult<Vec<AddMemberPendingAdminApprovalAction>> {
        if actions.is_empty() {
            return Ok(Vec::new());
        }
        if !is_invite_link_password(group, self.password) {
            return Err(Forbidden);
        }
        actions
            .iter()
            .map(|action| {
                let added = action
                    .added
                    .as_ref()
                    .ok_or(BadRequest("missing added member"))?;
                Ok(AddMemberPendingAdminApprovalAction {
                    added: Some(self.member_pending_admin_approval(group, added)?),
                })
            })
            .collect()
    }

    fn member_pending_admin_approval(
        &self,
        group: &Group,
        pending: &MemberPendingAdminApproval,
    ) -> GroupResult<MemberPendingAdminApproval> {
        if !pending.user_id.is_empty() {
            return Err(BadRequest("user id set in request"));
        }
        if !pending.profile_key.is_empty() {
            return Err(BadRequest("profile key set in request"));
        }
        if pending.presentation.is_empty() {
            return Err(BadRequest("missing presentation"));
        }
        if pending.timestamp != 0 {
            return Err(BadRequest("timestamp set in request"));
        }
        let presented = self.verify(group, &pending.presentation)?;
        if !self.user.is(group, &presented.user_id) {
            return Err(BadRequest("cannot add others with an invite link"));
        }
        Ok(MemberPendingAdminApproval {
            user_id: presented.user_id,
            profile_key: presented.profile_key,
            presentation: Vec::new(),
            timestamp: self.now_millis,
        })
    }

    /// Checks bans. A change may not ban and unban the same user.
    pub fn add_members_banned(
        &self,
        group: &Group,
        actions: &[AddMemberBannedAction],
        unbanned: &[&[u8]],
    ) -> GroupResult<Vec<AddMemberBannedAction>> {
        if actions.is_empty() {
            return Ok(Vec::new());
        }
        let unbanned: HashSet<&[u8]> = unbanned.iter().copied().collect();
        let banned = |action: &AddMemberBannedAction| {
            action
                .added
                .as_ref()
                .map(|added| added.user_id.clone())
                .unwrap_or_default()
        };
        if actions
            .iter()
            .any(|action| unbanned.contains(banned(action).as_slice()))
        {
            return Err(BadRequest("cannot ban and unban the same user"));
        }
        access::member(self.user, group).ok_or(Forbidden)?;
        actions
            .iter()
            .map(|action| {
                let added = action
                    .added
                    .as_ref()
                    .ok_or(BadRequest("missing banned member"))?;
                if added.user_id.is_empty() {
                    return Err(BadRequest("missing user id"));
                }
                Ok(AddMemberBannedAction {
                    added: Some(MemberBanned {
                        user_id: added.user_id.clone(),
                        timestamp: self.now_millis,
                    }),
                })
            })
            .collect()
    }

    /// Checks updates of the user's own profile key.
    pub fn modify_member_profile_keys(
        &self,
        group: &Group,
        actions: &[ModifyMemberProfileKeyAction],
    ) -> GroupResult<Vec<ModifyMemberProfileKeyAction>> {
        if actions
            .iter()
            .any(|action| !action.profile_key.is_empty() || !action.user_id.is_empty())
        {
            return Err(BadRequest("profile key and user id set in request"));
        }
        let validated = actions
            .iter()
            .map(|action| {
                let presented = self.verify_own(group, &action.presentation)?;
                Ok(ModifyMemberProfileKeyAction {
                    presentation: Vec::new(),
                    user_id: presented.user_id,
                    profile_key: presented.profile_key,
                })
            })
            .collect::<GroupResult<Vec<_>>>()?;
        if has_duplicates(validated.iter().map(|action| action.user_id.as_slice())) {
            return Err(BadRequest("duplicate user id"));
        }
        Ok(validated)
    }

    /// Checks acceptances of invitations.
    pub fn promote_members_pending_profile_key(
        &self,
        group: &Group,
        actions: &[PromoteMemberPendingProfileKeyAction],
    ) -> GroupResult<Vec<PromoteMemberPendingProfileKeyAction>> {
        if actions
            .iter()
            .any(|action| !action.profile_key.is_empty() || !action.user_id.is_empty())
        {
            return Err(BadRequest("profile key and user id set in request"));
        }
        let validated = actions
            .iter()
            .map(|action| {
                let presented = self.verify_own(group, &action.presentation)?;
                Ok(PromoteMemberPendingProfileKeyAction {
                    presentation: Vec::new(),
                    user_id: presented.user_id,
                    profile_key: presented.profile_key,
                })
            })
            .collect::<GroupResult<Vec<_>>>()?;
        if has_duplicates(validated.iter().map(|action| action.user_id.as_slice())) {
            return Err(BadRequest("duplicate user id"));
        }
        Ok(validated)
    }

    /// Checks acceptances of invitations that were sent to the user's PNI.
    pub fn promote_members_pending_pni_aci_profile_key(
        &self,
        group: &Group,
        actions: &[PromoteMemberPendingPniAciProfileKeyAction],
    ) -> GroupResult<Vec<PromoteMemberPendingPniAciProfileKeyAction>> {
        if actions.iter().any(|action| {
            !action.profile_key.is_empty() || !action.user_id.is_empty() || !action.pni.is_empty()
        }) {
            return Err(BadRequest("profile key, user id and pni set in request"));
        }
        let validated = actions
            .iter()
            .map(|action| {
                let presented = self.verify_own(group, &action.presentation)?;
                Ok(PromoteMemberPendingPniAciProfileKeyAction {
                    presentation: Vec::new(),
                    user_id: presented.user_id,
                    pni: self.user.pni.clone().ok_or(Forbidden)?,
                    profile_key: presented.profile_key,
                })
            })
            .collect::<GroupResult<Vec<_>>>()?;
        let ids = validated
            .iter()
            .flat_map(|action| [action.user_id.as_slice(), action.pni.as_slice()]);
        if has_duplicates(ids) {
            return Err(BadRequest("duplicate user id"));
        }
        Ok(validated)
    }
}

/// Returns `actions` without the parts that may accompany any change.
fn without_version_and_source(actions: &Actions) -> Actions {
    Actions {
        version: 0,
        source_user_id: Vec::new(),
        ..actions.clone()
    }
}

/// Checks changes that the user makes as their PNI rather than their ACI, and
/// returns the PNI to record as the change source.
///
/// Accepting or declining an invitation sent to a PNI is recorded with the PNI
/// as the source. Such a change must not contain anything else, so that a PNI
/// never appears as the source of other changes.
pub fn pni_change_source(
    user: &GroupUser,
    group: &Group,
    actions: &Actions,
) -> GroupResult<Option<Vec<u8>>> {
    let Some(pni) = &user.pni else {
        return Ok(None);
    };
    let promotions = &actions.promote_members_pending_pni_aci_profile_key;
    if promotions
        .iter()
        .any(|action| action.pni.is_empty() || action.pni == *pni)
    {
        if promotions.len() != 1 {
            return Err(BadRequest("cannot promote own pni while promoting others"));
        }
        let rest = Actions {
            promote_members_pending_pni_aci_profile_key: Vec::new(),
            ..without_version_and_source(actions)
        };
        if rest != Actions::default() {
            return Err(BadRequest("cannot promote pni alongside other actions"));
        }
        return Ok(Some(pni.clone()));
    }
    let deletions = &actions.delete_members_pending_profile_key;
    if deletions
        .iter()
        .any(|action| action.deleted_user_id == *pni)
        && !access::is_admin(user, group)
    {
        if deletions.len() != 1 {
            return Err(BadRequest("cannot decline own pni invite and also others"));
        }
        let rest = Actions {
            delete_members_pending_profile_key: Vec::new(),
            ..without_version_and_source(actions)
        };
        if rest != Actions::default() {
            return Err(BadRequest(
                "cannot decline pni invite alongside other actions",
            ));
        }
        return Ok(Some(pni.clone()));
    }
    Ok(None)
}

/// Checks that a termination which clears the membership comes alone.
pub fn terminate_group(actions: &Actions) -> GroupResult<()> {
    if !actions
        .terminate_group
        .is_some_and(|terminate| terminate.clear_membership)
    {
        return Ok(());
    }
    let rest = Actions {
        terminate_group: None,
        ..without_version_and_source(actions)
    };
    if rest != Actions::default() {
        return Err(BadRequest(
            "cannot clear membership alongside other actions",
        ));
    }
    Ok(())
}

/// Returns whether `url` is empty or names an avatar of the group with ID
/// `group_id`, in the form `groups/{group ID}/{16 random bytes}`.
pub fn is_valid_avatar_url(url: &str, group_id: &[u8; GROUP_ID_SIZE]) -> bool {
    if url.is_empty() {
        return true;
    }
    let mut parts = url.split('/');
    let (Some("groups"), Some(group), Some(object), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    group == URL_SAFE_NO_PAD.encode(group_id)
        && URL_SAFE_NO_PAD
            .decode(object.trim_end_matches('='))
            .is_ok_and(|object| object.len() == 16)
}

/// Checks the state of a group after a change.
pub fn final_state(group: &Group) -> GroupResult<()> {
    if group.title.is_empty() {
        return Err(BadRequest("empty title"));
    }
    if group.title.len() > MAX_TITLE_SIZE {
        return Err(BadRequest("title too long"));
    }
    if group.description.len() > MAX_DESCRIPTION_SIZE {
        return Err(BadRequest("description too long"));
    }
    if !group.invite_link_password.is_empty()
        && group.invite_link_password.len() != INVITE_LINK_PASSWORD_SIZE
    {
        return Err(BadRequest("invalid invite link password size"));
    }
    if group.disappearing_messages_timer.len() > MAX_TIMER_SIZE {
        // The reference server only logs this.
        tracing::warn!("group has an invalid disappearing message timer");
    }
    let access = access_control(group);
    if group.invite_link_password.is_empty()
        && !matches!(
            access_required(access.add_from_invite_link),
            Some(AccessRequired::Unsatisfiable | AccessRequired::Unknown)
        )
    {
        return Err(BadRequest("joining without a password"));
    }
    if group.members.len() + group.members_pending_profile_key.len() > MAX_GROUP_SIZE {
        return Err(BadRequest("too many members"));
    }
    if group.members_pending_admin_approval.len() > MAX_GROUP_SIZE {
        return Err(BadRequest("too many members pending approval"));
    }
    if group.members_banned.len() > MAX_GROUP_SIZE {
        return Err(BadRequest("too many banned members"));
    }

    let lists: [Vec<&[u8]>; 4] = [
        group.members.iter().map(|m| m.user_id.as_slice()).collect(),
        group
            .members_pending_profile_key
            .iter()
            .map(|m| m.member.as_ref().map_or(&[][..], |m| m.user_id.as_slice()))
            .collect(),
        group
            .members_pending_admin_approval
            .iter()
            .map(|m| m.user_id.as_slice())
            .collect(),
        group
            .members_banned
            .iter()
            .map(|m| m.user_id.as_slice())
            .collect(),
    ];
    if lists
        .iter()
        .any(|list| has_duplicates(list.iter().copied()))
    {
        return Err(BadRequest("duplicate user ids in a membership list"));
    }
    if has_duplicates(lists.iter().flatten().copied()) {
        return Err(BadRequest("user in multiple membership lists"));
    }

    let level = access_required;
    use AccessRequired::{Administrator, Any, Member as MemberAccess, Unknown, Unsatisfiable};
    if !matches!(
        level(access.attributes),
        Some(Unknown | Administrator | MemberAccess)
    ) {
        return Err(BadRequest("invalid attributes access"));
    }
    if !matches!(
        level(access.members),
        Some(Unknown | Administrator | MemberAccess)
    ) {
        return Err(BadRequest("invalid members access"));
    }
    if !matches!(
        level(access.add_from_invite_link),
        Some(Unknown | Any | Administrator | Unsatisfiable)
    ) {
        return Err(BadRequest("invalid invite link access"));
    }

    let roles = group.members.iter().map(|m| m.role).chain(
        group
            .members_pending_profile_key
            .iter()
            .map(|m| m.member.as_ref().map_or(0, |m| m.role)),
    );
    for value in roles {
        if role(value).is_none() {
            return Err(BadRequest("invalid member role"));
        }
    }
    Ok(())
}
