//! Tests of the group rules, with a stand-in for zkgroup presentations.

use super::*;
use signal_proto::signal::group_change::actions::{
    AddMemberAction, AddMemberBannedAction, AddMemberPendingAdminApprovalAction,
    AddMemberPendingProfileKeyAction, DeleteMemberAction, DeleteMemberBannedAction,
    DeleteMemberPendingProfileKeyAction, ModifyAddFromInviteLinkAccessControlAction,
    ModifyAttributesAccessControlAction, ModifyAvatarAction, ModifyInviteLinkPasswordAction,
    ModifyMemberLabelAction, ModifyMemberRoleAction, ModifyTitleAction,
    PromoteMemberPendingAdminApprovalAction, PromoteMemberPendingPniAciProfileKeyAction,
    PromoteMemberPendingProfileKeyAction, TerminateGroupAction,
};

/// Accepts presentations that consist of a marker byte and the user ID.
struct FakeCredentials;

const MARKER: u8 = 0xAA;
const PUBLIC_KEY: &[u8] = b"public key";
const GROUP_ID: [u8; GROUP_ID_SIZE] = [7; GROUP_ID_SIZE];
const NOW: u64 = 1_700_000_000_000;
const PASSWORD: [u8; INVITE_LINK_PASSWORD_SIZE] = [3; INVITE_LINK_PASSWORD_SIZE];

impl Credentials for FakeCredentials {
    fn profile_key(&self, public_key: &[u8], presentation: &[u8]) -> Option<Presented> {
        let (&marker, user_id) = presentation.split_first()?;
        (marker == MARKER && public_key == PUBLIC_KEY).then(|| Presented {
            user_id: user_id.to_vec(),
            profile_key: profile_key(user_id),
        })
    }
}

fn aci(n: u8) -> Vec<u8> {
    vec![b'a', n]
}

fn pni(n: u8) -> Vec<u8> {
    vec![b'p', n]
}

fn profile_key(user_id: &[u8]) -> Vec<u8> {
    [user_id, b"-key"].concat()
}

fn presentation(user_id: &[u8]) -> Vec<u8> {
    [&[MARKER][..], user_id].concat()
}

fn user(n: u8) -> GroupUser {
    GroupUser {
        aci: aci(n),
        pni: Some(pni(n)),
        public_key: PUBLIC_KEY.to_vec(),
        group_id: GROUP_ID,
    }
}

fn submitted_member(n: u8, role: Role) -> Member {
    Member {
        role: role as i32,
        presentation: presentation(&aci(n)),
        ..Default::default()
    }
}

fn access(attributes: AccessRequired, members: AccessRequired) -> Option<AccessControl> {
    Some(AccessControl {
        attributes: attributes as i32,
        members: members as i32,
        add_from_invite_link: AccessRequired::Unsatisfiable as i32,
        member_label: AccessRequired::Unknown as i32,
    })
}

fn new_group() -> Group {
    Group {
        public_key: PUBLIC_KEY.to_vec(),
        title: b"title".to_vec(),
        access_control: access(AccessRequired::Member, AccessRequired::Member),
        ..Default::default()
    }
}

/// Creates a group with user 1 as administrator and `others` as members.
fn group_with(others: &[u8]) -> Group {
    let mut group = new_group();
    group.members.push(submitted_member(1, Role::Administrator));
    for &n in others {
        group.members.push(submitted_member(n, Role::Default));
    }
    create(&user(1), &FakeCredentials, NOW, group).unwrap().0
}

fn change(group: &Group) -> Actions {
    Actions {
        version: group.version + 1,
        ..Default::default()
    }
}

fn apply(n: u8, group: &Group, actions: Actions) -> GroupResult<Modification> {
    modify(&user(n), &FakeCredentials, NOW, None, group, &actions)
}

fn apply_with_password(n: u8, group: &Group, actions: Actions) -> GroupResult<Modification> {
    modify(
        &user(n),
        &FakeCredentials,
        NOW,
        Some(&PASSWORD),
        group,
        &actions,
    )
}

fn title(group: &Group, title: &[u8]) -> Actions {
    Actions {
        modify_title: Some(ModifyTitleAction {
            title: title.to_vec(),
        }),
        ..change(group)
    }
}

fn member_ids(group: &Group) -> Vec<Vec<u8>> {
    group.members.iter().map(|m| m.user_id.clone()).collect()
}

fn role_of(group: &Group, user_id: &[u8]) -> Option<Role> {
    group
        .members
        .iter()
        .find(|m| m.user_id == user_id)
        .and_then(|m| super::role(m.role))
}

mod create_group {
    use super::*;

    #[test]
    fn replaces_presentations() {
        let (group, actions) = create(
            &user(1),
            &FakeCredentials,
            NOW,
            Group {
                members: vec![
                    submitted_member(1, Role::Administrator),
                    submitted_member(2, Role::Default),
                ],
                members_pending_profile_key: vec![MemberPendingProfileKey {
                    member: Some(Member {
                        user_id: pni(3),
                        role: Role::Default as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..new_group()
            },
        )
        .unwrap();
        assert_eq!(member_ids(&group), [aci(1), aci(2)]);
        for member in &group.members {
            assert!(member.presentation.is_empty());
            assert_eq!(member.profile_key, profile_key(&member.user_id));
            assert_eq!(member.joined_at_version, 0);
        }
        let pending = &group.members_pending_profile_key[0];
        assert_eq!(pending.added_by_user_id, aci(1));
        assert_eq!(pending.timestamp, NOW);
        assert_eq!(actions.source_user_id, aci(1));
        assert_eq!(actions.version, 0);
    }

    #[test]
    fn creator_must_be_administrator() {
        let group = Group {
            members: vec![
                submitted_member(1, Role::Default),
                submitted_member(2, Role::Administrator),
            ],
            ..new_group()
        };
        let result = create(&user(1), &FakeCredentials, NOW, group.clone());
        assert!(matches!(result, Err(GroupError::BadRequest(_))));
        let result = create(&user(3), &FakeCredentials, NOW, group);
        assert!(matches!(result, Err(GroupError::BadRequest(_))));
    }

    #[test]
    fn rejects_invalid_groups() {
        let valid = Group {
            members: vec![submitted_member(1, Role::Administrator)],
            ..new_group()
        };
        let invalid = [
            Group {
                version: 1,
                ..valid.clone()
            },
            Group {
                title: Vec::new(),
                ..valid.clone()
            },
            Group {
                access_control: None,
                ..valid.clone()
            },
            Group {
                avatar_url: "elsewhere/abc".to_owned(),
                ..valid.clone()
            },
            Group {
                members: vec![Member {
                    presentation: b"forged".to_vec(),
                    ..submitted_member(1, Role::Administrator)
                }],
                ..valid.clone()
            },
            Group {
                members: vec![
                    submitted_member(1, Role::Administrator),
                    submitted_member(1, Role::Default),
                ],
                ..valid.clone()
            },
            Group {
                members_banned: vec![MemberBanned {
                    user_id: aci(2),
                    timestamp: 0,
                }],
                ..valid.clone()
            },
        ];
        for group in invalid {
            let result = create(&user(1), &FakeCredentials, NOW, group.clone());
            assert!(
                matches!(result, Err(GroupError::BadRequest(_))),
                "{group:?} gave {result:?}"
            );
        }
        let result = create(&user(1), &FakeCredentials, NOW, valid.clone());
        assert!(result.is_ok());

        let other_key = GroupUser {
            public_key: b"other".to_vec(),
            ..user(1)
        };
        let result = create(&other_key, &FakeCredentials, NOW, valid);
        assert_eq!(result, Err(GroupError::Forbidden));
    }
}

mod modify_group {
    use super::*;

    #[test]
    fn member_changes_title() {
        let group = group_with(&[2]);
        let result = apply(2, &group, title(&group, b"new")).unwrap();
        assert_eq!(result.group.title, b"new");
        assert_eq!(result.group.version, 1);
        assert_eq!(result.actions.version, 1);
        assert_eq!(result.actions.source_user_id, aci(2));
        assert_eq!(result.actions.group_id, GROUP_ID);
        assert_eq!(result.epoch, 0);
    }

    #[test]
    fn requires_next_version() {
        let group = group_with(&[]);
        let mut actions = title(&group, b"new");
        actions.version = 2;
        assert_eq!(apply(1, &group, actions), Err(GroupError::Conflict));
    }

    #[test]
    fn rejects_group_id_in_request() {
        let group = group_with(&[]);
        let actions = Actions {
            group_id: GROUP_ID.to_vec(),
            ..title(&group, b"new")
        };
        assert!(matches!(
            apply(1, &group, actions),
            Err(GroupError::BadRequest(_))
        ));
    }

    #[test]
    fn non_members_cannot_change_anything() {
        let group = group_with(&[]);
        assert_eq!(
            apply(9, &group, title(&group, b"new")),
            Err(GroupError::Forbidden)
        );
    }

    #[test]
    fn administrators_restrict_attributes() {
        let group = group_with(&[2]);
        let restrict = Actions {
            modify_attributes_access: Some(ModifyAttributesAccessControlAction {
                attributes_access: AccessRequired::Administrator as i32,
            }),
            ..change(&group)
        };
        assert_eq!(
            apply(2, &group, restrict.clone()),
            Err(GroupError::Forbidden)
        );
        let group = apply(1, &group, restrict).unwrap().group;
        assert_eq!(
            apply(2, &group, title(&group, b"new")),
            Err(GroupError::Forbidden)
        );
        assert!(apply(1, &group, title(&group, b"new")).is_ok());
    }

    #[test]
    fn rejects_invalid_avatar() {
        let group = group_with(&[]);
        let avatar = |avatar: String| Actions {
            modify_avatar: Some(ModifyAvatarAction { avatar }),
            ..change(&group)
        };
        let id =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, GROUP_ID);
        let valid = format!("groups/{id}/AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(
            apply(1, &group, avatar(valid.clone()))
                .unwrap()
                .group
                .avatar_url,
            valid
        );
        assert!(matches!(
            apply(
                1,
                &group,
                avatar("groups/other/AAAAAAAAAAAAAAAAAAAAAA".to_owned())
            ),
            Err(GroupError::BadRequest(_))
        ));
    }
}

mod membership {
    use super::*;

    fn add(group: &Group, n: u8, role: Role) -> Actions {
        Actions {
            add_members: vec![AddMemberAction {
                added: Some(submitted_member(n, role)),
                join_from_invite_link: false,
            }],
            ..change(group)
        }
    }

    fn delete(group: &Group, user_id: Vec<u8>) -> Actions {
        Actions {
            delete_members: vec![DeleteMemberAction {
                deleted_user_id: user_id,
            }],
            ..change(group)
        }
    }

    #[test]
    fn members_add_members() {
        let group = group_with(&[2]);
        let result = apply(2, &group, add(&group, 3, Role::Default)).unwrap();
        assert_eq!(member_ids(&result.group), [aci(1), aci(2), aci(3)]);
        let added = &result.group.members[2];
        assert_eq!(added.joined_at_version, 1);
        assert_eq!(added.profile_key, profile_key(&aci(3)));
        let action = result.actions.add_members[0].added.as_ref().unwrap();
        assert!(action.presentation.is_empty());
        assert_eq!(action.user_id, aci(3));
    }

    #[test]
    fn only_administrators_add_administrators() {
        let group = group_with(&[2]);
        assert_eq!(
            apply(2, &group, add(&group, 3, Role::Administrator)),
            Err(GroupError::Forbidden)
        );
        assert!(apply(1, &group, add(&group, 3, Role::Administrator)).is_ok());
    }

    #[test]
    fn cannot_add_existing_member() {
        let group = group_with(&[2]);
        assert!(matches!(
            apply(1, &group, add(&group, 2, Role::Default)),
            Err(GroupError::BadRequest(_))
        ));
    }

    #[test]
    fn members_leave_but_do_not_remove_others() {
        let group = group_with(&[2, 3]);
        assert_eq!(
            apply(2, &group, delete(&group, aci(3))),
            Err(GroupError::Forbidden)
        );
        let left = apply(2, &group, delete(&group, aci(2))).unwrap();
        assert_eq!(member_ids(&left.group), [aci(1), aci(3)]);
        assert_eq!(left.actions.source_user_id, aci(2));
        let removed = apply(1, &group, delete(&group, aci(3))).unwrap();
        assert_eq!(member_ids(&removed.group), [aci(1), aci(2)]);
    }

    #[test]
    fn last_administrator_leaving_promotes_others() {
        let group = group_with(&[2, 3]);
        let result = apply(1, &group, delete(&group, aci(1))).unwrap();
        assert_eq!(role_of(&result.group, &aci(2)), Some(Role::Administrator));
        assert_eq!(role_of(&result.group, &aci(3)), Some(Role::Administrator));
        let promoted: Vec<_> = result
            .actions
            .modify_member_roles
            .iter()
            .map(|action| action.user_id.clone())
            .collect();
        assert_eq!(promoted, [aci(2), aci(3)]);
    }

    #[test]
    fn administrators_change_roles() {
        let group = group_with(&[2]);
        let promote = Actions {
            modify_member_roles: vec![ModifyMemberRoleAction {
                user_id: aci(2),
                role: Role::Administrator as i32,
            }],
            ..change(&group)
        };
        assert_eq!(
            apply(2, &group, promote.clone()),
            Err(GroupError::Forbidden)
        );
        let result = apply(1, &group, promote).unwrap();
        assert_eq!(role_of(&result.group, &aci(2)), Some(Role::Administrator));
    }

    #[test]
    fn invited_member_accepts() {
        let group = group_with(&[]);
        let invite = Actions {
            add_members_pending_profile_key: vec![AddMemberPendingProfileKeyAction {
                added: Some(MemberPendingProfileKey {
                    member: Some(Member {
                        user_id: aci(2),
                        role: Role::Default as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }],
            ..change(&group)
        };
        let group = apply(1, &group, invite).unwrap().group;
        assert!(is_pending_profile_key(&user(2), &group));

        let accept = Actions {
            promote_members_pending_profile_key: vec![PromoteMemberPendingProfileKeyAction {
                presentation: presentation(&aci(2)),
                ..Default::default()
            }],
            ..change(&group)
        };
        assert_eq!(apply(3, &group, accept.clone()), Err(GroupError::Forbidden));
        let result = apply(2, &group, accept).unwrap();
        assert!(result.group.members_pending_profile_key.is_empty());
        assert_eq!(member_ids(&result.group), [aci(1), aci(2)]);
        assert_eq!(result.group.members[1].joined_at_version, 2);
        assert_eq!(result.actions.source_user_id, aci(2));
    }

    #[test]
    fn invitation_to_pni_is_accepted_with_aci() {
        let group = group_with(&[]);
        let invite = Actions {
            add_members_pending_profile_key: vec![AddMemberPendingProfileKeyAction {
                added: Some(MemberPendingProfileKey {
                    member: Some(Member {
                        user_id: pni(2),
                        role: Role::Default as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }],
            ..change(&group)
        };
        let group = apply(1, &group, invite).unwrap().group;

        let accept = Actions {
            promote_members_pending_pni_aci_profile_key: vec![
                PromoteMemberPendingPniAciProfileKeyAction {
                    presentation: presentation(&aci(2)),
                    ..Default::default()
                },
            ],
            ..change(&group)
        };
        let with_title = Actions {
            modify_title: title(&group, b"new").modify_title,
            ..accept.clone()
        };
        assert!(matches!(
            apply(2, &group, with_title),
            Err(GroupError::BadRequest(_))
        ));
        let result = apply(2, &group, accept).unwrap();
        assert_eq!(member_ids(&result.group), [aci(1), aci(2)]);
        assert_eq!(result.actions.source_user_id, pni(2));
        let action = &result.actions.promote_members_pending_pni_aci_profile_key[0];
        assert_eq!(action.pni, pni(2));
        assert_eq!(action.user_id, aci(2));
        assert_eq!(result.epoch, 5);
    }

    #[test]
    fn declining_pni_invitation_uses_pni_as_source() {
        let group = group_with(&[]);
        let invite = Actions {
            add_members_pending_profile_key: vec![AddMemberPendingProfileKeyAction {
                added: Some(MemberPendingProfileKey {
                    member: Some(Member {
                        user_id: pni(2),
                        role: Role::Default as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }],
            ..change(&group)
        };
        let group = apply(1, &group, invite).unwrap().group;
        let decline = Actions {
            delete_members_pending_profile_key: vec![DeleteMemberPendingProfileKeyAction {
                deleted_user_id: pni(2),
            }],
            ..change(&group)
        };
        let result = apply(2, &group, decline).unwrap();
        assert!(result.group.members_pending_profile_key.is_empty());
        assert_eq!(result.actions.source_user_id, pni(2));
    }
}

mod invite_links {
    use super::*;

    fn enable_link(group: &Group, access: AccessRequired) -> Group {
        let actions = Actions {
            modify_invite_link_password: Some(ModifyInviteLinkPasswordAction {
                invite_link_password: PASSWORD.to_vec(),
            }),
            modify_add_from_invite_link_access: Some(ModifyAddFromInviteLinkAccessControlAction {
                add_from_invite_link_access: access as i32,
            }),
            ..change(group)
        };
        let result = apply(1, group, actions).unwrap();
        assert_eq!(result.epoch, 1);
        result.group
    }

    fn join(group: &Group, n: u8) -> Actions {
        Actions {
            add_members: vec![AddMemberAction {
                added: Some(submitted_member(n, Role::Default)),
                join_from_invite_link: false,
            }],
            ..change(group)
        }
    }

    #[test]
    fn link_requires_password() {
        let group = group_with(&[]);
        let actions = Actions {
            modify_add_from_invite_link_access: Some(ModifyAddFromInviteLinkAccessControlAction {
                add_from_invite_link_access: AccessRequired::Any as i32,
            }),
            ..change(&group)
        };
        assert!(matches!(
            apply(1, &group, actions),
            Err(GroupError::BadRequest(_))
        ));
    }

    #[test]
    fn join_with_link() {
        let group = enable_link(&group_with(&[]), AccessRequired::Any);
        assert_eq!(
            apply(2, &group, join(&group, 2)),
            Err(GroupError::Forbidden)
        );
        assert_eq!(
            apply_with_password(2, &group, join(&group, 3)),
            Err(GroupError::Forbidden)
        );
        let result = apply_with_password(2, &group, join(&group, 2)).unwrap();
        assert!(result.actions.add_members[0].join_from_invite_link);
        assert_eq!(result.actions.source_user_id, aci(2));
        assert_eq!(member_ids(&result.group), [aci(1), aci(2)]);
    }

    #[test]
    fn request_to_join_and_approval() {
        let group = enable_link(&group_with(&[]), AccessRequired::Administrator);
        assert_eq!(
            apply_with_password(2, &group, join(&group, 2)),
            Err(GroupError::Forbidden)
        );
        let request = Actions {
            add_members_pending_admin_approval: vec![AddMemberPendingAdminApprovalAction {
                added: Some(MemberPendingAdminApproval {
                    presentation: presentation(&aci(2)),
                    ..Default::default()
                }),
            }],
            ..change(&group)
        };
        assert_eq!(
            apply(2, &group, request.clone()),
            Err(GroupError::Forbidden)
        );
        let result = apply_with_password(2, &group, request).unwrap();
        assert_eq!(result.actions.source_user_id, aci(2));
        let pending = &result.group.members_pending_admin_approval[0];
        assert_eq!(pending.user_id, aci(2));
        assert_eq!(pending.timestamp, NOW);
        let group = result.group;
        assert!(is_pending_admin_approval(&user(2), &group));

        let approve = Actions {
            promote_members_pending_admin_approval: vec![PromoteMemberPendingAdminApprovalAction {
                user_id: aci(2),
                role: Role::Default as i32,
            }],
            ..change(&group)
        };
        assert_eq!(
            apply(2, &group, approve.clone()),
            Err(GroupError::Forbidden)
        );
        let result = apply(1, &group, approve).unwrap();
        assert_eq!(member_ids(&result.group), [aci(1), aci(2)]);
        assert_eq!(result.group.members[1].profile_key, profile_key(&aci(2)));
        assert!(result.group.members_pending_admin_approval.is_empty());
    }
}

mod bans_labels_termination {
    use super::*;

    fn ban(group: &Group, user_id: Vec<u8>) -> Actions {
        Actions {
            add_members_banned: vec![AddMemberBannedAction {
                added: Some(MemberBanned {
                    user_id,
                    timestamp: 0,
                }),
            }],
            ..change(group)
        }
    }

    #[test]
    fn administrators_ban_and_remove() {
        let group = group_with(&[2, 3]);
        let actions = Actions {
            delete_members: vec![DeleteMemberAction {
                deleted_user_id: aci(3),
            }],
            ..ban(&group, aci(3))
        };
        assert_eq!(
            apply(2, &group, actions.clone()),
            Err(GroupError::Forbidden)
        );
        let result = apply(1, &group, actions).unwrap();
        assert_eq!(result.epoch, 4);
        assert_eq!(result.group.members_banned[0].timestamp, NOW);
        assert!(is_banned(&user(3), &result.group));
    }

    #[test]
    fn members_cannot_be_banned_without_removal() {
        let group = group_with(&[2]);
        assert!(matches!(
            apply(1, &group, ban(&group, aci(2))),
            Err(GroupError::BadRequest(_))
        ));
    }

    #[test]
    fn cannot_ban_and_unban_together() {
        let group = group_with(&[]);
        let group = apply(1, &group, ban(&group, aci(5))).unwrap().group;
        let actions = Actions {
            delete_members_banned: vec![DeleteMemberBannedAction {
                deleted_user_id: aci(5),
            }],
            ..ban(&group, aci(5))
        };
        assert!(matches!(
            apply(1, &group, actions),
            Err(GroupError::BadRequest(_))
        ));
    }

    #[test]
    fn members_set_own_label() {
        let group = group_with(&[2, 3]);
        let label = |user_id, label: &[u8]| Actions {
            modify_member_labels: vec![ModifyMemberLabelAction {
                user_id,
                label_emoji: Vec::new(),
                label_string: label.to_vec(),
            }],
            ..change(&group)
        };
        let result = apply(2, &group, label(aci(2), b"label")).unwrap();
        assert_eq!(result.group.members[1].label_string, b"label");
        assert_eq!(result.epoch, 6);
        assert_eq!(
            apply(2, &group, label(aci(3), b"label")),
            Err(GroupError::Forbidden)
        );
        assert_eq!(
            apply(1, &group, label(aci(3), b"label")),
            Err(GroupError::Forbidden)
        );
        assert!(apply(1, &group, label(aci(3), b"")).is_ok());
    }

    #[test]
    fn termination_clears_membership() {
        let group = group_with(&[2]);
        let terminate = Actions {
            terminate_group: Some(TerminateGroupAction {
                clear_membership: true,
            }),
            ..change(&group)
        };
        assert_eq!(
            apply(2, &group, terminate.clone()),
            Err(GroupError::Forbidden)
        );
        let with_title = Actions {
            modify_title: title(&group, b"new").modify_title,
            ..terminate.clone()
        };
        assert!(matches!(
            apply(1, &group, with_title),
            Err(GroupError::BadRequest(_))
        ));
        let result = apply(1, &group, terminate).unwrap();
        assert!(result.group.terminated);
        assert!(result.group.members.is_empty());
        assert_eq!(result.actions.terminate_group, Some(Default::default()));
        assert_eq!(result.actions.source_user_id, aci(1));
        assert_eq!(result.epoch, 7);
        assert_eq!(
            apply(1, &result.group, title(&result.group, b"new")),
            Err(GroupError::Terminated)
        );
    }
}

mod rules {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn avatar_urls() {
        let id =
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, GROUP_ID);
        assert!(is_valid_avatar_url("", &GROUP_ID));
        assert!(is_valid_avatar_url(
            &format!("groups/{id}/AAAAAAAAAAAAAAAAAAAAAA"),
            &GROUP_ID
        ));
        assert!(is_valid_avatar_url(
            &format!("groups/{id}/AAAAAAAAAAAAAAAAAAAAAA=="),
            &GROUP_ID
        ));
        for invalid in [
            format!("groups/{id}/AAAA"),
            format!("groups/{id}/AAAAAAAAAAAAAAAAAAAAAA/x"),
            format!("other/{id}/AAAAAAAAAAAAAAAAAAAAAA"),
            "groups/AAAA/AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        ] {
            assert!(!is_valid_avatar_url(&invalid, &GROUP_ID), "{invalid}");
        }
    }

    #[test]
    fn final_state_limits() {
        let group = group_with(&[]);
        assert!(validate::final_state(&group).is_ok());
        let invalid = [
            Group {
                title: vec![0; MAX_TITLE_SIZE + 1],
                ..group.clone()
            },
            Group {
                description: vec![0; MAX_DESCRIPTION_SIZE + 1],
                ..group.clone()
            },
            Group {
                invite_link_password: vec![0; 8],
                ..group.clone()
            },
            Group {
                members_banned: vec![MemberBanned {
                    user_id: aci(1),
                    timestamp: 0,
                }],
                ..group.clone()
            },
            Group {
                members: vec![group.members[0].clone(); 2],
                ..group.clone()
            },
        ];
        for group in invalid {
            assert!(validate::final_state(&group).is_err(), "{group:?}");
        }
    }

    /// Members with distinct user IDs, arbitrary roles and join versions.
    fn arbitrary_members() -> impl Strategy<Value = Vec<Member>> {
        proptest::collection::vec((0..3i32, 0..4u32), 0..8).prop_map(|members| {
            members
                .into_iter()
                .zip(0u8..)
                .map(|((role, joined), id)| Member {
                    user_id: vec![id],
                    role,
                    joined_at_version: joined,
                    ..Default::default()
                })
                .collect()
        })
    }

    proptest! {
        #[test]
        fn some_administrator_remains(
            members in arbitrary_members(),
            version in 0..4u32,
            changed in proptest::collection::vec(0..8u8, 0..4),
        ) {
            let mut group = Group { members, ..Default::default() };
            let admins_before: Vec<Vec<u8>> = group
                .members
                .iter()
                .filter(|m| m.role == Role::Administrator as i32)
                .map(|m| m.user_id.clone())
                .collect();
            let mut actions = Actions {
                version,
                modify_member_roles: changed
                    .into_iter()
                    .map(|id| ModifyMemberRoleAction { user_id: vec![id], role: 1 })
                    .collect(),
                ..Default::default()
            };
            apply::ensure_admins(&mut group, &mut actions);
            if !group.members.is_empty() {
                prop_assert!(group.members.iter().any(|m| m.role == Role::Administrator as i32));
            }
            for id in admins_before {
                prop_assert_eq!(role_of(&group, &id), Some(Role::Administrator));
            }
        }
    }
}
