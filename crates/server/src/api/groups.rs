//! Group routes, which the reference implementation serves from its storage
//! service (`/v1/groups` and `/v2/groups`).
//!
//! Requests and responses are protobuf messages. Users authenticate with a
//! zkgroup auth credential presentation for the group instead of their account
//! credentials, so the server does not learn which account makes the request.
//! Version 1 of the routes is the same as version 2 without group send
//! endorsements.

use super::{ApiError, ApiResult, AppState, now_millis};
use crate::auth::BasicCredentials;
use crate::db::GroupChangeRecord;
use crate::groups::{
    self, Actions, Group, GroupChange, GroupError, GroupUser, Member, ZkCredentials,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use signal_proto::signal::{
    AvatarUploadAttributes, ExternalGroupCredential, GroupChangeResponse, GroupChanges,
    GroupJoinInfo, GroupResponse, group_changes::GroupChangeState,
};
use signal_proto::{Message, has_unknown_fields};

/// Media type of protobuf requests and responses.
const PROTOBUF: &str = "application/x-protobuf";

/// Most changes returned by one request for the change log.
const LOG_VERSION_LIMIT: u32 = 64;

/// Largest group avatar, in bytes.
const MAX_AVATAR_SIZE: usize = 3 * 1024 * 1024;

/// Header in which clients send the expiration of their send endorsements.
const CACHED_SEND_ENDORSEMENTS: &str = "cached-send-endorsements";

/// Routes for groups.
pub fn router() -> Router<AppState> {
    let mut router = Router::new();
    for version in [Version::V1, Version::V2] {
        let base = version.base();
        let group = get(move |state, user| get_group(state, user, version))
            .put(move |state, user, body| create_group(state, user, body, version))
            .patch(move |state, user, query, body| modify_group(state, user, query, body, version));
        router = router
            .route(base, group.clone())
            .route(&format!("{base}/"), group)
            .route(
                &format!("{base}/logs/{{from}}"),
                get(move |state, user, path, query, headers| {
                    group_logs(state, user, path, query, headers, version)
                }),
            )
            .route(&format!("{base}/join/"), get(join_info_without_password))
            .route(&format!("{base}/join/{{password}}"), get(join_info))
            .route(&format!("{base}/joined_at_version"), get(joined_at_version))
            .route(&format!("{base}/avatar/form"), get(avatar_form))
            .route(&format!("{base}/token"), get(token));
    }
    router
}

/// Version of the group routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn base(self) -> &'static str {
        match self {
            Self::V1 => "/v1/groups",
            Self::V2 => "/v2/groups",
        }
    }
}

/// The user of a group request, authenticated with an auth credential
/// presentation. Requests without a valid presentation get 401.
struct Auth(GroupUser);

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let credentials = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(BasicCredentials::parse)
            .ok_or_else(ApiError::unauthorized)?;
        groups::authenticate(
            &state.keys.zkgroup,
            &credentials.username,
            &credentials.password,
            now_seconds(),
        )
        .map(Self)
        .ok_or_else(ApiError::unauthorized)
    }
}

fn now_seconds() -> u64 {
    u64::try_from(now_millis() / 1000).unwrap_or_default()
}

/// A protobuf response with status 200.
fn protobuf(message: &impl Message) -> Response {
    protobuf_with(StatusCode::OK, message)
}

fn protobuf_with(status: StatusCode, message: &impl Message) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, PROTOBUF)],
        message.encode_to_vec(),
    )
        .into_response()
}

/// Decodes a protobuf request body. Bodies with fields this server does not
/// know get 422, since the server would ignore what the client asked for.
fn decode<M: Message + signal_proto::Name + Default>(body: &[u8]) -> ApiResult<M> {
    let message = M::decode(body).map_err(|_| ApiError::bad_request())?;
    if has_unknown_fields::<M>(body) {
        return Err(ApiError::unprocessable());
    }
    Ok(message)
}

/// 423 Locked, for groups that were terminated.
fn terminated() -> ApiError {
    ApiError::status(StatusCode::LOCKED)
}

impl From<GroupError> for ApiError {
    fn from(error: GroupError) -> Self {
        match error {
            GroupError::BadRequest(reason) => {
                tracing::debug!(reason, "rejected group request");
                ApiError::bad_request()
            }
            GroupError::Forbidden => ApiError::forbidden(),
            GroupError::Conflict => ApiError::status(StatusCode::CONFLICT),
            GroupError::Terminated => terminated(),
        }
    }
}

/// Decodes an invite link password, which clients send as URL-safe base64.
/// The standard alphabet is accepted too. Invalid input matches no password.
fn decode_password(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let text = text
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    URL_SAFE_NO_PAD.decode(text).ok()
}

async fn load_group(state: &AppState, user: &GroupUser) -> ApiResult<Option<Group>> {
    Ok(state.db.group(&user.group_id).await?)
}

/// Issues send endorsements for the members of `group`.
fn endorsements(state: &AppState, group: &Group) -> Vec<u8> {
    groups::send_endorsements(&state.keys.zkgroup, group, now_seconds())
}

async fn get_group(
    State(state): State<AppState>,
    Auth(user): Auth,
    version: Version,
) -> ApiResult<Response> {
    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let member = groups::is_member(&user, &group);
    if !member && !groups::is_pending_profile_key(&user, &group) {
        return Err(ApiError::forbidden());
    }
    if version == Version::V1 {
        return Ok(protobuf(&group));
    }
    // Only full members of a live group may send to it.
    let endorsements = if member && !group.terminated {
        endorsements(&state, &group)
    } else {
        Vec::new()
    };
    Ok(protobuf(&GroupResponse {
        group: Some(group),
        group_send_endorsements_response: endorsements,
    }))
}

async fn create_group(
    State(state): State<AppState>,
    Auth(user): Auth,
    body: Bytes,
    version: Version,
) -> ApiResult<Response> {
    let group: Group = decode(&body)?;
    let credentials = ZkCredentials::new(&state.keys.zkgroup, now_seconds());
    let now = u64::try_from(now_millis()).unwrap_or_default();
    let (group, actions) = groups::create(&user, &credentials, now, group)?;
    let change = GroupChange {
        actions: actions.encode_to_vec(),
        ..Default::default()
    };
    if !state
        .db
        .create_group(&user.group_id, &group, &change)
        .await?
    {
        return Err(ApiError::status(StatusCode::CONFLICT));
    }
    if version == Version::V1 {
        return Ok(StatusCode::OK.into_response());
    }
    let endorsements = if group.terminated {
        Vec::new()
    } else {
        endorsements(&state, &group)
    };
    Ok(protobuf(&GroupResponse {
        group: Some(group),
        group_send_endorsements_response: endorsements,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModifyQuery {
    #[serde(default)]
    invite_link_password: String,
}

async fn modify_group(
    State(state): State<AppState>,
    Auth(user): Auth,
    Query(query): Query<ModifyQuery>,
    body: Bytes,
    version: Version,
) -> ApiResult<Response> {
    let submitted: Actions = decode(&body)?;
    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::bad_request)?;
    let password = decode_password(&query.invite_link_password);
    let credentials = ZkCredentials::new(&state.keys.zkgroup, now_seconds());
    let now = u64::try_from(now_millis()).unwrap_or_default();
    let modification = groups::modify(
        &user,
        &credentials,
        now,
        password.as_deref(),
        &group,
        &submitted,
    )?;

    let actions = modification.actions.encode_to_vec();
    let change = GroupChange {
        server_signature: groups::sign_change(&state.keys.zkgroup, &actions),
        actions,
        change_epoch: modification.epoch,
    };
    let updated = &modification.group;
    if !state
        .db
        .update_group(&user.group_id, group.version, updated, &change)
        .await?
    {
        return Err(ApiError::status(StatusCode::CONFLICT));
    }
    if version == Version::V1 {
        return Ok(protobuf(&change));
    }
    // The change may have removed the user or terminated the group.
    let endorsements = if !updated.terminated && groups::is_member(&user, updated) {
        endorsements(&state, updated)
    } else {
        Vec::new()
    };
    Ok(protobuf(&GroupChangeResponse {
        group_change: Some(change),
        group_send_endorsements_response: endorsements,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogsQuery {
    limit: Option<u32>,
    max_supported_change_epoch: Option<u32>,
    #[serde(default)]
    include_first_state: bool,
    #[serde(default)]
    include_last_state: bool,
}

/// Returns whether any of `records` adds or removes full members.
fn has_membership_changes(records: &[GroupChangeRecord]) -> bool {
    records.iter().any(|record| {
        // Stored changes were encoded by this server, but if one cannot be
        // decoded, assume it changed the membership.
        Actions::decode(record.change.actions.as_slice()).map_or(true, |actions| {
            !actions.add_members.is_empty()
                || !actions.delete_members.is_empty()
                || !actions.promote_members_pending_profile_key.is_empty()
                || !actions.promote_members_pending_admin_approval.is_empty()
                || !actions
                    .promote_members_pending_pni_aci_profile_key
                    .is_empty()
        })
    })
}

/// Returns the changes that produced versions `from` up to `latest`.
///
/// Clients ask for the change log to catch up from the last version they
/// know. Each change comes with the group state after it if the client cannot
/// apply the change itself, or if the client asked for the first or last
/// state. Long logs are returned in pages with status 206. The last page
/// carries new send endorsements if the client's endorsements expire soon or
/// the membership changed.
async fn group_logs(
    State(state): State<AppState>,
    Auth(user): Auth,
    Path(from): Path<u32>,
    Query(query): Query<LogsQuery>,
    headers: HeaderMap,
    version: Version,
) -> ApiResult<Response> {
    let cached_expiration = match version {
        Version::V1 => None,
        Version::V2 => Some(
            headers
                .get(CACHED_SEND_ENDORSEMENTS)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or_else(ApiError::bad_request)?,
        ),
    };
    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let member = groups::member(&user, &group).ok_or_else(ApiError::forbidden)?;
    if member.joined_at_version > from {
        return Err(ApiError::forbidden());
    }

    let now = now_seconds();
    let should_endorse = |records: &[GroupChangeRecord]| match cached_expiration {
        Some(expiration) => {
            let remaining = expiration.saturating_sub(i64::try_from(now).unwrap_or(i64::MAX));
            !group.terminated
                && (remaining < groups::MIN_ENDORSEMENT_LIFETIME as i64
                    || has_membership_changes(records))
        }
        None => false,
    };
    let latest = group.version;
    if from > latest {
        let endorsements = if should_endorse(&[]) {
            endorsements(&state, &group)
        } else {
            Vec::new()
        };
        return Ok(protobuf(&GroupChanges {
            group_changes: Vec::new(),
            group_send_endorsements_response: endorsements,
        }));
    }

    let limit = query
        .limit
        .unwrap_or(LOG_VERSION_LIMIT)
        .clamp(1, LOG_VERSION_LIMIT);
    let partial = latest - from >= limit;
    let to = if partial { from + limit } else { latest + 1 };
    let records = state.db.group_changes(&user.group_id, from, to).await?;
    let changes = records
        .iter()
        .map(|record| {
            let with_state = query
                .max_supported_change_epoch
                .is_none_or(|epoch| epoch < record.change.change_epoch)
                || (query.include_first_state && record.version == from)
                || (query.include_last_state && record.version == to - 1);
            GroupChangeState {
                group_change: Some(record.change.clone()),
                group_state: with_state.then(|| record.state.clone()),
            }
        })
        .collect();

    if partial {
        // Endorsements only come with the last page. Clients that got a
        // partial log ask for the next page as if they had no endorsements.
        let range = format!("versions {from}-{}/{latest}", to - 1);
        let mut response = protobuf_with(
            StatusCode::PARTIAL_CONTENT,
            &GroupChanges {
                group_changes: changes,
                group_send_endorsements_response: Vec::new(),
            },
        );
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&range).map_err(anyhow::Error::from)?,
        );
        return Ok(response);
    }
    let endorsements = if should_endorse(&records) {
        endorsements(&state, &group)
    } else {
        Vec::new()
    };
    Ok(protobuf(&GroupChanges {
        group_changes: changes,
        group_send_endorsements_response: endorsements,
    }))
}

async fn join_info_without_password(state: State<AppState>, auth: Auth) -> ApiResult<Response> {
    join_info(state, auth, Path(String::new())).await
}

/// Describes a group to someone who has its invite link, before they join.
async fn join_info(
    State(state): State<AppState>,
    Auth(user): Auth,
    Path(password): Path<String>,
) -> ApiResult<Response> {
    use groups::AccessRequired;

    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let access = group.access_control.unwrap_or_default();
    let pending = groups::is_pending_admin_approval(&user, &group);
    if !pending {
        let password = decode_password(&password);
        let link_works = !matches!(
            AccessRequired::try_from(access.add_from_invite_link),
            Ok(AccessRequired::Unsatisfiable | AccessRequired::Unknown)
        );
        if !groups::is_invite_link_password(&group, password.as_deref()) || !link_works {
            return Err(ApiError::forbidden());
        }
    }
    if groups::is_banned(&user, &group) {
        let mut response = ApiError::forbidden().into_response();
        response.headers_mut().insert(
            HeaderName::from_static("x-signal-forbidden-reason"),
            HeaderValue::from_static("banned"),
        );
        return Ok(response);
    }
    if group.terminated {
        return Err(terminated());
    }
    Ok(protobuf(&GroupJoinInfo {
        public_key: group.public_key.clone(),
        title: group.title.clone(),
        description: group.description.clone(),
        avatar: group.avatar_url.clone(),
        member_count: u32::try_from(group.members.len()).unwrap_or(u32::MAX),
        add_from_invite_link: access.add_from_invite_link,
        version: group.version,
        pending_admin_approval: pending,
        pending_admin_approval_full: group.members_pending_admin_approval.len()
            >= groups::MAX_GROUP_SIZE,
    }))
}

/// Returns the version at which the user joined the group.
async fn joined_at_version(State(state): State<AppState>, Auth(user): Auth) -> ApiResult<Response> {
    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let member = groups::member(&user, &group).ok_or_else(ApiError::forbidden)?;
    Ok(protobuf(&Member {
        joined_at_version: member.joined_at_version,
        ..Default::default()
    }))
}

/// Hands out a form for uploading a group avatar to the CDN.
///
/// The avatar of a group that does not exist yet may be uploaded by anyone
/// with credentials for it, since it is set when the group is created.
async fn avatar_form(State(state): State<AppState>, Auth(user): Auth) -> ApiResult<Response> {
    if let Some(group) = load_group(&state, &user).await? {
        if !groups::can_modify_attributes(&user, &group) {
            return Err(ApiError::forbidden());
        }
        if group.terminated {
            return Err(terminated());
        }
    }
    let object: [u8; 16] = rand::random();
    let key = format!(
        "groups/{}/{}",
        URL_SAFE_NO_PAD.encode(user.group_id),
        URL_SAFE_NO_PAD.encode(object)
    );
    let now = now_millis() / 1000;
    let signed = state.upload_signer.sign(&key, MAX_AVATAR_SIZE, now);
    Ok(protobuf(&AvatarUploadAttributes {
        key,
        credential: "signal-server-rs".to_owned(),
        acl: "private".to_owned(),
        algorithm: crate::upload::ALGORITHM.to_owned(),
        date: now.to_string(),
        policy: signed.policy,
        signature: signed.signature,
    }))
}

/// Issues a token with which a member proves membership to a calling server.
async fn token(State(state): State<AppState>, Auth(user): Auth) -> ApiResult<Response> {
    let group = load_group(&state, &user)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let member = groups::member(&user, &group).ok_or_else(ApiError::forbidden)?;
    if group.terminated {
        return Err(terminated());
    }
    let token = groups::external_credential(
        &state.config.secrets.zkgroup,
        &member.user_id,
        &user.group_id,
        groups::can_start_call(&user, &group),
        now_seconds(),
    );
    Ok(protobuf(&ExternalGroupCredential { token }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_util::{TestServer, basic_auth};
    use crate::groups::testing::{TestUser, randomness};
    use crate::groups::{AccessControl, AccessRequired, Role};
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use signal_proto::signal::group_change::actions::{
        AddMemberAction, ModifyAddFromInviteLinkAccessControlAction,
        ModifyInviteLinkPasswordAction, ModifyTitleAction,
    };
    use tower::ServiceExt;
    use zkgroup::groups::GroupSecretParams;

    const PASSWORD: [u8; 16] = [5; 16];

    struct Fixture {
        server: TestServer,
        group: GroupSecretParams,
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn decode<M: Message + Default>(&self) -> M {
            assert_eq!(self.status, StatusCode::OK);
            M::decode(self.body.as_slice()).unwrap()
        }
    }

    impl Fixture {
        async fn new() -> Self {
            Self {
                server: TestServer::new().await,
                group: GroupSecretParams::generate(randomness()),
            }
        }

        fn params(&self) -> &zkgroup::ServerSecretParams {
            &self.server.state.keys.zkgroup
        }

        async fn request(
            &self,
            method: Method,
            uri: &str,
            user: Option<&TestUser>,
            headers: &[(&str, &str)],
            body: Vec<u8>,
        ) -> Reply {
            let mut builder = Request::builder().method(method).uri(uri);
            if let Some(user) = user {
                let (username, password) = user.auth(self.params(), &self.group, now_seconds());
                builder = builder.header(header::AUTHORIZATION, basic_auth(&username, &password));
            }
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let request = builder
                .header(header::CONTENT_TYPE, PROTOBUF)
                .body(Body::from(body))
                .unwrap();
            let response = crate::api::router(self.server.state.clone())
                .oneshot(request)
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            Reply {
                status,
                headers,
                body: body.to_vec(),
            }
        }

        async fn get(&self, uri: &str, user: &TestUser) -> Reply {
            self.request(Method::GET, uri, Some(user), &[], Vec::new())
                .await
        }

        fn member(&self, user: &TestUser, role: Role) -> Member {
            Member {
                role: role as i32,
                presentation: user.profile_key_presentation(
                    self.params(),
                    &self.group,
                    now_seconds(),
                ),
                ..Default::default()
            }
        }

        /// Creates a group with `admin` as administrator and `others` as
        /// members.
        async fn create(&self, admin: &TestUser, others: &[&TestUser]) -> GroupResponse {
            let mut members = vec![self.member(admin, Role::Administrator)];
            members.extend(others.iter().map(|user| self.member(user, Role::Default)));
            let group = Group {
                public_key: zkgroup::serialize(&self.group.get_public_params()),
                title: b"title".to_vec(),
                access_control: Some(AccessControl {
                    attributes: AccessRequired::Member as i32,
                    members: AccessRequired::Member as i32,
                    add_from_invite_link: AccessRequired::Unsatisfiable as i32,
                    member_label: 0,
                }),
                members,
                ..Default::default()
            };
            self.request(
                Method::PUT,
                "/v2/groups/",
                Some(admin),
                &[],
                group.encode_to_vec(),
            )
            .await
            .decode()
        }

        async fn modify(&self, user: &TestUser, actions: &Actions, query: &str) -> Reply {
            let uri = format!("/v2/groups/{query}");
            self.request(
                Method::PATCH,
                &uri,
                Some(user),
                &[],
                actions.encode_to_vec(),
            )
            .await
        }

        async fn set_title(&self, user: &TestUser, version: u32, title: &[u8]) -> Reply {
            let actions = Actions {
                version,
                modify_title: Some(ModifyTitleAction {
                    title: title.to_vec(),
                }),
                ..Default::default()
            };
            self.modify(user, &actions, "").await
        }

        async fn logs(&self, user: &TestUser, path: &str) -> Reply {
            self.request(
                Method::GET,
                path,
                Some(user),
                &[(CACHED_SEND_ENDORSEMENTS, "0")],
                Vec::new(),
            )
            .await
        }
    }

    #[tokio::test]
    async fn create_and_fetch_group() {
        let fixture = Fixture::new().await;
        let (alice, bob, carol) = (TestUser::random(), TestUser::random(), TestUser::random());
        let created = fixture.create(&alice, &[&bob]).await;
        let group = created.group.unwrap();
        assert_eq!(
            group.members[0].user_id,
            alice.encrypted_aci(&fixture.group)
        );
        assert_eq!(group.members[1].user_id, bob.encrypted_aci(&fixture.group));
        assert!(!created.group_send_endorsements_response.is_empty());

        let fetched: GroupResponse = fixture.get("/v2/groups", &bob).await.decode();
        assert_eq!(fetched.group.as_ref(), Some(&group));
        assert!(!fetched.group_send_endorsements_response.is_empty());
        let v1: Group = fixture.get("/v1/groups/", &bob).await.decode();
        assert_eq!(v1, group);
        assert_eq!(
            fixture.get("/v2/groups", &carol).await.status,
            StatusCode::FORBIDDEN
        );
        let unauthenticated = fixture
            .request(Method::GET, "/v2/groups", None, &[], Vec::new())
            .await;
        assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);

        let again = fixture
            .request(
                Method::PUT,
                "/v2/groups",
                Some(&alice),
                &[],
                Group {
                    members: vec![fixture.member(&alice, Role::Administrator)],
                    ..group.clone()
                }
                .encode_to_vec(),
            )
            .await;
        assert_eq!(again.status, StatusCode::CONFLICT);

        let other = Fixture {
            server: TestServer::new().await,
            group: GroupSecretParams::generate(randomness()),
        };
        assert_eq!(
            other.get("/v2/groups", &alice).await.status,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn modify_group_and_read_logs() {
        let fixture = Fixture::new().await;
        let (alice, bob) = (TestUser::random(), TestUser::random());
        fixture.create(&alice, &[&bob]).await;

        let response: GroupChangeResponse = fixture.set_title(&bob, 1, b"new").await.decode();
        let change = response.group_change.unwrap();
        let signature: zkgroup::NotarySignatureBytes =
            change.server_signature.clone().try_into().unwrap();
        let public = fixture.params().get_public_params();
        assert!(public.verify_signature(&change.actions, signature).is_ok());
        let actions = Actions::decode(change.actions.as_slice()).unwrap();
        assert_eq!(actions.source_user_id, bob.encrypted_aci(&fixture.group));
        assert_eq!(actions.group_id, fixture.group.get_group_identifier());
        assert!(!response.group_send_endorsements_response.is_empty());

        assert_eq!(
            fixture.set_title(&bob, 1, b"again").await.status,
            StatusCode::CONFLICT
        );
        let v1: GroupChange = fixture
            .request(
                Method::PATCH,
                "/v1/groups",
                Some(&alice),
                &[],
                Actions {
                    version: 2,
                    modify_title: Some(ModifyTitleAction {
                        title: b"v1".to_vec(),
                    }),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
            .await
            .decode();
        assert!(!v1.server_signature.is_empty());

        let mut unknown = Actions {
            version: 3,
            ..Default::default()
        }
        .encode_to_vec();
        unknown.extend_from_slice(&[0xC0, 0x3E, 0x01]);
        let reply = fixture
            .request(Method::PATCH, "/v2/groups", Some(&alice), &[], unknown)
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);

        let logs: GroupChanges = fixture.logs(&bob, "/v2/groups/logs/0").await.decode();
        let versions: Vec<u32> = logs
            .group_changes
            .iter()
            .map(|change| change.group_state.as_ref().unwrap().version)
            .collect();
        assert_eq!(versions, [0, 1, 2]);
        assert!(!logs.group_send_endorsements_response.is_empty());

        let logs: GroupChanges = fixture
            .logs(
                &bob,
                "/v2/groups/logs/1?maxSupportedChangeEpoch=7&includeLastState=true",
            )
            .await
            .decode();
        assert_eq!(logs.group_changes.len(), 2);
        assert!(logs.group_changes[0].group_state.is_none());
        assert_eq!(
            logs.group_changes[1].group_state.as_ref().unwrap().title,
            b"v1"
        );

        let no_header = fixture.get("/v2/groups/logs/0", &bob).await;
        assert_eq!(no_header.status, StatusCode::BAD_REQUEST);
        let v1: GroupChanges = fixture.get("/v1/groups/logs/0", &bob).await.decode();
        assert_eq!(v1.group_changes.len(), 3);
        assert!(v1.group_send_endorsements_response.is_empty());

        let current: GroupChanges = fixture.logs(&bob, "/v2/groups/logs/3").await.decode();
        assert!(current.group_changes.is_empty());
    }

    #[tokio::test]
    async fn logs_come_in_pages() {
        let fixture = Fixture::new().await;
        let alice = TestUser::random();
        fixture.create(&alice, &[]).await;
        for version in 1..=3 {
            fixture
                .set_title(&alice, version, b"title")
                .await
                .decode::<GroupChangeResponse>();
        }
        let reply = fixture.logs(&alice, "/v2/groups/logs/0?limit=2").await;
        assert_eq!(reply.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(reply.headers[header::CONTENT_RANGE], "versions 0-1/3");
        let page = GroupChanges::decode(reply.body.as_slice()).unwrap();
        assert_eq!(page.group_changes.len(), 2);
        assert!(page.group_send_endorsements_response.is_empty());

        let rest: GroupChanges = fixture
            .logs(&alice, "/v2/groups/logs/2?limit=2")
            .await
            .decode();
        assert_eq!(rest.group_changes.len(), 2);
    }

    #[tokio::test]
    async fn join_with_invite_link() {
        let fixture = Fixture::new().await;
        let (alice, carol) = (TestUser::random(), TestUser::random());
        fixture.create(&alice, &[]).await;
        let enable = Actions {
            version: 1,
            modify_invite_link_password: Some(ModifyInviteLinkPasswordAction {
                invite_link_password: PASSWORD.to_vec(),
            }),
            modify_add_from_invite_link_access: Some(ModifyAddFromInviteLinkAccessControlAction {
                add_from_invite_link_access: AccessRequired::Any as i32,
            }),
            ..Default::default()
        };
        let change: GroupChangeResponse = fixture.modify(&alice, &enable, "").await.decode();
        assert_eq!(change.group_change.unwrap().change_epoch, 1);

        let password = URL_SAFE_NO_PAD.encode(PASSWORD);
        let info: GroupJoinInfo = fixture
            .get(&format!("/v2/groups/join/{password}"), &carol)
            .await
            .decode();
        assert_eq!(info.member_count, 1);
        assert_eq!(info.version, 1);
        assert_eq!(info.title, b"title");
        assert_eq!(
            fixture.get("/v2/groups/join/AAAA", &carol).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            fixture.get("/v2/groups/join/", &carol).await.status,
            StatusCode::FORBIDDEN
        );

        let join = Actions {
            version: 2,
            add_members: vec![AddMemberAction {
                added: Some(fixture.member(&carol, Role::Default)),
                join_from_invite_link: false,
            }],
            ..Default::default()
        };
        assert_eq!(
            fixture.modify(&carol, &join, "").await.status,
            StatusCode::FORBIDDEN
        );
        let query = format!("?inviteLinkPassword={password}");
        let response: GroupChangeResponse = fixture.modify(&carol, &join, &query).await.decode();
        let actions = Actions::decode(response.group_change.unwrap().actions.as_slice()).unwrap();
        assert!(actions.add_members[0].join_from_invite_link);
        assert!(!response.group_send_endorsements_response.is_empty());

        let joined: Member = fixture
            .get("/v2/groups/joined_at_version", &carol)
            .await
            .decode();
        assert_eq!(joined.joined_at_version, 2);
    }

    #[tokio::test]
    async fn avatar_form_and_token() {
        let fixture = Fixture::new().await;
        let (alice, bob) = (TestUser::random(), TestUser::random());

        // The avatar of a new group is uploaded before the group exists.
        let form: AvatarUploadAttributes =
            fixture.get("/v2/groups/avatar/form", &alice).await.decode();
        let group_id = URL_SAFE_NO_PAD.encode(fixture.group.get_group_identifier());
        assert!(form.key.starts_with(&format!("groups/{group_id}/")));
        assert!(groups::is_valid_avatar_url(
            &form.key,
            &fixture.group.get_group_identifier()
        ));
        let policy = fixture
            .server
            .state
            .upload_signer
            .verify(&form.policy, &form.signature, now_millis() / 1000)
            .unwrap();
        assert_eq!(policy.key, form.key);
        assert_eq!(policy.max_size, MAX_AVATAR_SIZE);

        assert_eq!(
            fixture.get("/v2/groups/token", &alice).await.status,
            StatusCode::NOT_FOUND
        );
        fixture.create(&alice, &[]).await;
        assert_eq!(
            fixture.get("/v2/groups/avatar/form", &bob).await.status,
            StatusCode::FORBIDDEN
        );
        let credential: ExternalGroupCredential =
            fixture.get("/v2/groups/token", &alice).await.decode();
        assert!(credential.token.starts_with("2:"));
        assert!(credential.token.contains(":1:"));
        assert_eq!(
            fixture.get("/v2/groups/token", &bob).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            fixture
                .get("/v2/groups/joined_at_version", &bob)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn decodes_invite_link_passwords() {
        let password = [0xFB; 16];
        let url = URL_SAFE_NO_PAD.encode(password);
        let standard = crate::base64::encode(password);
        assert_eq!(decode_password(&url), Some(password.to_vec()));
        assert_eq!(decode_password(&standard), Some(password.to_vec()));
        assert_eq!(decode_password(""), None);
        assert_eq!(decode_password("!"), None);
    }
}
