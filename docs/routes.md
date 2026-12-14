# Routes

HTTP routes of the reference Java server, and their status in this server. The
list is generated from the JAX-RS annotations in the Java controllers with
`scripts/java-routes.py`, and statuses are maintained by hand.

Status is one of `todo`, `done` or `won't do`.

Routes that the reference server rate limits use the same limits here, kept in
memory and adjustable in the `[rate_limits]` section of the configuration.

## Server routes

| Method | Path | Java handler | Status | Notes |
|---|---|---|---|---|
| PUT | `/v1/accounts/gcm` | `AccountController.setGcmRegistrationId` | todo | Needs push support. |
| DELETE | `/v1/accounts/gcm` | `AccountController.deleteGcmRegistrationId` | todo | Needs push support. |
| PUT | `/v1/accounts/apn` | `AccountController.setApnRegistrationId` | todo | Needs push support. |
| DELETE | `/v1/accounts/apn` | `AccountController.deleteApnRegistrationId` | todo | Needs push support. |
| PUT | `/v1/accounts/registration_lock` | `AccountController.setRegistrationLock` | done |  |
| DELETE | `/v1/accounts/registration_lock` | `AccountController.removeRegistrationLock` | done |  |
| PUT | `/v1/accounts/name` | `AccountController.setName` | done |  |
| PUT | `/v1/accounts/attributes` | `AccountController.setAccountAttributes` | done |  |
| GET | `/v1/accounts/whoami` | `AccountController.whoAmI` | done |  |
| DELETE | `/v1/accounts/username_hash` | `AccountController.deleteUsernameHash` | done |  |
| PUT | `/v1/accounts/username_hash/reserve` | `AccountController.reserveUsernameHash` | done |  |
| PUT | `/v1/accounts/username_hash/confirm` | `AccountController.confirmUsernameHash` | done |  |
| GET | `/v1/accounts/username_hash/{usernameHash}` | `AccountController.lookupUsernameHash` | done |  |
| PUT | `/v1/accounts/username_link` | `AccountController.updateUsernameLink` | done |  |
| DELETE | `/v1/accounts/username_link` | `AccountController.deleteUsernameLink` | done |  |
| GET | `/v1/accounts/username_link/{uuid}` | `AccountController.lookupUsernameLink` | done |  |
| HEAD | `/v1/accounts/account/{identifier}` | `AccountController.accountExists` | done |  |
| DELETE | `/v1/accounts/me` | `AccountController.deleteAccount` | done |  |
| PUT | `/v2/accounts/number` | `AccountControllerV2.changeNumber` | done | Recovery passwords are not accepted. |
| PUT | `/v2/accounts/phone_number_discoverability` | `AccountControllerV2.setPhoneNumberDiscoverability` | done |  |
| GET | `/v2/accounts/data_report` | `AccountControllerV2.getAccountDataReport` | done | Badges are always empty. |
| PUT | `/v1/archives/backupid` | `ArchiveController.setBackupId` | won't do | Backups are out of scope. |
| GET | `/v1/archives/backupid/limits` | `ArchiveController.checkLimits` | won't do | Backups are out of scope. |
| POST | `/v1/archives/redeem-receipt` | `ArchiveController.redeemReceipt` | won't do | Backups are out of scope. |
| GET | `/v1/archives/auth` | `ArchiveController.getBackupZKCredentials` | won't do | Backups are out of scope. |
| GET | `/v1/archives/auth/read` | `ArchiveController.readAuth` | won't do | Backups are out of scope. |
| GET | `/v1/archives/auth/svrb` | `ArchiveController.svrbAuth` | won't do | Backups are out of scope. |
| GET | `/v1/archives` | `ArchiveController.backupInfo` | won't do | Backups are out of scope. |
| PUT | `/v1/archives/keys` | `ArchiveController.setPublicKey` | won't do | Backups are out of scope. |
| GET | `/v1/archives/upload/form` | `ArchiveController.backup` | won't do | Backups are out of scope. |
| GET | `/v1/archives/media/upload/form` | `ArchiveController.uploadTemporaryAttachment` | won't do | Backups are out of scope. |
| PUT | `/v1/archives/media` | `ArchiveController.copyMedia` | won't do | Backups are out of scope. |
| PUT | `/v1/archives/media/batch` | `ArchiveController.copyMedia` | won't do | Backups are out of scope. |
| POST | `/v1/archives` | `ArchiveController.refresh` | won't do | Backups are out of scope. |
| GET | `/v1/archives/media` | `ArchiveController.listMedia` | won't do | Backups are out of scope. |
| POST | `/v1/archives/media/delete` | `ArchiveController.deleteMedia` | won't do | Backups are out of scope. |
| DELETE | `/v1/archives` | `ArchiveController.deleteBackup` | won't do | Backups are out of scope. |
| GET | `/v4/attachments/form/upload` | `AttachmentControllerV4.getAttachmentUploadForm` | done | Always hands out forms for CDN 3, served by this server under `/cdn3`. |
| POST | `/v1/call-link/create-auth` | `CallLinkController.getCreateAuth` | todo | Needs a calling backend. |
| PUT | `/v1/call_quality_survey` | `CallQualitySurveyController.submitCallQualitySurvey` | won't do | Accept and discard, if clients need it. |
| GET | `/v2/calling/relays` | `CallRoutingControllerV2.getCallingRelays` | done | Credentials for a TURN server sharing a secret with this one. |
| GET | `/v1/certificate/delivery` | `CertificateController.getDeliveryCertificate` | done |  |
| GET | `/v1/certificate/auth/group` | `CertificateController.getGroupAuthenticationCredentials` | done | Call link credentials use one set of parameters and ignore `v101`. |
| PUT | `/v1/challenge` | `ChallengeController.handleChallengeResponse` | won't do | No captcha or push challenges. |
| POST | `/v1/challenge/push` | `ChallengeController.requestPushChallenge` | won't do | No captcha or push challenges. |
| GET | `/v1/devicecheck/attest` | `DeviceCheckController.attestChallenge` | won't do | Apple DeviceCheck is out of scope. |
| PUT | `/v1/devicecheck/attest` | `DeviceCheckController.attest` | won't do | Apple DeviceCheck is out of scope. |
| GET | `/v1/devicecheck/assert` | `DeviceCheckController.assertChallenge` | won't do | Apple DeviceCheck is out of scope. |
| POST | `/v1/devicecheck/assert` | `DeviceCheckController.assertion` | won't do | Apple DeviceCheck is out of scope. |
| GET | `/v1/devices` | `DeviceController.getDevices` | done |  |
| DELETE | `/v1/devices/{device_id}` | `DeviceController.removeDevice` | done |  |
| GET | `/v1/devices/provisioning/code` | `DeviceController.createDeviceToken` | done | Tokens are random and stored as hashes instead of being signed. |
| PUT | `/v1/devices/link` | `DeviceController.linkDevice` | done | No capability currently prevents downgrades, so that check is left out. |
| GET | `/v1/devices/wait_for_linked_device/{tokenIdentifier}` | `DeviceController.waitForLinkedDevice` | done |  |
| PUT | `/v1/devices/capabilities` | `DeviceController.setCapabilities` | done |  |
| PUT | `/v1/devices/restore_account/{token}` | `DeviceController.recordRestoreAccountRequest` | done | Kept in memory for an hour. |
| GET | `/v1/devices/restore_account/{token}` | `DeviceController.waitForDeviceTransferRequest` | done | Kept in memory for an hour. |
| PUT | `/v1/devices/transfer_archive` | `DeviceController.recordTransferArchiveUploaded` | done | Kept in memory for an hour. |
| GET | `/v1/devices/transfer_archive` | `DeviceController.waitForTransferArchive` | done | Kept in memory for an hour. |
| GET | `/v2/directory/auth` | `DirectoryV2Controller.getAuthToken` | won't do | CDSI needs an enclave. A simpler replacement is planned. |
| POST | `/v1/donation/redeem-receipt` | `DonationController.redeemReceipt` | won't do | Donations are out of scope. |
| POST | `/v1/donation/permit` | `DonationController.createPermits` | won't do | Donations are out of scope. |
| GET | `/v1/keepalive` | `KeepAliveController.getKeepAlive` | done |  |
| GET | `/v1/keepalive/provisioning` | `KeepAliveController.getProvisioningKeepAlive` | done |  |
| GET | `/v2/keys` | `KeysController.getStatus` | done |  |
| PUT | `/v2/keys` | `KeysController.setKeys` | done |  |
| POST | `/v2/keys/check` | `KeysController.checkKeys` | done |  |
| GET | `/v2/keys/{identifier}/{device_id}` | `KeysController.getDeviceKeys` | done |  |
| POST | `/v1/key-transparency/search` | `KeyTransparencyController.search` | won't do | Key transparency is out of scope. |
| POST | `/v1/key-transparency/monitor` | `KeyTransparencyController.monitor` | won't do | Key transparency is out of scope. |
| GET | `/v1/key-transparency/distinguished` | `KeyTransparencyController.getDistinguishedKey` | won't do | Key transparency is out of scope. |
| POST | `/v1/login-purchase/receipt_credentials` | `LoginPurchaseController.createLoginReceiptCredential` | won't do | Login purchases are out of scope. |
| PUT | `/v1/messages/{destination}` | `MessageController.sendMessage` | done |  |
| PUT | `/v1/messages/multi_recipient` | `MessageController.sendMultiRecipientMessage` | done |  |
| POST | `/v1/messages/report/{source}/{messageGuid}` | `MessageController.reportSpamMessage` | done | Logged and discarded. |
| POST | `/v1/subscription/boost/create` | `OneTimeDonationController.createBoostPaymentIntent` | won't do | Donations are out of scope. |
| POST | `/v1/subscription/boost/paypal/create` | `OneTimeDonationController.createPayPalBoost` | won't do | Donations are out of scope. |
| POST | `/v1/subscription/boost/paypal/confirm` | `OneTimeDonationController.confirmPayPalBoost` | won't do | Donations are out of scope. |
| POST | `/v1/subscription/boost/receipt_credentials` | `OneTimeDonationController.createBoostReceiptCredential` | won't do | Donations are out of scope. |
| GET | `/v1/payments/auth` | `PaymentsController.getAuth` | won't do | Payments are out of scope. |
| GET | `/v1/payments/conversions` | `PaymentsController.getConversions` | won't do | Payments are out of scope. |
| PUT | `/v1/profile` | `ProfileController.setProfile` | done | Badges are ignored. Payment addresses are never forbidden. |
| GET | `/v1/profile/{identifier}/{version}` | `ProfileController.getProfile` | done |  |
| GET | `/v1/profile/{identifier}/{version}/{credentialRequest}` | `ProfileController.getProfile` | done |  |
| GET | `/v1/profile/{identifier}` | `ProfileController.getUnversionedProfile` | done |  |
| POST | `/v1/profile/identity_check/batch` | `ProfileController.runBatchIdentityCheck` | done | Not rate limited. |
| PUT | `/v1/provisioning/{destination}` | `ProvisioningController.sendProvisioningMessage` | done | |
| POST | `/v1/registration` | `RegistrationController.register` | done | Phone number and session only. A failed registration lock check returns no secure value recovery credentials and does not lock out the existing devices. |
| GET | `/v2/config` | `RemoteConfigController.getAll` | done | Defaults match the server limits and the config file can change them. No gradual rollouts by percentage. |
| GET | `/v1/storage/auth` | `SecureStorageController.getAuth` | done | Credentials for the storage service routes, valid for a day. |
| GET | `/v2/{name}/auth` | `SecureValueRecovery2Controller.getAuth` | won't do | SVR2 needs an enclave. |
| POST | `/v2/{name}/auth/check` | `SecureValueRecovery2Controller.authCheck` | won't do | SVR2 needs an enclave. |
| GET | `/v1/sticker/pack/form/{count}` | `StickerController.getStickersForm` | done | Files go to the built-in CDN. |
| DELETE | `/v1/subscription/{subscriberId}` | `SubscriptionController.deleteSubscriber` | won't do | Subscriptions are out of scope. |
| PUT | `/v1/subscription/{subscriberId}` | `SubscriptionController.updateSubscriber` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/create_payment_method` | `SubscriptionController.createPaymentMethod` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/create_payment_method/paypal` | `SubscriptionController.createPayPalPaymentMethod` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/default_payment_method/{processor}/{paymentMethodToken}` | `SubscriptionController.setDefaultPaymentMethodWithProcessor` | won't do | Subscriptions are out of scope. |
| PUT | `/v1/subscription/{subscriberId}/level/{level}/{currency}/{idempotencyKey}` | `SubscriptionController.setSubscriptionLevel` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/appstore/{originalTransactionId}` | `SubscriptionController.setAppStoreSubscription` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/playbilling/{purchaseToken}` | `SubscriptionController.setPlayStoreSubscription` | won't do | Subscriptions are out of scope. |
| GET | `/v1/subscription/configuration` | `SubscriptionController.getConfiguration` | won't do | Subscriptions are out of scope. |
| GET | `/v1/subscription/bank_mandate/{bankTransferType}` | `SubscriptionController.getBankMandate` | won't do | Subscriptions are out of scope. |
| GET | `/v1/subscription/{subscriberId}` | `SubscriptionController.getSubscriptionInformation` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/receipt_credentials` | `SubscriptionController.createSubscriptionReceiptCredential` | won't do | Subscriptions are out of scope. |
| POST | `/v1/subscription/{subscriberId}/default_payment_method_for_ideal/{setupIntentId}` | `SubscriptionController.setDefaultPaymentMethodForIdeal` | won't do | Subscriptions are out of scope. |
| POST | `/v1/verification/session` | `VerificationController.createSession` | done |  |
| PATCH | `/v1/verification/session/{sessionId}` | `VerificationController.updateSession` | done |  |
| GET | `/v1/verification/session/{sessionId}` | `VerificationController.getSession` | done |  |
| POST | `/v1/verification/session/{sessionId}/code` | `VerificationController.requestVerificationCode` | done |  |
| PUT | `/v1/verification/session/{sessionId}/code` | `VerificationController.verifyCode` | done |  |

## Storage service routes

The reference implementation serves these from a separate storage service
(`signalapp/storage-service`). This server serves them itself, so clients
use the same URL for both. The list is generated from the storage service's
controllers with the same script. The group routes under `/v1/groups` that
are not listed are inherited from `/v2/groups` and served too.

| Method | Path | Java handler | Status | Notes |
|---|---|---|---|---|
| GET | `/v2/groups` | `GroupsController.getGroup` | done |  |
| GET | `/v2/groups/join/{inviteLinkPassword}` | `GroupsController.getGroupJoinInfo` | done |  |
| GET | `/v2/groups/joined_at_version` | `GroupsController.getJoinedAtVersion` | done |  |
| GET | `/v2/groups/logs/{fromVersion}` | `GroupsController.getGroupLogs` | done |  |
| GET | `/v2/groups/avatar/form` | `GroupsController.getAvatarUploadForm` | done | Hands out a form for `POST /cdn0`. |
| PUT | `/v2/groups` | `GroupsController.createGroup` | done |  |
| PATCH | `/v2/groups` | `GroupsController.modifyGroup` | done |  |
| GET | `/v2/groups/token` | `GroupsController.getToken` | done | The token key is derived from the zkgroup secret, so no calling server can check it yet. |
| GET | `/v1/groups` | `GroupsV1Controller.getGroup` | done |  |
| GET | `/v1/groups/logs/{fromVersion}` | `GroupsV1Controller.getGroupLogs` | done |  |
| PUT | `/v1/groups` | `GroupsV1Controller.createGroup` | done |  |
| PATCH | `/v1/groups` | `GroupsV1Controller.modifyGroup` | done |  |
| GET | `/v1/storage/manifest` | `StorageController.getManifest` | done |  |
| GET | `/v1/storage/manifest/version/{version}` | `StorageController.getManifest` | done |  |
| PUT | `/v1/storage` | `StorageController.write` | done | Writes are atomic, so a conflicting write with `clearAll` leaves the records untouched. |
| PUT | `/v1/storage/read` | `StorageController.read` | done |  |
| DELETE | `/v1/storage` | `StorageController.delete` | done |  |

## WebSocket endpoints

Clients upgrade these paths to a WebSocket. Requests from the client on the
main socket are routed like the HTTP routes above.

| Path | Status | Notes |
|---|---|---|
| `/v1/websocket/` | done | Main socket, authenticated or unidentified. |
| `/v1/websocket/provisioning/` | done | Used by a new device while it is being linked. |

## Requests sent by the server

The server sends these requests to clients over a WebSocket.

| Method | Path | Socket | Status | Notes |
|---|---|---|---|---|
| PUT | `/api/v1/message` | main | done | Delivers one `Envelope`. |
| PUT | `/api/v1/queue/empty` | main | done | Sent once stored messages are drained. |
| PUT | `/v1/address` | provisioning | done | Tells the new device its provisioning address. |
| PUT | `/v1/message` | provisioning | done | Relays the `ProvisionMessage`. |

## Routes specific to this server

| Method | Path | Status | Notes |
|---|---|---|---|
| GET | `/health` | done | Health check, fails if the database does not answer. |
| POST | `/cdn0` | done | Accepts avatar uploads with a form signed by `PUT /v1/profile` or `GET /v2/groups/avatar/form`. Stands in for the CDN that clients upload to. |
| GET | `/cdn0/{name}` | done | Serves uploaded files, such as `profiles/{id}` and `groups/{groupId}/{id}` avatars. |
| OPTIONS | `/cdn3/attachments` | done | Lists the supported tus extensions. |
| POST | `/cdn3/attachments` | done | Starts a tus upload of an attachment, authorized by the bearer token of an upload form. Supports creation with data and deferred lengths. |
| HEAD | `/cdn3/attachments/{key}` | done | Reports the offset of an upload, or the size of a finished attachment when sent without a token. |
| PATCH | `/cdn3/attachments/{key}` | done | Appends to an upload at the given offset. |
| GET | `/cdn3/attachments/{key}` | done | Serves finished attachments, with support for a single byte range. |
