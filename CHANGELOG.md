## 1.12.1 — 24 December 2026

**Fix: sign-in links work again.** The server binds a sign-in link to the client that asked for
it (PKCE, S256). 1.12.0 and earlier did not send the challenge, so `sendMagicLink` always failed
with `400 invalid_code_challenge`. Existing code keeps working without a change.

- `sendMagicLink` makes a verifier, keeps it in the session storage (key `<session key>:magic`,
  for 15 minutes after the last request) and sends its challenge. `signInWithMagicLink`,
  `handleMagicLinkRedirect` and `handleRedirect` send the verifier and remove it after the
  sign-in.
- New `signInWithMagicLinkCode(email:, code:)`: the six-digit code of the same email, for a link
  that was opened on another device.
- New optional `codeChallenge` / `codeVerifier` for apps that keep the verifier themselves
  (web backends). `createPkce()` is now also in `package:foxlogin/frontend/magic_link.dart`.
- A client that did not ask for the link gets `link_other_browser`: nobody is signed in and the
  link stays usable.

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `googleSignInUrl` / `oauthSignInUrl` always send `state` and an S256 `code_challenge`. The SDK
  makes them (or takes your `state`), keeps them 15 minutes in memory, and `handleRedirect` checks
  `state` and sends the verifier. `startSocialLink` keeps its `state` the same way.
- **Behaviour change:** a provider return that cannot be checked throws `invalid_state`, also
  after the app was restarted. To survive that, keep `state` and the verifier yourself
  (`createPkce()`) and pass `codeChallenge`, then `expectedState` and `codeVerifier`.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Everything since 0.11.0-beta.1, the first stable release since 0.9.0: native sign-in (Google
account sheet, Sign in with Apple), social account linking and email codes for unverified
social addresses, identifier changes with a strong factor, flexible sign-in identifiers (email,
phone or username), passkeys in apps (`publicKey` / `requestJson`), request authentication
(`FoxRequestAuth`) with the `foxlogin_shelf` and `foxlogin_flutter` packages (in `packages/`,
not published yet), frontend/server entry points, and the security fix fox-operations#3960
(`applicationId` required by default). Guest sign-up is removed.

### Server numbers in ids (`usr_eu1_…`)

- Newer servers put their number after the region in user ids (`usr_eu1_…` = server 1 of
  region `eu`). The region is the leading lowercase letters; trailing digits are ignored, so
  `usr_eu1_…`, `prt_eu1_…`, `fit_eu1_…` and `pk_live_eu1_…` route to region `EU`
  (`https://eu.auth.foxlogin.app`), exactly like the older `usr_eu_…`. Earlier versions did not
  recognise such an id and fell back to the `rgn` claim or the entry host.

### Identifier changes need a strong factor, no code to the old value

- An end user's email or phone add / change now has the steps `factor` then `new_code`; a
  delete or a username add / change has `factor` only. The server no longer sends a code to
  the old value, so the `old_code` step is no longer created.
- `submitOldCode` (frontend extension and `FoxLoginClient`) is `@Deprecated`: it still works,
  but only changes started before 2026-12-15 carry an `old_code` step.
- `updateProfile` changing an email, phone or username now fails with
  `409 identifier_change_2fa_required` (new `FoxErrorCodes.identifierChange2faRequired`),
  `details`: `field`, `factors`, `steps` (`["factor", "new_code"]`). It was
  `identifier_change_required`, which stays the Management API code (owner / admin changes,
  no 2FA).

### Removed: guest sign-up

- **Breaking**: `signUpAsGuest` is gone (the server no longer has `POST /v1/client/sign_up/guest`,
  operation `client.sign_up.guest`), and so are `FoxIdentifierSettings.guest` and
  `FoxErrorCodes.guestDisabled` (`guest_disabled`). A guest is now an ordinary username account
  your server creates with the secret key through the Management API `users.create`
  (`POST /v1/applications/{app_id}/users`, body `{username, password, country}`, no email or
  phone); the app then signs in with `signIn(identifier: username, password: ...)`. An
  `identifiers.guest` key from older servers is ignored, and `'guest'` stays a readable
  `Identifier.source` of older accounts.

### Unverified provider email, linked social accounts, Apple native only

- Redirect returns with `fox_status=email_code_required` / `social_link_ready` (with
  `fox_ticket`, `fox_region`) give `RedirectEmailCodeRequired` / `RedirectSocialLinkReady`
  (`GoogleRedirect.status`, `emailCodeRequired`, `socialLinkReady`); native sign-in gives
  `NativeEmailCodeRequired` (ticket and region). `fox_error=social_account_in_use` is not
  retryable.
- `startSocialEmailCode(ticket:, region:)` (`POST /v1/client/oauth/email_code/start`,
  `client.oauth.email_code.start`) → `FoxSocialEmailCodeSent` (masked email), and
  `finishSocialEmailCode(ticket:, code:, country:, region:)` (`POST /v1/client/oauth/email_code`,
  `client.oauth.email_code`) → `NativeSignInResult` (session, `mfa_required`, country or link
  required), both at the ticket's region.
- Signed-in user's social accounts (Bearer, fresh proof for changes):
  `listSocialAccounts()` → `List<FoxSocialAccount>`, `startSocialLink(provider:, redirectUri:,
  state:)` → `FoxSocialLinkStart` (`url`, `expiresIn`), `finishSocialLink(ticket:, region:)`,
  `linkSocialNative(provider:, idToken:, nonce:)` and `unlinkSocialAccount(provider:)`
  (operations `client.social_accounts.list|start|finish|native|delete`).
- `FoxAppConfig.appleNativeOnly` (`providers.apple.native_only`).
- `FoxErrorCodes.usernameReserved`, `socialAccountInUse`, `lastSignInMethod`,
  `appleNativeOnly`, `emailCodeRequired`.

### Native sign-in (Google account sheet, Sign in with Apple)

- `signInWithIdToken(provider:, idToken:, nonce:, country:, profile:, name:)` on `FoxSocial`
  (`POST /v1/client/oauth/native`, operation `client.oauth.native`): signs in with a Google or
  Apple ID token the app got on the device (Credential Manager's account sheet on Android,
  Sign in with Apple on iPhone and Mac), without a browser. Returns `NativeSignInCompleted`
  (the usual `SignInResult`), `NativeCountryRequired` (finish with `completeGoogleSignUp`) or
  `NativeLinkRequired` (ticket and region).
- `NativeNonce.create()` (`raw` for Fox Login, `hashed` = SHA-256 hex for the provider) and
  `NativeNonce.sha256Hex`.

### Added: request authentication and framework packages

- `FoxRequestAuth` (`package:foxlogin/server.dart`): reads a request's access token
  (`Authorization: Bearer`, else the `foxlogin_token` cookie), verifies it and throws
  `FoxLoginException` with the status to answer (`401 signed_out`, `invalid_token`,
  `wrong_application`, `403 requirements_pending`, `503` when the key set cannot be read);
  `FoxRequestAuth.errorBody`, `FoxRequestAuth.forbidden`, `FoxSessionClaims.hasRole`.
  No framework is imported: the base package's dependencies are unchanged.
- New packages in `packages/`, not part of the `foxlogin` package and not depended on by it:
  `foxlogin_shelf` (shelf middleware `requireAuth`, `optionalAuth`, `requireRole`,
  `request.foxUser`) and `foxlogin_flutter` (`FoxLoginProvider`, `FoxLoginScope`,
  `FoxAuthController`, `FoxAuthBuilder`, `FoxSignedIn`, `FoxSignedOut`).

### Security fix (fox-operations#3960): `applicationId` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`FoxTokenVerifier.verify` only compared the token's application when a caller explicitly
passed `applicationId`; the default accepted *any* application's token. A free account
could mint a token on its own application, set labels like `{"role": "admin"}` or a spoofed
`email`/`emailVerified`, and a victim backend that forgot to pass `applicationId` would
accept it: privilege escalation / account takeover across tenants. Fox Login's own servers
were not affected.

Breaking changes:

- `FoxTokenVerifier.verify` now throws `FoxLoginException` with code
  `FoxErrorCodes.missingApplicationId` (401) by default unless the caller passes
  `applicationId:` (recommended) or explicitly opts out with `multiApp: true` for a backend
  that deliberately serves more than one of its own applications and checks the token's
  `app`/`aud` claim itself.
- `FoxSessionClaims` has a new `aud` field identifying the application; `verify` checks
  `aud`, falling back to the legacy `app` claim for tokens signed before this change.

### Breaking changes (flexible sign-in identifiers)

- `FoxUser.email` is `String?`: an account may have only a phone number or a username.
- `signUp` returns `FoxSignUpResult` (`status`, `channel`, `result`) instead of nothing, and
  takes `email` / `phone` / `username` (at least one; `missing_identifier`, status 0) with an
  optional `password`. Labels can't be sent at sign-up (the server answers
  `400 labels_not_allowed`).
- `SignInResult` has a new case, `RequirementsRequired`: exhaustive `switch`es need it.
- `startSignUp`, `checkSignUpCode`, `completeSignUp`, `verifySignUp`, `startPasswordReset` and
  `confirmPasswordReset` take `email` or `phone` / `identifier` (named, no longer `required`).
- `FoxTokenVerifier.verify` refuses a token with a non-empty `req` claim (`403
  requirements_pending`).

### Added

- `FoxUser.phone`, `phoneVerified`, `username`, `identifiers` (`FoxIdentifier`), `frozen`,
  `identifierChange`. `FoxAppConfig.identifiers` (`FoxIdentifierSettings`: modes, `guest`,
  `defaultCallingCode`) and `smsSignIn`; field mode `on` is read as `optional`;
  `FoxCustomField.offSince`.
- `classifyIdentifier` (the server's sign-in box rule); `signIn(identifier:)` locates a phone
  number by `phone` and a username by `username`.
- `signUpAsGuest`, `sendSignInCode(identifier:)` + `verifySignInCode`,
  `locate(identifier:)`, password reset by identifier.
- Requirements: `RequirementsRequired` (`requirements`, `details`, `requirementsToken`,
  `expiresIn`), `pendingRequirements`, `completeRequirements()`; `getProfile` / `updateProfile`
  and the identifier calls use the requirements token while it is open.
- `package:foxlogin/frontend/identifiers.dart`: `listIdentifiers`, `startIdentifierChange`,
  `submitOldCode`, `passkeyOptionsForChange`, `submitFactor`, `confirmIdentifierChange`,
  `resendIdentifierChangeCode`, `cancelIdentifierChange`, `makeIdentifierPrimary`,
  `disputeIdentifierChange`, `restoreIdentifierDispute` (also on `FoxLoginClient`).
- `FoxErrorCodes` constants (`strong_factor_required`, `link_stale`, `requirements_pending`,
  `identifier_taken`, `identifier_change_required`, `last_identifier`, `required_identifier`,
  `identifiers_frozen`, `labels_not_allowed`, `guest_disabled`, `missing_identifier`,
  `plan_limit`, `custom_field_not_deletable`, `invalid_phone`, `invalid_username`).
- `FoxSessionClaims.phoneNumber`, `phoneNumberVerified`, `preferredUsername`, `req`.
- Not in this client-only package: the Management API parts (owner identifier endpoints,
  `setLabels`, `links.verify`, user search filters); use a server SDK.

### Other changes

- Frontend and server entry points. `package:foxlogin/frontend.dart` exports `FoxLoginFrontend`,
  the core client (sign-up, password and email-code sign-in, password reset, `verifyMfa`,
  tokens, profile, sign-out, locate / checks, discovery). Social sign-in, sign-in links,
  passkeys, two-factor setup and step-up, SMS sign-in, hosted pages and invitations are
  separate libraries of extension methods (`package:foxlogin/frontend/social.dart`,
  `magic_link.dart`, `passkeys.dart`, `mfa.dart`, `sms.dart`, `hosted.dart`,
  `invitations.dart`), so an app that does not import one does not carry it after
  compilation. `package:foxlogin/server.dart` (token verification) is the server side.
  `FoxLoginClient` (`package:foxlogin/foxlogin.dart`) keeps every method and is now
  `FoxLoginFrontend` plus all features. New: `handleMagicLinkRedirect` (sign-in links only)
  and a top-level `createPkce()`; the social library's `handleRedirect` handles social
  returns only, `FoxLoginClient.handleRedirect` still handles both.
- `FOXLOGIN_BASE_URL` environment variable (the deployment root, e.g.
  `https://api-staging.foxlogin.app`): without `baseUrl` / `discoveryUrl`, `FoxLoginClient` reads
  the discovery document there (region hosts from the document; its host is trusted). New
  `FoxTokenVerifier(discoveryUrl:, allowedHosts:)`; by default it reads `issuer` and `jwks_uris`
  from the document at `FOXLOGIN_BASE_URL` when `verify` gets no `jwksUrls` / `keys` / `issuer`
  (`jwksUrls` and `issuer` of `verify` are now nullable). Precedence: explicit option >
  `FOXLOGIN_BASE_URL` > built-in hosts. Read through `dart:io` only (skipped on the web). New
  exports `foxLoginBaseUrlEnv`, `foxLoginEnvBaseUrl()` and `foxLoginEnvironmentOverride` (tests).
- Passkeys in apps: `FoxPasskeyChallenge.publicKey` (the inner `publicKey` options) and
  `requestJson` (the same as a JSON string, the `requestJson` of Android Credential Manager).
  Native passkey APIs take these, not the `{"publicKey": ...}` of `options`. README: how to allow
  an Android or Apple app (`passkeys.android_apps`, `passkeys.apple_apps`, the app-links files).
- SDK contract 0.11, client additions: `signIn(identifier: ..., password: ...)` signs in with
  an email or, where the application's `sign_in.username` is on, a username (body
  `{identifier, password}`); `signIn(email: ...)` keeps sending `{email, password}`. Before
  signing in the SDK locates the region by `username` when the identifier has no `@` and
  `sign_in.username` is on (by `email` otherwise; the entry host when neither applies). New
  public `locate(email: | phone: | username:)` returning `FoxLocation` (`region`, `host`), and
  `FoxAppConfig.usernameSignIn`. New error codes pass through as `FoxLoginException.code`.
  The Management API calls of contract 0.11 (`tokens.verify`, `token_alg`,
  `sign_in.username` on update, `claimLink`) are not in this client-only package.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp`.
- New server-side token verification in `package:foxlogin/server.dart` (SDK contract 0.10,
  section 2): `FoxTokenVerifier.verify` checks Fox Login session tokens signed with **EdDSA**
  (Ed25519) or **ML-DSA-44** (FIPS 204, RFC 9964; JWK `kty: "AKP"`, `alg: "ML-DSA-44"`, `pub`).
  The key picked by the token's `kid` decides the algorithm; `none`, `HS256`, `RS256` and every
  other `alg` is refused. Checks `iss`, `exp`/`nbf` (60 s leeway), `sub` and optionally the
  application (`wrong_application`). Key sets are cached for an hour; an unknown `kid`
  refetches at most every 30 seconds. Also `FoxVerificationKey`, `FoxSessionClaims`,
  `FoxTokenVerifier.parseJwksKeys` and `FoxTokenVerifier.requireFreshAuth`
  (`step_up_required`). The client library (`package:foxlogin/foxlogin.dart`) is unchanged.
- Ed25519 uses the new dependency `cryptography` (^2.7.0). ML-DSA-44 uses a vendored, unedited
  copy of the MIT-licensed `pqcrypto` 0.4.5 ML-DSA code (`lib/src/third_party/pqcrypto`, with
  its license and an origin note): Dart has no platform ML-DSA. Tested with the RFC 9964
  example the other SDKs use, the example's seed-to-key derivation, and a signature made by
  BouncyCastle 1.87.

## 0.11.0-beta.1 — 2026-12-11

SDK contract 0.11: hosts and paths come from the discovery document. A pre-release: depend on
`^0.11.0-beta.1` to get it.

- The client reads `GET /.well-known/foxlogin-configuration` from the entry host on first use
  and sends every call where it says: region hosts (a region added later is used without an
  update; it now comes before the application's host map) and the method and path of every
  operation (a moved path is followed). The entry host itself is the document's host for the
  key's region unless `baseUrl` or `regionHosts` overrides it.
- Cached in memory and in `storage` for its `max-age`, then revalidated in the background with
  `If-None-Match`; a failed read (network, `5xx`, unknown `version`, a refused host) keeps the
  last good copy, else the built-in hosts and paths. Retries wait 30 seconds after a failure.
- Host check: only `https` hosts under `foxlogin.app`, the hosts of `baseUrl`, `discoveryUrl`
  and `regionHosts`, and new `allowedHosts` (`http` only for `localhost` / `127.0.0.1`).
- New `request(operationId, params:, query:, body:)` for any operation of the document,
  `operationUrl(...)` for pages, `discovery()` and `refreshDiscovery()`, and the exported
  `FoxDiscoveryDocument`, `FoxOperation`, `FoxRegionInfo`, `FoxHostPolicy` types. New
  constructor options `discoveryUrl`, `allowedHosts` and `clock` (tests).
- A region whose `status` is not `active` gets no new sign-ups (`signUp` / `startSignUp` go to
  the entry host).
- `oauthSignInUrl` / `googleSignInUrl` / `hostedSignInUrl` stay synchronous: they use the
  document copy held at that moment (the built-in path before the first read).

## 0.10.0-beta.1 — 2026-12-10

Client parts of SDK contract 0.10 (the JS SDK's 0.10.0). A pre-release: depend on
`^0.10.0-beta.1` to get it.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `baseUrl` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `accountHost()` for your own calls with `getToken()`.

- Sign-up in steps: `startSignUp(email:, country:)` (region of the country, follows one
  `wrong_region`), `checkSignUpCode(email:, code:)` and `completeSignUp(email:, code:, password:,
  name:, profile:)`.
- Password reset by link: `startPasswordReset(email:, redirectUrl:)` now resolves to the status
  (`code_sent` or `link_sent`) instead of `void`; `checkPasswordResetLink(token:)` and
  `confirmPasswordResetLink(token:, password:)` go to the region in the `prt_<region>_…` token.
- Step-up: `stepUp(password:)` or `stepUp(code:)` (exactly one) replaces the stored access token
  and its expiry, keeps the refresh token and returns `FoxStepUpResult` (`authTime`, `amr`,
  `mfa`).
- Invitations: `lookupInvitation(token:)` → `FoxInvitationInfo` and `acceptInvitation(token:,
  password:, name:, profile:)`, at the region in the `fit_<region>_…` token, following one
  `wrong_region`. Invitation labels may be strings or lists of strings.
- Social providers: `oauthSignInUrl(provider:, …)` for `google`, `microsoft`, `github` and
  `apple` (anything else throws `invalid_provider`, status 0, `details['field'] == 'provider'`);
  `googleSignInUrl` is now a shortcut for it.
- Sign-in links: `sendMagicLink(email:, redirectUri:)` and `signInWithMagicLink(token:, region:)`.
  `parseGoogleRedirect` reads `fox_magic` (`GoogleRedirect.magicToken`, `isMagicLink`; no state
  check for links). New `handleRedirect(uri, expectedState:)` finishes a social or link return
  and returns a sealed `FoxRedirectResult` (`RedirectCompleted`, `RedirectCountryRequired`,
  `RedirectProfileRequired`); a `fox_error` throws "The sign-in did not finish (…)." with
  `retryable` false for `access_denied` and `email_not_verified`.
- Two-factor: `MfaRequired.factors` / `MfaSetupRequired.factors` (`totp`, `sms`, `passkey`);
  `verifyMfa(…, factor: 'sms')`; `sendMfaSmsCode(mfaToken:)`; SMS two-factor with
  `setupSmsMfa(phone:, mfaToken:)`, `enableSmsMfa(code:, mfaToken:)` (finishes a waiting sign-in),
  `sendSmsMfaCode()` and `removeSmsMfa(code:)`.
- Passkeys: `startPasskeyRegistration`, `finishPasskeyRegistration`, `listPasskeys`,
  `renamePasskey`, `deletePasskey`, `startPasskeySignIn`, `finishPasskeySignIn`,
  `startPasskeyMfa`, `finishPasskeyMfa`. The SDK has no WebAuthn prompt: pass
  `FoxPasskeyChallenge.options` to the platform and its credential (a JSON map) back.
- Hosted pages: `FoxLoginClient.createPkce()` (S256), `hostedSignInUrl(redirectUri:, state:,
  codeChallenge:, page:, locale:)`, `exchangeHostedCode(code:, codeVerifier:, redirectUri:,
  region:)` at `POST /v1/client/hosted/token` on the `fox_region` host,
  `handleHostedRedirect(uri, state:, codeVerifier:, redirectUri:)` (a different state throws
  `invalid_state` and nothing is sent) and `hostedSignOutUrl(redirectUri:)`. The session id is
  now stored with the session.
- `FoxAppConfig`: `magicLinkSignIn`, `enabledProviders`, `signUpMode`, `passwordResetMethod`,
  `passkeysEnabled`, `passkeyRpId`.
- New dependency: `crypto` (SHA-256 for PKCE).
- **Labels are a string or a list of strings.** `FoxUser.labels` was `Map<String, String>` and
  is now `Map<String, dynamic>`, like `FoxInvitationInfo.labels`: each value is a `String` or a
  `List<String>` (a label group with `selection: multiple` holds a list). Before, a sign-in or
  a stored session whose user had a list-valued label threw a `TypeError`. New typed reads:
  `user.label(key)` and `user.labelValues(key)`. `FoxInvitationInfo.labels` now gives a
  `List<String>` for a list instead of a `List<dynamic>`. **Breaking:** code that needs a
  `Map<String, String>` from `user.labels`, or reads a label as a `String` when it is a list,
  must use `label` / `labelValues`; passing a `Map<String, String>` to the constructor and
  `String? v = user.labels[key]` still compile.

## 0.9.0 — 2026-12-04

This release brings the JS SDK's 0.7.0, 0.8.0 and 0.9.0 together.

- Two-factor: `setupTotp()`, `enableTotp(code:)`, `disableTotp(code:)` (with the session's
  access token). Sign-in can return the new `MfaSetupRequired(mfaToken)` (application policy
  "required"); `setupTotp(mfaToken:)` and `enableTotp(code:, mfaToken:)` then finish the
  sign-in and store the session (`FoxTotpEnabled.user`). `recoveryCodes` is empty when the
  application turned them off. **Note:** `SignInResult` is sealed, so exhaustive `switch`es
  need a `MfaSetupRequired` case.
- Google: `parseGoogleRedirect` reads `fox_status=profile_required` —
  `GoogleRedirect.profileRequired`, `fields` (from `fox_fields`) and `country` (from
  `fox_country`, `null` when the user must choose). `completeGoogleSignUp` takes `profile`, and
  `country` is optional; a malformed `phone` in `profile` throws `invalid_field` (status 0)
  before sending.
- `checkIp()`: the visitor's IP country and whether the application allows sign-up and sign-in
  from there (`FoxIpCheck`). The server refuses with `ip_country_not_allowed` (403).
- `sendSmsCode(phone:)` and `signInWithSms(phone:, code:)`: passwordless sign-in with an SMS
  code, sent to the region of the user with that phone number (`/v1/client/locate` by phone,
  cached). A malformed number throws `invalid_field` (status 0) before sending.

## 0.6.0 — 2026-12-04

This SDK skipped 0.5.0; this release brings the JS SDK's 0.5.0 and 0.6.0 together.

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (from the application's map in `getAppConfig().regions`; on a `wrong_region`
  answer it retries once at the region the server names); `signIn`, `verifySignUp`, email codes
  and password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile calls go
  to the session's region; Google codes are exchanged at `fox_region`
  (`GoogleRedirect.region`, `exchangeGoogleCode(code, region:)`). New
  `regionForCountry(country)`, the `regionHosts` constructor option and `FoxAppConfig.regions`.
  `getAppConfig()` is cached (a failed fetch is tried again).
- `getProfile()` and `updateProfile(name:, profile:)`: the signed-in user reads and changes
  their own details (only fields the application marks "user can edit"); `signed_out` (401)
  when nobody is signed in. The stored user is updated and `changes` fires.
- `isValidEmail`, `isValidPhone`, `normalizePhone` and `isValidUsername` (international phone
  numbers with the country code) and `checkAvailability(field:, value:)` for usernames and
  phone numbers. `signUp` rejects a malformed email (`invalid_email`) or phone
  (`invalid_field`) with status 0 before sending.

## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInUrl(redirectUri:, state:, country:)`, `parseGoogleRedirect(uri,
  expectedState:)` (reads `fox_code`, `fox_status=country_required` + `fox_ticket` or
  `fox_error`, and checks the state), `exchangeGoogleCode(code)` (returns `SignInSuccess` or
  `MfaRequired`) and `completeGoogleSignUp(ticket:, country:)`. Works the same with Fox Login's
  Google app and with an application's own Google app.
- `getAppConfig()` returns a `FoxAppConfig` with the application's sign-in methods, providers
  and user fields (`fieldMode(key)`); `signUp` takes `profile` with the values of those fields
  and `FoxUser.profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginException`; `details['field']` names the field.
- Fix: sessions are read from the API's `{"user": {...}, ...tokens}` shape (the user used to be
  read from the top level of the response).
- Source formatted with the current `dart format`, so the CI format check passes again.

## 0.3.1

- README: the SDK takes only the publishable key; secret keys (`sk_live_…`) and organization
  API keys (`fk_live_…`) belong on the server.
- Package metadata points to the real repository and homepage.

## 0.3.0

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now
  return `Future<SignInResult>`, a sealed class: `SignInSuccess(user)` (session stored) or
  `MfaRequired(mfaToken)` (nothing stored).
- `verifyMfa({mfaToken, code})` completes a sign-in for users with two-factor authentication.
- `sendSignInCode({email})` / `signInWithCode({email, code})` (passwordless sign-in with an
  emailed code) and `startPasswordReset({email})` / `confirmPasswordReset({email, code,
  password})`.

## 0.1.0

- Initial release: `FoxLoginClient` with `signUp`, `verifySignUp`, `signIn`, `refresh`,
  `signOut` and `getToken`.
- Region resolved from the publishable key (`pk_live_<region>_…`), with a `baseUrl` override.
- Single-flight token refresh shared by concurrent `getToken()` callers.
- `changes` stream of `AuthState` (`SignedIn` / `SignedOut`).
- Pluggable `SessionStorage` (in-memory default).
- `FoxLoginException` with `status`, `code`, `message`, `retryable`, `retryAfter`, `region`,
  `details`.
