# foxlogin

Official [Fox Login](https://foxlogin.app) client SDK for Dart and Flutter — sign up, sign in,
passkeys, hosted pages, session refresh and an observable auth state. Pure Dart: works in Flutter, on the web and on the
server.

## Install

```yaml
dependencies:
  foxlogin: ^1.12.1
```

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

An AI agent can start without any key: the MCP server at `https://api.foxlogin.app/mcp`
(tool `create_account`) opens an account, and a person claims it later in the dashboard.

## Two entry points: frontend and server

The import says which side code is for:

| Import | What | Key |
|---|---|---|
| `package:foxlogin/frontend.dart` | `FoxLoginFrontend`, the core app client: configuration, sign-up (one call and in steps), password and email-code sign-in, password reset, `verifyMfa` with a code, tokens and refresh, profile, sign-out, `locate` / `checkAvailability` / `checkIp`, discovery and `request` | publishable key (`pk_live_…`) |
| `package:foxlogin/server.dart` | `FoxTokenVerifier`: verify session tokens on your backend | public keys only |
| `package:foxlogin/foxlogin.dart` | `FoxLoginClient`: the frontend with every feature as a method (as before) | publishable key |

Each frontend feature is its own library of extension methods on `FoxLoginFrontend`. An app
that does not import a feature does not carry its code after compilation (`dart compile`,
Flutter release builds and dart2js drop what is not reachable):

| Import | Feature |
|---|---|
| `package:foxlogin/frontend/social.dart` | Google, Microsoft, GitHub, Apple: `oauthSignInUrl`, `googleSignInUrl`, `handleRedirect` (social returns only), `exchangeGoogleCode`, `completeGoogleSignUp`, `parseGoogleRedirect` |
| `package:foxlogin/frontend/magic_link.dart` | sign-in links: `sendMagicLink`, `signInWithMagicLink`, `signInWithMagicLinkCode`, `handleMagicLinkRedirect`, `createPkce()` |
| `package:foxlogin/frontend/passkeys.dart` | passkeys: registration, list / rename / delete, passkey sign-in, passkey as second factor |
| `package:foxlogin/frontend/mfa.dart` | authenticator app (TOTP), SMS second factor, `stepUp` |
| `package:foxlogin/frontend/sms.dart` | sign-in with an SMS code: `sendSmsCode`, `signInWithSms` |
| `package:foxlogin/frontend/hosted.dart` | hosted pages: `createPkce()`, `hostedSignInUrl`, `handleHostedRedirect`, `exchangeHostedCode`, `hostedSignOutUrl` |
| `package:foxlogin/frontend/invitations.dart` | invitation links: `lookupInvitation`, `acceptInvitation` |

```dart
// Frontend (Flutter app): the core plus only the features you use.
import 'package:foxlogin/frontend.dart';
import 'package:foxlogin/frontend/social.dart';

final fox = FoxLoginFrontend(publishableKey: 'pk_live_eu_...');
await fox.signIn(email: 'a@b.com', password: 'secret12');
final url = fox.oauthSignInUrl(provider: 'github', redirectUri: 'myapp://auth');
// back on myapp://auth:
final result = await fox.handleRedirect(Uri.parse(returnedUrl));
```

```dart
// Server (your backend): verify the token the app sends.
import 'package:foxlogin/server.dart';

final verifier = FoxTokenVerifier();
final claims = await verifier.verify(bearerToken);
print(claims.sub);
```

`FoxLoginClient` from `package:foxlogin/foxlogin.dart` stays and keeps every method; it is
`FoxLoginFrontend` plus all features. Its `handleRedirect` handles both social returns and
sign-in links; with the feature libraries, the social `handleRedirect` returns `null` for a
sign-in link and `handleMagicLinkRedirect` handles it. This SDK has no Management API client:
use a server SDK for that (in their naming, `FoxLoginServer`).

`state` and PKCE are mandatory. The SDK makes and keeps them in memory, which suits one user per
client. A server keeps them per visitor: `final pkce = createPkce();`, pass `state` and
`codeChallenge: pkce.challenge` to the URL, then `expectedState` and `codeVerifier: pkce.verifier`
to `handleRedirect`.

## Quick start

```dart
import 'package:foxlogin/foxlogin.dart';

final fox = FoxLoginClient(publishableKey: 'pk_live_eu_...');

// Region (eu, tr, ...) is read from the publishable key — you never pass it.

await fox.signUp(email: 'a@b.com', password: 'secret12', country: 'DE');
// Always resolves (also when the address already has an account); check email for a code.

switch (await fox.verifySignUp(email: 'a@b.com', code: '123456')) {
  case SignInSuccess(user: final user):
    print('signed in as ${user.email}');
  case MfaRequired(mfaToken: final mfaToken):
    // ask the user for their authenticator app's 6-digit code, then:
    final user = await fox.verifyMfa(mfaToken: mfaToken, code: '123456');
    print('signed in as ${user.email} after MFA');
  case MfaSetupRequired(mfaToken: final mfaToken):
    // the application requires 2FA: see "Two-factor authentication" below
    await fox.setupTotp(mfaToken: mfaToken);
  case RequirementsRequired():
    // the account owes something first: see "Requirements" below
    await fox.completeRequirements();
}

// `signIn`, `verifySignUp`, `signInWithCode`, `signInWithSms` and `confirmPasswordReset` all
// resolve to a `SignInResult`: `SignInSuccess(user)` (the session is stored),
// `MfaRequired(mfaToken)` (nothing is stored — ask the user for their code and call
// `verifyMfa`) or `MfaSetupRequired(mfaToken)` (the application requires 2FA and the user
// has none yet — `setupTotp` + `enableTotp` with the token).
await fox.signIn(email: 'a@b.com', password: 'secret12');

// Send this as `Authorization: Bearer <token>` to your backend. Refreshes
// automatically when it has under 60s left; concurrent callers share one refresh.
final token = await fox.getToken();

fox.changes.listen((state) {
  switch (state) {
    case SignedIn(user: final user):
      print('signed in as ${user.email}');
    case SignedOut():
      print('signed out');
  }
});

await fox.signOut();
```

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the
region the account lives in (`await fox.accountHost()` names its host). Your code is the same
for every user.

### Sign in with a username

When the application lets users sign in with their username (dashboard: the `username` user
field on and `sign_in.username`; `(await fox.getAppConfig()).usernameSignIn`), pass what the user
typed as `identifier`: an email or a username.

```dart
await fox.signIn(identifier: 'ece_k', password: password); // or 'ece@anka.com.tr'
final where = await fox.locate(username: 'ece_k');       // region and host of that user
```

The SDK finds the user's region first (`locate` by `email` when the identifier has an `@`, by
`username` when `usernameSignIn` is on) and sends `{identifier, password}` there. A wrong or
unknown username fails like a wrong password (`invalid_credentials`, 401).
`signIn(email: ..., password: ...)` keeps working unchanged.

### Email, phone number or username (flexible sign-in identifiers)

An application can let people sign up and sign in with an email address, a phone number (E.164)
or a username — the email may be absent. `getAppConfig().identifiers` says which kinds are on
(`email` / `phone` / `username`: `off`, `optional`, `required`) and the `defaultCallingCode`
the sign-in box puts in front of a national number.

```dart
// One sign-in box: email, phone number or username, read like the server reads it.
await fox.signIn(identifier: '0532 123 45 67', password: pw); // a phone with defaultCallingCode '90'
classifyIdentifier('0532 123 45 67', defaultCallingCode: '90'); // FoxIdentifierKind(phone, +905321234567)

// Sign up with any identifier (at least one):
final r = await fox.signUp(phone: '+905321234567', password: pw, country: 'TR');
if (r.verificationSent) {                 // a code went to r.channel ('email' or 'phone')
  await fox.verifySignUp(phone: '+905321234567', code: code);
}
final u = await fox.signUp(username: 'ada', password: pw, country: 'DE'); // username only:
print(u.result);                          // signed in at once (a SignInResult)

// A one-time code by email or SMS, by what the identifier is:
await fox.sendSignInCode(identifier: '+905321234567');
await fox.verifySignInCode(identifier: '+905321234567', code: code);
await fox.startPasswordReset(identifier: '+905321234567'); // an SMS code for a phone
await fox.locate(identifier: 'ada');
```

`FoxUser.email` is nullable now; `phone`, `phoneVerified`, `username` and `identifiers`
(`FoxIdentifier`: `id`, `kind`, `value`, `verified`, `verifiedAt`, `primary`, `source`,
`state`) are read when sent. Labels can't be picked at sign-up any more (the server answers
`400 labels_not_allowed`): to let users choose a label, show the choices in your app and have
your backend set it with the secret key (a server SDK's `setLabels`).

### Requirements

A right password can still leave the account owing something: missing required fields
(`data_required`, `details['fields']`), an identifier to add or verify
(`verification_required`, `details['identifiers']`, `details['verify']`) or 2FA to set up
(`mfa_setup_required`). Then the result is `RequirementsRequired`: nobody is signed in, and the
client keeps the restricted `requirementsToken` for `getProfile`, `updateProfile`, the
identifier calls and `completeRequirements`. Any other call, and every server verifier, answers
`403 requirements_pending`.

```dart
final r = await fox.signIn(identifier: 'ada', password: pw);
if (r is RequirementsRequired) {
  if (r.dataRequired) await fox.updateProfile(profile: {'team': 'blue'});
  final next = await fox.completeRequirements(); // SignInSuccess, or RequirementsRequired again
}
```

### Managing identifiers

`package:foxlogin/frontend/identifiers.dart` (also methods of `FoxLoginClient`): add, change or
delete an email, phone or username. Every change needs a strong factor enrolled (authenticator
app, passkey or recovery codes) — else `403 strong_factor_required` with `details['factors']`;
SMS and email codes never count. Email or phone add/change: `factor` then `new_code` (the code
sent to the new value); delete or username: `factor` only. No code goes to the old value. Exempt
(`new_code` only, nothing for a username): the first email or phone of an account with no
verified channel, or a kind the application requires and the account lacks.

```dart
final list = await fox.listIdentifiers();      // identifiers, factors, frozen
final c = await fox.startIdentifierChange(
    action: 'change', kind: 'email', identifierId: 'idn_…', value: 'new@example.com');
// c.pendingSteps: factor, new_code
await fox.submitFactor(c.id, totp: totpCode);   // or recoveryCode, or passkeyOptionsForChange + passkeyToken/credential
await fox.confirmIdentifierChange(c.id, code: codeFromNewAddress);
await fox.makeIdentifierPrimary('idn_…');
// From the "this wasn't me" notice link (no sign-in):
await fox.disputeIdentifierChange(token: token);
```

Errors (`FoxErrorCodes`): `strong_factor_required` (403), `identifiers_frozen` (423),
`identifier_taken`, `last_identifier`, `required_identifier`, `identifier_change_2fa_required`
(409), `plan_limit` (402), `link_stale` (410), `requirements_pending` (403),
`labels_not_allowed`, `missing_identifier`, `invalid_phone`, `invalid_username` (400),
`custom_field_not_deletable` (422). `updateProfile` can't change an
email, phone or username: `409 identifier_change_2fa_required` with `details` `field`, `factors`
(the strong factors the account has; empty means set one up first) and `steps` (`factor`,
`new_code`). `identifier_change_required` (409) is the Management API code (an application
owner changes identifiers directly, no codes or 2FA).

`submitOldCode` is deprecated: only identifier changes started before 2026-12-15 carry an
`old_code` step.

### Check input before sending

```dart
isValidEmail('ayse@anka.com.tr');      // true
normalizePhone('+90 532 123 45 67');   // '+905321234567' (the country code is required)
isValidPhone('0532 123 45 67');        // false
isValidUsername('ece_k');              // true
final r = await fox.checkAvailability(field: 'username', value: 'ece');
print(r.available);
```

`checkAvailability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `signUp` throws `invalid_email` / `invalid_field` (status 0) for a
malformed email or phone before sending anything.

### Users edit their profile

```dart
final me = await fox.getProfile();
await fox.updateProfile(name: 'Ece', profile: {'username': 'ece'}); // only "user can edit" fields
```

### Passwordless sign-in and password reset

```dart
await fox.sendSignInCode(email: 'a@b.com'); // always resolves
switch (await fox.signInWithCode(email: 'a@b.com', code: '123456')) {
  case SignInSuccess(user: final user):
    print('signed in as ${user.email}');
  case MfaRequired(mfaToken: final mfaToken):
    await fox.verifyMfa(mfaToken: mfaToken, code: '123456');
  case MfaSetupRequired():
    break; // see "Two-factor authentication"
  case RequirementsRequired():
    break; // see "Requirements"
}

await fox.startPasswordReset(email: 'a@b.com'); // 'code_sent', also for unknown addresses
await fox.confirmPasswordReset(
  email: 'a@b.com',
  code: '654321',
  password: 'new-password',
); // ends all other sessions
```

### Sign-up in steps

Email first, then the code, then the password — on separate screens. `signUp` + `verifySignUp`
keep working; use either.

```dart
await fox.startSignUp(email: 'a@b.com', country: 'TR');     // 'verification_sent'
await fox.checkSignUpCode(email: 'a@b.com', code: '123456'); // 'code_valid', or throws invalid_code
final r = await fox.completeSignUp(
  email: 'a@b.com',
  code: '123456',
  password: 'secret12',
  profile: {'username': 'ayse'},
); // a SignInResult, like signIn
```

### Password reset by link

When the application's reset method is `link` (`getAppConfig().passwordResetMethod`), the email
holds a link to your reset page with a `prt_…` token:

```dart
await fox.startPasswordReset(email: 'a@b.com', redirectUrl: 'https://app.example/reset');
// On the reset page, with the token from the link:
await fox.checkPasswordResetLink(token: token);                  // 'valid', or throws
await fox.confirmPasswordResetLink(token: token, password: 'new-password'); // signs in
```

### Sign-in links

```dart
await fox.sendMagicLink(email: 'a@b.com', redirectUri: 'myapp://auth'); // 'link_sent'
// The link opens myapp://auth?fox_magic=…&fox_region=…; handleRedirect signs in (below).
```

A link works once, for 15 minutes, and only for the client that asked for it (PKCE). The SDK
makes a random verifier, keeps it in the session storage and sends its SHA-256; the sign-in
sends the verifier. Give the client a [storage that survives a restart](#session-storage),
because the system may close your app while the user reads the email.

**The email was opened on another device.** Opening the link there throws
`FoxLoginException` with the code `link_other_browser`: nobody is signed in and the link stays
usable. The same email has a six-digit code; let the user type it into the app that asked:

```dart
await fox.signInWithMagicLinkCode(email: 'a@b.com', code: '482913'); // a SignInResult
```

It throws `magic_link_not_started` (nothing is sent) when this client asked for no link in the
last 15 minutes, and `invalid_code` for a wrong code.

**On a web backend** one process serves many visitors, so do not let the client keep the
verifier: one client must never be shared by several visitors for this. Make the pair yourself
and keep the verifier in the visitor's own server-side session:

```dart
final pkce = createPkce();
session['magic_verifier'] = pkce.verifier; // this visitor's session
await fox.sendMagicLink(
    email: email, redirectUri: callback, codeChallenge: pkce.challenge);
// on the callback, for the same visitor:
final result = await fox.handleMagicLinkRedirect(requestUri,
    codeVerifier: session['magic_verifier']);
```

### Social sign-in and the redirect handler

`oauthSignInUrl` starts Google, Microsoft, GitHub or Apple sign-in (any other name throws
`invalid_provider`, status 0). `handleRedirect` reads the return — of a social sign-in or of a
sign-in link — and finishes what it can:

```dart
final state = randomState(); // any unguessable string
final returned = await FlutterWebAuth2.authenticate(
  url: fox.oauthSignInUrl(provider: 'github', redirectUri: 'myapp://auth', state: state),
  callbackUrlScheme: 'myapp',
);
switch (await fox.handleRedirect(Uri.parse(returned), expectedState: state)) {
  case RedirectCompleted(result: final result):
    print(result); // SignInSuccess, MfaRequired or MfaSetupRequired
  case RedirectCountryRequired(ticket: final ticket):
    await fox.completeGoogleSignUp(ticket: ticket, country: 'TR'); // ask the user
  case RedirectProfileRequired(:final ticket, :final fields, :final country):
    await fox.completeGoogleSignUp(
        ticket: ticket, country: country ?? 'TR', profile: {'username': 'ada'});
  case RedirectEmailCodeRequired(:final ticket, :final region):
    // The provider did not verify the email: prove it with an emailed code.
    final sent = await fox.startSocialEmailCode(ticket: ticket, region: region);
    print('Code sent to ${sent.email}'); // masked, e.g. e•••@example.com
    await fox.finishSocialEmailCode(ticket: ticket, code: '123456', region: region);
  case RedirectSocialLinkReady(:final ticket, :final region):
    await fox.finishSocialLink(ticket: ticket, region: region); // see below
  case null:
    break; // not a Fox Login return
}
```

A `fox_error` return throws `FoxLoginException` with that code and the message "The sign-in did
not finish (…)."; `retryable` is false for `access_denied`, `email_not_verified` and
`social_account_in_use`. Sign-in links carry no `state`; they are checked with the verifier
`sendMagicLink` kept instead.

When the provider gave an email it has not verified, the return (or `signInWithIdToken`, as
`NativeEmailCodeRequired`) asks for a code: `startSocialEmailCode` emails six digits (10
minutes, 5 tries, at most 3 codes per 15-minute ticket) and `finishSocialEmailCode(ticket:,
code:, country:, region:)` answers like native sign-in — `NativeSignInCompleted`,
`NativeCountryRequired` (finish with `completeGoogleSignUp`) or `NativeLinkRequired`. A
wrong code, or a wrong or expired ticket, throws `invalid_code`. Both calls go to the
ticket's region.

`FoxAppConfig.appleNativeOnly` is true when Apple sign-in works only in the app's iOS build:
hide the Apple button on web pages and use `signInWithIdToken` (the web URL answers
`apple_native_only`).

#### Linked social accounts

A signed-in user can see, link and unlink social accounts. Linking and unlinking need a
fresh proof: otherwise `reauthentication_required` (403, `details['factors']`); call
`stepUp` / `stepUpWithPasskey` and try again.

```dart
final accounts = await fox.listSocialAccounts(); // provider, email, linkedAt, lastUsedAt
final start = await fox.startSocialLink(
    provider: 'github', redirectUri: 'myapp://link', state: state);
// open start.url (valid start.expiresIn seconds); the return is RedirectSocialLinkReady
final linked = await fox.finishSocialLink(ticket: ticket, region: region);
// on the device, with an ID token (google or apple):
await fox.linkSocialNative(provider: 'apple', idToken: idToken, nonce: nonce.raw);
await fox.unlinkSocialAccount(provider: 'github');
```

`social_account_in_use` (409): that provider account belongs to another user.
`last_sign_in_method` (409): the account has no other way to sign in, so it stays linked.

### Hosted pages

Fox Login can show the sign-in, sign-up and reset pages itself. Send the user there with a
`state` and a PKCE challenge, and exchange the returned code:

```dart
final pkce = FoxLoginClient.createPkce();
final state = randomState();
final returned = await FlutterWebAuth2.authenticate(
  url: fox.hostedSignInUrl(
      redirectUri: 'myapp://auth', state: state, codeChallenge: pkce.challenge),
  callbackUrlScheme: 'myapp',
); // page: 'sign-up' or 'reset-password', locale: 'en' | 'tr' | 'de'
final result = await fox.handleHostedRedirect(Uri.parse(returned),
    state: state, codeVerifier: pkce.verifier, redirectUri: 'myapp://auth');
// A different state throws invalid_state and nothing is sent. The code is exchanged at
// POST /v1/client/hosted/token on the host of the returned fox_region.

// Hosted sign-out for the current session (null when signed out):
final out = await fox.hostedSignOutUrl(redirectUri: 'myapp://signed-out');
// After the browser returns, call fox.signOut() to forget the session locally.
```

### Invitations

An invited user opens your page with `fox_invitation=fit_…`:

```dart
final invite = await fox.lookupInvitation(token: token); // changes nothing
print('${invite.inviterName} invited ${invite.email} to ${invite.applicationName}');
final r = await fox.acceptInvitation(
  token: token,
  password: invite.passwordRequired ? 'secret12' : null,
); // creates the account and signs in
```

Both calls go to the region in the token and follow one `wrong_region` answer.

### Confirm it is you (step-up)

Your backend can ask for a recent sign-in before a sensitive action (`403 step_up_required`,
`details['factor']` `password` or `mfa`). The user confirms, the SDK stores a fresh access
token (the refresh token stays), and the call is sent again:

```dart
try {
  await callMyBackend(await fox.getToken());
} on MyBackendStepUp catch (e) {
  final r = e.factor == 'mfa'
      ? await fox.stepUp(code: '123456')
      : await fox.stepUp(password: password);
  print(r.amr); // e.g. ['pwd'] or ['otp']
  await callMyBackend(await fox.getToken());
}
```

Give exactly one of `password` and `code` (otherwise `invalid_field`, status 0).

### Passkeys

Dart has no passkey prompt of its own. `FoxPasskeyChallenge.options` is WebAuthn's JSON form,
`{"publicKey": {...}}`, for a browser. Native passkey APIs — a Flutter passkeys plugin, Android
Credential Manager or Apple AuthenticationServices — take the inner options:
`FoxPasskeyChallenge.publicKey` (a map) or `requestJson` (the string Credential Manager takes).
Pass the credential the API returns as a JSON map.

In an app, allow the app first: in the dashboard (Login settings › Passkeys) choose Android
and/or Apple and add the app (package name and signing-certificate SHA-256 fingerprints;
Team ID and bundle ID), then publish the files `GET /v1/applications/{app_id}/passkeys/app-links`
gives (`/.well-known/assetlinks.json`, `/.well-known/apple-app-site-association`) on the passkey
domain, and add the `webcredentials:<rp_id>` associated domain to the Apple app.

```dart
// Add a passkey for the signed-in user:
final c = await fox.startPasskeyRegistration();
final credential = await myPlatformCreate(c.publicKey); // Map<String, dynamic>
await fox.finishPasskeyRegistration(passkeyToken: c.passkeyToken, credential: credential);

final passkeys = await fox.listPasskeys();
await fox.renamePasskey(id: passkeys.first.id, name: 'Work laptop');
await fox.deletePasskey(id: passkeys.first.id);

// Sign in with a passkey (no email needed):
final s = await fox.startPasskeySignIn();
final r = await fox.finishPasskeySignIn(
    passkeyToken: s.passkeyToken, credential: await myPlatformGet(s.publicKey));

// A passkey as the second factor (MfaRequired.factors contains 'passkey'):
final m = await fox.startPasskeyMfa(mfaToken: mfaToken);
await fox.finishPasskeyMfa(
    mfaToken: mfaToken, passkeyToken: m.passkeyToken, credential: await myPlatformGet(m.publicKey));
```

### Sign in with Google

```dart
// Open the start URL in a browser (e.g. flutter_web_auth_2). The redirect URI must be listed
// under Redirect URLs in the dashboard.
final state = randomState(); // any unguessable string
final returned = await FlutterWebAuth2.authenticate(
  url: fox.googleSignInUrl(redirectUri: 'myapp://auth', state: state),
  callbackUrlScheme: 'myapp',
);

final r = parseGoogleRedirect(Uri.parse(returned), expectedState: state);
if (r == null) return;                          // not a Fox Login return
if (r.error != null) throw Exception(r.error);  // e.g. "access_denied"
final SignInResult result;
if (r.countryRequired) {
  result = await fox.completeGoogleSignUp(ticket: r.ticket!, country: 'TR'); // ask the user
} else if (r.profileRequired) {
  // The application requires fields Google doesn't give (r.fields, e.g. ['username']).
  // Ask for them (and the country when r.country is null); fix errors and send again.
  result = await fox.completeGoogleSignUp(
    ticket: r.ticket!,
    country: r.country ?? 'TR',
    profile: {'username': 'ada'},
  );
} else {
  result = await fox.exchangeGoogleCode(r.code!, region: r.region); // any SignInResult
}
```

`completeGoogleSignUp` throws `invalid_field` (status 0) for a malformed `phone` in `profile`
before sending; `missing_field` / `invalid_field` / `field_taken` from the server can be fixed
and sent again with the same ticket.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```dart
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
await fox.sendSmsCode(phone: '+905321234567'); // always resolves
final r = await fox.signInWithSms(phone: '+905321234567', code: '123456');
```

The number needs the country code; a malformed one throws `invalid_field` (status 0) before
anything is sent. The code is sent from, and checked at, the region of the user with that
number.

### Only some countries (IP check)

```dart
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
final ip = await fox.checkIp(); // country: 'US', signUpAllowed: false, signInAllowed: true, ipCheck: true
if (!ip.signUpAllowed) showMessage('Sign-up is not available in your country.');
// The server refuses anyway with FoxLoginException code 'ip_country_not_allowed' (403).
```

### Two-factor authentication

```dart
// The signed-in user turns 2FA on in their settings:
final setup = await fox.setupTotp();                  // show setup.otpauthUrl as a QR code
final enabled = await fox.enableTotp(code: '123456'); // first code from the app
print(enabled.recoveryCodes);                         // show them once
await fox.disableTotp(code: '654321');

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
final r = await fox.signIn(email: email, password: password);
if (r is MfaSetupRequired) {
  final setup = await fox.setupTotp(mfaToken: r.mfaToken);
  final done = await fox.enableTotp(code: '123456', mfaToken: r.mfaToken); // signed in
  print(done.user!.email);
}
```

`recoveryCodes` is empty when the application turned recovery codes off.

`MfaRequired.factors` and `MfaSetupRequired.factors` list the factors the user can use (`totp`,
`sms`, `passkey`). Two-factor by SMS:

```dart
// During a sign-in with 'sms' in r.factors:
await fox.sendMfaSmsCode(mfaToken: r.mfaToken);
await fox.verifyMfa(mfaToken: r.mfaToken, code: '123456', factor: 'sms');

// Set it up (signed in, or with the mfaToken of MfaSetupRequired):
await fox.setupSmsMfa(phone: '+905321234567');
await fox.enableSmsMfa(code: '123456');
await fox.sendSmsMfaCode();            // a fresh code, e.g. before stepUp or removeSmsMfa
await fox.removeSmsMfa(code: '123456');
```

### Sign-up fields

```dart
final app = await fox.getAppConfig(); // sign-in methods, providers and user fields
// app.fieldMode('username') == 'required' -> show a required username input
await fox.signUp(email: email, password: password, country: 'TR',
    profile: {'username': 'ayse', 'plan': 'pro'});
```

`getAppConfig()` also tells which providers are on (`enabledProviders`), whether sign-in links
(`magicLinkSignIn`) and passkeys (`passkeysEnabled`) are on, whether sign-up is `public` or
`invitation_only` (`signUpMode`) and whether a reset sends a `code` or a `link`
(`passwordResetMethod`).

A missing or invalid field throws `FoxLoginException` with code `missing_field` /
`invalid_field` (400) or `field_taken` (409); `e.details['field']` names the field. A sign-in
method that is off answers `method_disabled` (403). `FoxUser.profile` holds the field values.

### Session storage

By default the session lives in memory only (gone on restart). Pass your own
`SessionStorage` to persist it — e.g. with `flutter_secure_storage`:

```dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:foxlogin/foxlogin.dart';

class SecureSessionStorage implements SessionStorage {
  final _storage = const FlutterSecureStorage();

  @override
  Future<String?> get(String key) => _storage.read(key: key);

  @override
  Future<void> set(String key, String value) =>
      _storage.write(key: key, value: value);

  @override
  Future<void> remove(String key) => _storage.delete(key: key);
}

final fox = FoxLoginClient(
  publishableKey: 'pk_live_eu_...',
  storage: SecureSessionStorage(),
);
```

`flutter_secure_storage` is **not** a dependency of this package — add it yourself only if you
use this adapter.

### Errors

Every failing call throws `FoxLoginException` with `status`, `code`, `message`, `retryable`,
`retryAfter` (seconds, from `Retry-After`), `region` and `details`:

```dart
try {
  await fox.signIn(email: email, password: password);
} on FoxLoginException catch (e) {
  if (e.retryable && e.retryAfter != null) {
    // back off for e.retryAfter seconds
  }
}
```

### Hosts and paths (discovery)

The client does not hard-code where an operation lives. On first use it reads the deployment's
discovery document, `GET /.well-known/foxlogin-configuration` on the entry host (the host of the
publishable key's region, or `baseUrl`), and sends every call where the document says: the
host of each region and the method and path of each operation. Regions and paths Fox Login adds
after this package was released are used without an update.

- The document is cached in memory and in `storage` for its `max-age` (300 s), then served
  from the copy while it is revalidated in the background with `If-None-Match` (a `304` keeps
  it).
- A failed read never fails a call: the last good copy is used, and without one the built-in
  hosts (`https://<region>.auth.foxlogin.app`) and paths of this package. After a failure the
  document is not asked for again for 30 seconds.
- A document is used only when every host it names is `https` under `foxlogin.app`, or one you
  trusted: the hosts of `baseUrl`, `discoveryUrl` and `regionHosts`, and the entries of
  `allowedHosts` (`'auth.example.com'` or `'https://auth.example.com'`; `http` only for
  `localhost` and `127.0.0.1`, e.g. `'http://localhost'`). Anything else is refused and the
  previous copy kept, so a tampered document cannot send tokens to another server.
- A region whose `status` this package does not know gets no new sign-ups (they go to the entry
  host); sessions of that region keep working there.

Options: `discoveryUrl` (default: `baseUrl`, else the `FOXLOGIN_BASE_URL` environment
variable, else the entry host; + `/.well-known/foxlogin-configuration`) and `allowedHosts`.

**`FOXLOGIN_BASE_URL`.** Set it to a deployment's root (e.g. staging,
`https://api-staging.foxlogin.app`) to point the SDK there without code changes. The client reads
the discovery document from it and takes the region hosts from the document; its host is trusted.
`FoxTokenVerifier` reads the issuer and key sets from the document there. The value is trimmed,
trailing `/` removed, and an empty value counts as unset. Explicit `baseUrl` / `discoveryUrl`
(and, for verification, `jwksUrls` / `keys` / `issuer`) win. It is read through `dart:io`
(Dart VM, Flutter on mobile and desktop; usually unset in an app); on the web there is no process
environment and it is skipped. Tests can set `foxLoginEnvironmentOverride`. `await fox.discovery()` returns the document in use (`null` while none could be
read), `await fox.refreshDiscovery()` reads it now.

Any operation of the document, also one newer than this package, can be sent by its name with
`request` (same headers, access token and `FoxLoginException` as the typed methods; signed in it
goes to the account's region). `operationUrl` builds the URL of a page to open in the browser:

```dart
final sessions = await fox.request('client.sessions.list');
await fox.request('client.sessions.revoke', params: {'session_id': id});
final url = await fox.operationUrl('hosted.sign_in', query: {'locale': 'tr'});
```

Unknown names throw `unknown_operation`; a browser page or a server the client does not call
throws `operation_not_callable`; a missing path parameter throws `invalid_request`.

### Testing / self-hosting

Override the entry host with `baseUrl` and region hosts with `regionHosts`, and inject your own
`http.Client` (e.g. `package:http/testing.dart`'s `MockClient`) for offline tests:

```dart
final fox = FoxLoginClient(
  publishableKey: 'pk_live_eu_x',
  baseUrl: 'http://localhost:8081',
  regionHosts: {'EU': 'http://localhost:8081', 'TR': 'http://localhost:8082'},
  httpClient: myMockClient,
);
```

The hosts of `baseUrl` and `regionHosts` are trusted in the discovery document those hosts
serve; for other hosts add `allowedHosts: ['https://auth.example.com']`. A host that serves no
document (`404`) is fine: the built-in paths are used.

## Server-side token verification

On a Dart backend (shelf, dart_frog, Serverpod, ...) import `package:foxlogin/server.dart` and
check the access token the app sends before trusting it:

```dart
import 'package:foxlogin/server.dart';

final verifier = FoxTokenVerifier(); // one per process: it caches the key set

Future<FoxSessionClaims> currentUser(String? authorization) async {
  final token = authorization?.replaceFirst('Bearer ', '') ?? '';
  final claims = await verifier.verify(token, applicationId: 'app_123');
  // claims.sub is the user id; claims.rgn, claims.labels, claims.amr, claims.mfa, ...
  return claims;
}

// Before a sensitive action: a sign-in within 5 minutes, with a second factor.
FoxTokenVerifier.requireFreshAuth(claims,
    maxAge: const Duration(minutes: 5), mfa: true); // throws step_up_required (403)
```

- A requirements token (a non-empty `req` claim: the sign-in still owes data, a verification or
  2FA setup) is refused with `403 requirements_pending`; it is never a signed-in user.
- `claims.email` / `emailVerified` are `null` for a user without an email; `phoneNumber`,
  `phoneNumberVerified` and `preferredUsername` are read when the application turns the
  identifier claims on.

- `FoxTokenVerifier(discoveryUrl: ...)` (default: the `FOXLOGIN_BASE_URL` environment
  variable) reads the deployment's discovery document and takes `issuer` and `jwks_uris` from it
  when `verify` gets no `jwksUrls`, `keys` or `issuer`; without either, or without a readable
  document, the built-ins below are used.
- Keys come from `https://api.foxlogin.app/.well-known/jwks.json` (option `jwksUrls`), cached
  for an hour; a token naming an unknown `kid` fetches the set again, at most every 30 seconds.
  `keys: {kid: FoxVerificationKey.ed25519(raw)}` uses fixed keys instead.
- Algorithms: **EdDSA** (Ed25519) and **ML-DSA-44** (FIPS 204, RFC 9964: JWK `kty: "AKP"`,
  `alg: "ML-DSA-44"`, key in `pub`; pure ML-DSA with an empty context over
  `base64url(header).base64url(payload)`). The key named by the token's `kid` decides the
  algorithm: a token whose `alg` differs from its key's is refused, and so is every other `alg`
  (`none`, `HS256`, `RS256`, ...). `algorithm: 'ML-DSA-44'` also refuses tokens of the other
  algorithm for an application that signs with ML-DSA-44 only.
- Ed25519 is checked with [`package:cryptography`](https://pub.dev/packages/cryptography).
  ML-DSA-44 is checked with a vendored copy of the MIT-licensed
  [`pqcrypto`](https://pub.dev/packages/pqcrypto) 0.4.5 (`lib/src/third_party/pqcrypto`, see
  its `README.md` and `LICENSE`), tested with the RFC 9964 example and a BouncyCastle-made
  signature. No signature check is ever skipped.
- Then `iss` (`https://api.foxlogin.app`), `exp` and `nbf` (60 s leeway), `sub` and, when given,
  `applicationId` (`wrong_application`). Failures throw `FoxLoginException` with status 401 and
  code `invalid_token`; a key set that cannot be fetched gives `jwks_fetch_failed`.
- Verification uses only public keys. Secret keys (`sk_live_…`) and organization API keys
  (`fk_live_…`) are server-only: never put them in a Flutter or web app.

### Request middleware: `FoxRequestAuth`, shelf and Flutter widgets

`FoxRequestAuth` (in `package:foxlogin/server.dart`, no framework imported) reads a request's
token from `Authorization: Bearer …`, else from the `foxlogin_token` cookie, and verifies it:

```dart
final auth = FoxRequestAuth(applicationId: 'app_123');
final claims = await auth.authenticate(
    authorization: request.headers['authorization'], cookie: request.headers['cookie']);
claims.hasRole('admin'); // the user's `roles` (or `role`) label, set by your backend
```

It throws `FoxLoginException` with the status to answer: `401 signed_out` (no token),
`401 invalid_token` / `wrong_application`, `403 requirements_pending`, `503` when the key set
cannot be read; `FoxRequestAuth.errorBody(e)` is the `{"error": {"code", "message"}}` body.

Framework integrations are separate packages in this repository (`packages/`), so an app or
server that does not use the framework never depends on it:

| Package | For | What |
|---|---|---|
| [`foxlogin_shelf`](packages/foxlogin_shelf) | shelf (and dart_frog, which runs on it) | `requireAuth(auth)`, `optionalAuth(auth)`, `requireRole('admin')` middleware, `request.foxUser` |
| [`foxlogin_flutter`](packages/foxlogin_flutter) | Flutter apps | `FoxLoginProvider`, `FoxLoginScope.of(context)`, `FoxAuthBuilder`, `FoxSignedIn` / `FoxSignedOut` |

```dart
// shelf
final api = const Pipeline().addMiddleware(requireAuth(auth)).addMiddleware(requireRole('admin'))
    .addHandler((request) => Response.ok(request.foxUser!.sub));

// Flutter
runApp(FoxLoginProvider(client: fox, child: const MyApp()));
FoxSignedIn(child: Text('Hello ${FoxLoginScope.of(context).user?.username}'));
```

## License

MIT
