# foxlogin

Official [Fox Login](https://foxlogin.app) client SDK for Dart and Flutter — sign up, sign in,
session refresh and an observable auth state. Pure Dart: works in Flutter, on the web and on the
server.

## Install

```yaml
dependencies:
  foxlogin: ^0.6.0
```

This SDK takes only the publishable key (`pk_live_…`), which is safe to ship in an app. Secret
keys (`sk_live_…`) and organization API keys (`fk_live_…`) belong on your server, where a server
SDK calls the Management API with them. Never put them in an app.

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
}

// `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` all resolve to a
// `SignInResult`: `SignInSuccess(user)` (the session is stored) or `MfaRequired(mfaToken)`
// (nothing is stored — ask the user for their code and call `verifyMfa`).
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
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same
for every user.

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
}

await fox.startPasswordReset(email: 'a@b.com'); // always resolves
await fox.confirmPasswordReset(
  email: 'a@b.com',
  code: '654321',
  password: 'new-password',
); // ends all other sessions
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
final result = r.countryRequired
    ? await fox.completeGoogleSignUp(ticket: r.ticket!, country: 'TR') // ask the user
    : await fox.exchangeGoogleCode(r.code!, region: r.region); // SignInSuccess or MfaRequired
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign-up fields

```dart
final app = await fox.getAppConfig(); // sign-in methods, providers and user fields
// app.fieldMode('username') == 'required' -> show a required username input
await fox.signUp(email: email, password: password, country: 'TR',
    profile: {'username': 'ayse', 'plan': 'pro'});
```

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

## Server-side token verification

This package does not include `verifyToken`. A reliable pure-Dart EdDSA (Ed25519) JWT verifier
was not available as a well-maintained package at the time of writing — see `CHANGELOG.md` and
the SDK spec. Verify Fox Login access tokens from one of the server SDKs (Go, Python, Node)
instead.

## License

MIT
