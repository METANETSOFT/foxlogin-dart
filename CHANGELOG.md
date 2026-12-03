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
