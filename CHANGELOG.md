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
